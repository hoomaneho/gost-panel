"""Kernel quota + timed authorization, scoped only to wg-gost forwarding."""
import contextlib, fcntl, json, os, pathlib, subprocess, tempfile, time
BASE=pathlib.Path('/etc/gost-wireguard')
CONF=pathlib.Path('/etc/wireguard/wg-gost.conf')
DB=BASE/'clients.json'
TABLE='gost_wg_limits'
def run(*args, **kw):
    return subprocess.check_output(args,text=True,**kw).strip()
def atomic(path,text):
    fd,name=tempfile.mkstemp(dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as f:
            f.write(text);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(name):os.unlink(name)
@contextlib.contextmanager
def locked():
    with open(BASE/'clients.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield
def load():return json.loads(DB.read_text()) if DB.exists() else {}
def save(db):atomic(DB,json.dumps(db,indent=2)+'\n')
def qname(p):return ('c_' if p.get('unlimited_gb') is True else 'q_')+p['address'].replace('.','_')+('_'+p['quota_id'] if p.get('quota_id') else '')
def state():
    p=subprocess.run(['nft','-j','list','table','inet',TABLE],text=True,capture_output=True)
    if p.returncode:
        if 'No such file or directory' in p.stderr:return None
        raise RuntimeError(p.stderr)
    result={}
    for item in json.loads(p.stdout)['nftables']:
        for kind in ('quota','counter'):
            if kind in item:
                obj=dict(item[kind]);obj['_kind']=kind
                if kind=='counter':obj['used']=obj['bytes']
                result[obj['name']]=obj
    return result
def reconcile(db,live=None):
    if live is None:live=state()
    changed=False
    now=time.time()
    for p in db.values():
        old=dict(p)
        p.setdefault('enabled',p.get('stop_reason') not in ('revoked','disabled'))
        if not p['enabled']:p.update(active=False,stop_reason='revoked')
        unlimited_gb=p.get('unlimited_gb') is True
        unlimited_days=p.get('unlimited_days') is True
        if (not unlimited_gb and not p.get('limit_bytes')) or (not unlimited_days and not p.get('expires_at')):
            p.update(active=False,stop_reason='limits_required')
        else:
            q=(live or {}).get(qname(p))
            if q:p['used_bytes']=max(p.get('used_bytes',0),q['used'] if unlimited_gb else min(q['used'],p['limit_bytes']))
            if p.get('active') and not unlimited_days and now>=p['expires_at']:p.update(active=False,stop_reason='expired')
            if p.get('active') and not unlimited_gb and p.get('used_bytes',0)>=p['limit_bytes']:p.update(active=False,stop_reason='quota')
        changed |= old.get('active')!=p.get('active')
    return changed
def apply(db,reset_objects=()):
    live=state()
    commands=[]
    if live is None:
        commands += [f'add table inet {TABLE}',f'add chain inet {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}',f'add chain inet {TABLE} upload',f'add chain inet {TABLE} download',f'add set inet {TABLE} allowed {{ type ipv4_addr; flags timeout; }}']
        live={}
    else:
        commands += [f'flush chain inet {TABLE} forward',f'flush chain inet {TABLE} upload',f'flush chain inet {TABLE} download',f'flush set inet {TABLE} allowed']
    owned={qname(p) for p in db.values()}
    for orphan in set(live)-owned:
        commands.append(f"delete {live[orphan]['_kind']} inet {TABLE} {orphan}")
        del live[orphan]
    for name in set(reset_objects)&set(live):
        commands.append(f"delete {live[name]['_kind']} inet {TABLE} {name}")
        del live[name]
    now=time.time()
    for p in db.values():
        if not p.get('active'):continue
        seconds=None if p.get('unlimited_days') is True else int(p['expires_at']-now)
        if seconds is not None and seconds<=0:continue
        q=qname(p);limit=None if p.get('unlimited_gb') is True else int(p['limit_bytes']);used=int(p.get('used_bytes',0))
        ip=p['address']
        timeout='' if seconds is None else f' timeout {seconds}s'
        commands.append(f'add element inet {TABLE} allowed {{ {ip}{timeout} }}')
        if limit is None:
            if q not in live:commands.append(f'add counter inet {TABLE} {q} {{ packets 0 bytes {used}; }}')
            commands += [f'add rule inet {TABLE} upload ip saddr {ip} counter name "{q}"',f'add rule inet {TABLE} download ip daddr {ip} counter name "{q}"']
            continue
        if q in live and live[q]['bytes']!=limit:
            used=max(used,min(live[q]['used'],limit))
            commands.append(f'delete quota inet {TABLE} {q}')
            del live[q]
        if q not in live:commands.append(f'add quota inet {TABLE} {q} {{ over {limit} bytes used {used} bytes; }}')
        commands += [f'add rule inet {TABLE} upload ip saddr {ip} quota name "{q}" drop',f'add rule inet {TABLE} download ip daddr {ip} quota name "{q}" drop']
    commands += [f'add rule inet {TABLE} upload accept',f'add rule inet {TABLE} download accept',f'add rule inet {TABLE} forward iifname "wg-gost" ip saddr @allowed jump upload',f'add rule inet {TABLE} forward iifname "wg-gost" drop',f'add rule inet {TABLE} forward oifname "wg-gost" ip daddr @allowed jump download',f'add rule inet {TABLE} forward oifname "wg-gost" drop']
    run('nft','-f','-',input='\n'.join(commands)+'\n')
def sync_peers(db):
    text=CONF.read_text().split('[Peer]')[0].rstrip()+'\n'
    for p in db.values():
        if p.get('active'):
            text+=f"\n[Peer]\nPublicKey = {p['public_key']}\nPresharedKey = {p['preshared_key']}\nAllowedIPs = {p['address']}/32\n"
    atomic(CONF,text)
    if subprocess.run(['ip','link','show','wg-gost'],capture_output=True).returncode==0:
        stripped=run('wg-quick','strip','wg-gost')
        with tempfile.NamedTemporaryFile(mode='w',dir=BASE) as f:
            f.write(stripped+'\n');f.flush();run('wg','syncconf','wg-gost',f.name)
def tick(restore=False):
    with locked():
        db=load();live=state();changed=reconcile(db,live)
        save(db)
        if restore or changed or live is None:
            apply(db);sync_peers(db)
def main():
    import sys
    os.umask(0o077)
    if sys.argv[1]=='daemon':
        while True:
            tick();time.sleep(1)
    else:tick(restore=sys.argv[1]=='restore')
if __name__=='__main__':main()
