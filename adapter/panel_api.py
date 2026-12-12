"""Privileged, stdin-only allowlisted bridge. No arbitrary files or commands."""
import argparse, base64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, time
sys.path.insert(0,'/etc/gost-wireguard')
import gost_wg_limits as m
from name_rules import valid_account_name
CLIENTS=pathlib.Path('/var/lib/gost-wireguard/clients')
def valid(name):
    if not valid_account_name(name):raise ValueError('Use up to 32 printable characters without whitespace, slash, backslash, apostrophe or comma.')
    return name
def rows():
    with m.locked():
        db=m.load();changed=m.reconcile(db,m.state());m.save(db)
        if changed:m.apply(db);m.sync_peers(db)
        result=[{'name':name,**{k:p.get(k) for k in ('address','active','enabled','note','stop_reason','limit_bytes','used_bytes','created_at','expires_at','unlimited_gb','unlimited_days')}} for name,p in db.items()]
    latest=subprocess.run(['wg','show','wg-gost','latest-handshakes'],capture_output=True,text=True)
    handshakes={}
    for line in latest.stdout.splitlines():
        key,stamp=line.split();handshakes[key]=int(stamp)
    for row in result:
        row['id']=hashlib.sha256(db[row['name']]['public_key'].encode()).hexdigest()[:12]
        public_key=db[row['name']]['public_key']
        stamp=handshakes.get(public_key,0)
        row['last_handshake']=stamp
        row['online']=bool(row['active'] and stamp and time.time()-stamp<180)
    return result
def speed_snapshot():
    with m.locked():db=m.load()
    clients={p.get('public_key'):hashlib.sha256(p.get('public_key','').encode()).hexdigest()[:12] for p in db.values() if p.get('public_key')}
    result=subprocess.run(['wg','show','wg-gost','transfer'],capture_output=True,text=True,timeout=2)
    if result.returncode:raise ValueError('Speed sample unavailable.')
    transfers=[]
    for line in result.stdout.splitlines():
        parts=line.split()
        if len(parts)==3 and parts[0] in clients:
            transfers.append({'id':clients[parts[0]],'received_bytes':int(parts[1]),'sent_bytes':int(parts[2])})
    return {'transfers':transfers,'sampled_at':time.time()}
def system_stats():
    def cpu():
        values=[int(v) for v in pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
        return sum(values),values[3]+values[4]
    a,ai=cpu();time.sleep(.08);b,bi=cpu()
    mem={line.split(':')[0]:int(line.split()[1])*1024 for line in pathlib.Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:','MemAvailable:'))}
    disk=shutil.disk_usage('/')
    running=subprocess.run(['ip','link','show','wg-gost'],capture_output=True).returncode==0
    return {'cpu_percent':max(0,100*(1-(bi-ai)/max(1,b-a))),'cores':os.cpu_count(),'ram_total':mem['MemTotal'],'ram_used':mem['MemTotal']-mem['MemAvailable'],'ram_percent':100*(1-mem['MemAvailable']/mem['MemTotal']),'disk_total':disk.total,'disk_used':disk.used,'disk_percent':100*disk.used/disk.total,'uptime':float(pathlib.Path('/proc/uptime').read_text().split()[0]),'wireguard':running}

def command(action,name,data):
    valid(name)
    args=['python3','/etc/gost-wireguard/client.py',action]
    if action=='delete':
        identity=data.get('client_id')
        if data.get('confirm')!=name:raise ValueError('Type the exact client name to confirm deletion.')
        if not isinstance(identity,str) or not re.fullmatch(r'[0-9a-f]{12}',identity):raise ValueError('Refresh the client list before deleting.')
        args+=['--confirm='+name,'--expected-id',identity]
    if action in ('add','set','renew'):
        import client
        if data.get('unlimited_gb') is True:args+=['--unlimited-gb']
        else:
            gb=str(data.get('gb',''));client.volume(gb);args+=['--gb',gb]
        if data.get('unlimited_days') is True:args+=['--unlimited-days']
        elif data.get('expires_at') is not None:
            expires=str(data['expires_at']);client.expiry_timestamp(expires);args+=['--expires-at',expires]
        else:
            days=str(data.get('days',''));client.days(days);args+=['--days',days]
        if data.get('enabled',True) is False:args+=['--disabled']
        if 'note' in data:
            note=data['note']
            if not isinstance(note,str) or len(note)>500:raise ValueError('Comments must not exceed 500 characters.')
            args+=['--note',note]
    args+=['--',name]
    result=subprocess.run(args,text=True,capture_output=True,timeout=20)
    if result.returncode:
        if 'Name already used' in result.stderr:raise ValueError('This client name already exists. Choose another name.')
        raise ValueError('Request failed. Check the client name, traffic and expiration.')
def rename(old_name,new_name,expected_id):
    valid(old_name);valid(new_name)
    if not isinstance(expected_id,str) or not re.fullmatch(r'[0-9a-f]{12}',expected_id):raise ValueError('Refresh the client list before renaming.')
    with m.locked():
        db=m.load();peer=db.get(old_name)
        if not peer or hashlib.sha256(peer.get('public_key','').encode()).hexdigest()[:12]!=expected_id:raise ValueError('Client changed. Refresh the list and try again.')
        if old_name==new_name:return {'ok':True,'name':new_name}
        if new_name in db or any(name.casefold()==new_name.casefold() for name in db):raise ValueError('This client name already exists.')
        old_conf=CLIENTS/(old_name+'.conf');new_conf=CLIENTS/(new_name+'.conf')
        old_png=CLIENTS/(old_name+'.png');new_png=CLIENTS/(new_name+'.png')
        if old_conf.is_symlink() or new_conf.exists() or new_conf.is_symlink():raise ValueError('Destination configuration is unavailable.')
        if not old_conf.is_file():raise ValueError('Configuration file not found.')
        if old_png.is_symlink() or new_png.exists() or new_png.is_symlink():raise ValueError('Destination QR file is unavailable.')
        old_conf.rename(new_conf)
        if old_png.exists():old_png.rename(new_png)
        db[new_name]=db.pop(old_name)
        try:m.save(db)
        except Exception:
            db[old_name]=db.pop(new_name);new_conf.rename(old_conf)
            if new_png.exists():new_png.rename(old_png)
            raise
    return {'ok':True,'name':new_name}
def main():
    data=json.loads(sys.stdin.read(8193))
    if not isinstance(data,dict):raise ValueError('Invalid request.')
    action=data.get('action')
    if action=='speed':return speed_snapshot()
    if action=='update_check':
        result=subprocess.run(['/opt/gost-wg-panel/update.sh','--check'],capture_output=True,text=True,timeout=60)
        try:payload=json.loads(result.stdout)
        except Exception:raise ValueError('Could not check for updates.')
        if result.returncode or payload.get('error'):raise ValueError(payload.get('error','Could not check for updates.'))
        return payload
    if action=='update_start':
        log=pathlib.Path('/var/log/gost-wg-panel-update.log')
        output=log.open('ab')
        subprocess.Popen(['/opt/gost-wg-panel/update.sh','--apply'],stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,start_new_session=True,close_fds=True)
        output.close()
        return {'started':True}
    if action=='rename':
        rename(data.get('name'),data.get('new_name'),data.get('client_id'))
        return {'ok':True,'clients':rows()}
    if action=='list':return {'clients':rows(),'system':system_stats(),'now':time.time()}
    if action in ('add','set','renew','revoke','delete'):
        command(action,data.get('name'),data)
        return {'ok':True,'clients':rows()}
    if action in ('config','qr'):
        name=valid(data.get('name'))
        with m.locked():
            if name not in m.load():raise ValueError('Client not found.')
            content=(CLIENTS/(name+'.conf')).read_text()
        if action=='config':return {'config':content}
        code='import sys,io,qrcode; b=io.BytesIO(); qrcode.make(sys.stdin.read()).save(b,format="PNG"); sys.stdout.buffer.write(b.getvalue())'
        png=subprocess.check_output(['/usr/bin/python3','-c',code],input=content.encode(),timeout=15)
        return {'png':base64.b64encode(png).decode()}
    raise ValueError('Operation not allowed.')
if __name__=='__main__':
    try:print(json.dumps(main(),ensure_ascii=False))
    except Exception as e:
        if isinstance(e,(ValueError,KeyError,argparse.ArgumentTypeError)):message=str(e)
        else:message='Management service is unavailable. Please try again.'
        print(json.dumps({'error':message},ensure_ascii=False));sys.exit(1)
