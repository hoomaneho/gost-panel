"""Create quota/expiry enforced peers without touching panel or other tunnels."""
import argparse, datetime, decimal, hashlib, json, os, pathlib, re, time
from gost_wg_limits import BASE, run, atomic, locked, load, save, state, reconcile, apply, sync_peers, qname
CLIENTS=pathlib.Path('/var/lib/gost-wireguard/clients')
try:
    from name_rules import valid_account_name
except ModuleNotFoundError:
    from bot.name_rules import valid_account_name
GIB=1024**3
def volume(text):
    try:n=decimal.Decimal(text)
    except decimal.InvalidOperation:raise argparse.ArgumentTypeError('Invalid GB')
    if not n.is_finite() or n<=0 or n>100000:raise argparse.ArgumentTypeError('GB must be positive and <=100000')
    value=int(n*GIB)
    if value<1024:raise argparse.ArgumentTypeError('Quota too small')
    return value
def days(text):
    try:n=int(text)
    except ValueError:raise argparse.ArgumentTypeError('Days must be a whole number')
    if not 1<=n<=3650:raise argparse.ArgumentTypeError('Days must be 1..3650')
    return n
def expiry_timestamp(text):
    try:n=float(text)
    except ValueError:
        try:n=datetime.datetime.fromisoformat(text.replace('Z','+00:00')).timestamp()
        except ValueError:raise argparse.ArgumentTypeError('Invalid expiry timestamp')
    import math
    if not math.isfinite(n) or not 0<n<=time.time()+3650*86400:raise argparse.ArgumentTypeError('Invalid expiry timestamp')
    return n
def main():
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('add','set','renew'):
        p=sub.add_parser(action);p.add_argument('name')
        g=p.add_mutually_exclusive_group(required=True);g.add_argument('--gb',type=volume);g.add_argument('--unlimited-gb',action='store_true')
        d=p.add_mutually_exclusive_group(required=True);d.add_argument('--days',type=days);d.add_argument('--expires-at',type=expiry_timestamp);d.add_argument('--unlimited-days',action='store_true')
        p.add_argument('--disabled',action='store_true');p.add_argument('--note',default=None)
    p=sub.add_parser('revoke');p.add_argument('name')
    p=sub.add_parser('delete');p.add_argument('name');p.add_argument('--confirm',required=True);p.add_argument('--expected-id')
    sub.add_parser('list')
    a=parser.parse_args();os.umask(0o077);CLIENTS.mkdir(mode=0o700,exist_ok=True)
    with locked():
        db=load();changed=reconcile(db,state())
        if a.action=='list':
            save(db)
            if changed:apply(db);sync_peers(db)
            for name,p in db.items():
                expiry=datetime.datetime.fromtimestamp(p['expires_at'],datetime.timezone.utc).isoformat() if p.get('expires_at') else 'UNSET'
                total='Unlimited' if p.get('unlimited_gb') else f"{(p.get('limit_bytes') or 0)/GIB:g} GiB"
                if p.get('unlimited_days'):expiry='Never'
                print(f"{name}: {'ACTIVE' if p['active'] else p.get('stop_reason','DISABLED')} | used {p.get('used_bytes',0)/GIB:.3f}/{total} | expires {expiry}")
            return
        if not valid_account_name(a.name):raise ValueError('Invalid name')
        if a.action=='delete':
            if a.confirm!=a.name:raise ValueError('Type the exact client name to delete')
            if a.name not in db:print('Already deleted:',a.name);return
            identity=hashlib.sha256(db[a.name]['public_key'].encode()).hexdigest()[:12]
            if a.expected_id is not None and a.expected_id!=identity:raise ValueError('Client changed; refresh before deleting')
            # First persist a disabled state, block traffic and remove the peer.
            # A failed/partial deletion can be retried without leaving access enabled.
            db[a.name].update(active=False,enabled=False,stop_reason='revoked',deleting=True)
            save(db);apply(db);sync_peers(db)
            for suffix in ('.conf','.png'):(CLIENTS/(a.name+suffix)).unlink(missing_ok=True)
            del db[a.name]
            save(db);apply(db)
            print('Deleted:',a.name)
            return
        if a.action in ('add','set','renew') and a.note is not None and len(a.note)>500:raise ValueError('Note too long')
        if a.action=='add':
            if a.name in db:raise ValueError('Name already used')
            used={p['address'] for p in db.values()}
            address=next((f'10.92.0.{i}' for i in range(10,255) if f'10.92.0.{i}' not in used),None)
            if not address:raise ValueError('Address pool full')
            key=run('wg','genkey');pub=run('wg','pubkey',input=key+'\n');psk=run('wg','genpsk')
            server=run('wg','show','wg-gost','public-key')
            endpoint=json.loads(pathlib.Path('/etc/gost-wireguard/settings.json').read_text())['endpoint']
            client=f'''[Interface]
PrivateKey = {key}
Address = {address}/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280

[Peer]
PublicKey = {server}
PresharedKey = {psk}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {endpoint}
PersistentKeepalive = 25
'''
            atomic(CLIENTS/(a.name+'.conf'),client)
            db[a.name]={'address':address,'public_key':pub,'preshared_key':psk,'quota_id':hashlib.sha256(pub.encode()).hexdigest()[:12],'created_at':time.time(),'used_bytes':0}
        reset_objects=()
        if a.action in ('add','set','renew'):
            p=db[a.name]
            start=db[a.name]['created_at'] if a.action=='add' else time.time()
            deadline=None if a.unlimited_days else a.expires_at if a.expires_at is not None else start+a.days*86400
            p.update(limit_bytes=None if a.unlimited_gb else a.gb,expires_at=deadline,unlimited_gb=a.unlimited_gb,unlimited_days=a.unlimited_days,enabled=not a.disabled,active=not a.disabled,stop_reason='revoked' if a.disabled else '')
            if a.note is not None:p['note']=a.note
            if a.action=='renew':
                p['used_bytes']=0;p['cycle_started_at']=start;reset_objects=(qname(p),)
            if p['active'] and not a.unlimited_gb and p.get('used_bytes',0)>=p['limit_bytes']:p.update(active=False,stop_reason='quota')
            if p['active'] and deadline is not None and deadline<=time.time():p.update(active=False,stop_reason='expired')
        elif a.action=='revoke':db[a.name].update(active=False,enabled=False,stop_reason='revoked')
        save(db)
        apply(db,reset_objects=reset_objects);sync_peers(db)
        if a.action=='add':print('Created:',CLIENTS/(a.name+'.conf'))
        else:print('Updated:',a.name)
if __name__=='__main__':main()
