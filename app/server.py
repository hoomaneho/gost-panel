"""Authenticated admin UI; unprivileged web process with a narrow sudo bridge."""
import asyncio, base64, contextlib, hashlib, hmac, json, logging, os, pathlib, secrets, sqlite3, ssl, time
from aiohttp import web
from urllib.parse import quote
ROOT=pathlib.Path(__file__).resolve().parent
SETTINGS=pathlib.Path(os.environ.get('GOST_PANEL_SETTINGS','/etc/gost-wg-panel/settings.json'))
STATE=pathlib.Path(os.environ.get('GOST_PANEL_STATE','/var/lib/gost-wg-panel'))
COOKIE='gost_wg_session'
@contextlib.contextmanager
def db():
    con=sqlite3.connect(STATE/'sessions.sqlite3',timeout=10)
    con.row_factory=sqlite3.Row
    try:
        with con:yield con
    finally:con.close()
def digest(token):return hashlib.sha256(token.encode()).hexdigest()
def session(request):
    token=request.cookies.get(COOKIE,'')
    if len(token)>128:return None
    with db() as con:return con.execute('select * from sessions where token=? and expires>?',(digest(token),time.time())).fetchone()
async def bridge(data):
    proc=await asyncio.create_subprocess_exec('/usr/bin/sudo','-n','/usr/bin/python3','/opt/gost-wg-panel/adapter/panel_api.py',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
    try:out,_=await asyncio.wait_for(proc.communicate(json.dumps(data).encode()),25)
    except asyncio.TimeoutError:
        proc.kill();await proc.wait();raise web.HTTPServiceUnavailable(text='Management service timed out.')
    try:result=json.loads(out)
    except Exception:raise web.HTTPServiceUnavailable(text='Management service is unavailable.')
    if proc.returncode or result.get('error'):raise web.HTTPBadRequest(text=result.get('error','Request failed.'))
    return result
@web.middleware
async def protection(request,handler):
    settings=request.app['settings']
    if request.host not in settings['hosts']:raise web.HTTPBadRequest(text='Invalid host')
    try:
        if request.method not in ('GET','HEAD'):
            if request.headers.get('Origin')!=settings['origin']:raise web.HTTPForbidden(text='Invalid request origin.')
            if request.content_type!='application/json':raise web.HTTPBadRequest(text='JSON required')
        if request.path.startswith('/api/') and request.path!='/api/login':
            row=session(request)
            if not row:raise web.HTTPUnauthorized(text='Please sign in again.')
            request['session']=row
            if request.method not in ('GET','HEAD') and not hmac.compare_digest(request.headers.get('X-CSRF-Token',''),row['csrf']):raise web.HTTPForbidden(text='Invalid request. Refresh the page and try again.')
        response=await handler(request)
    except web.HTTPException as exc:response=exc
    response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
    return response
async def index(request):
    return web.FileResponse(ROOT/('index.html' if session(request) else 'login.html'))
async def asset(request):
    name=request.match_info['name']
    if name not in ('app.js','style.css','responsive.css','login.js'):raise web.HTTPNotFound()
    return web.FileResponse(ROOT/name)
async def login(request):
    data=await request.json();settings=request.app['settings'];now=time.time()
    if not isinstance(data,dict):raise web.HTTPBadRequest()
    ip=request.headers.get('X-Forwarded-For',request.remote or 'local').split(',')[-1].strip()
    with db() as con:
        attempts=con.execute('select count(*) from failures where ip=? and at>?',(ip,now-900)).fetchone()[0]
        if attempts>=8:raise web.HTTPTooManyRequests(text='Too many attempts. Please try again in 15 minutes.')
    username=str(data.get('username',''));password=str(data.get('password',''))
    computed=await asyncio.to_thread(hashlib.pbkdf2_hmac,'sha256',password.encode(),bytes.fromhex(settings['salt']),600000)
    if not (hmac.compare_digest(username.encode(),settings['username'].encode()) and hmac.compare_digest(computed.hex(),settings['password_hash'])):
        with db() as con:con.execute('insert into failures values (?,?)',(ip,now))
        raise web.HTTPUnauthorized(text='Incorrect username or password.')
    token=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32)
    with db() as con:
        con.execute('delete from sessions where expires<?',(now,));con.execute('delete from failures where at<?',(now-900,))
        con.execute('insert into sessions values (?,?,?)',(digest(token),csrf,now+43200))
    response=web.json_response({'ok':True})
    response.set_cookie(COOKIE,token,max_age=43200,secure=bool(settings.get('secure_cookie',True)),httponly=True,samesite='Strict',path='/')
    return response
async def logout(request):
    with db() as con:con.execute('delete from sessions where token=?',(request['session']['token'],))
    response=web.json_response({'ok':True});response.del_cookie(COOKIE,path='/');return response
async def listing(request):
    result=await bridge({'action':'list'});result['csrf']=request['session']['csrf']
    return web.json_response(result)
async def speed(request):
    return web.json_response(await bridge({'action':'speed'}))
def socket_counts():
    counts={}
    for path in ('/proc/net/sockstat','/proc/net/sockstat6'):
        try: lines=pathlib.Path(path).read_text().splitlines()
        except OSError: continue
        for line in lines:
            parts=line.split()
            if len(parts)<3: continue
            counts[parts[0].rstrip(':')]=dict(zip(parts[1::2],parts[2::2]))
    def value(proto,key):
        try:return int(counts.get(proto,{}).get(key,0))
        except (TypeError,ValueError):return 0
    return {'total':value('sockets','used'),'tcp':value('TCP','inuse')+value('TCP6','inuse'),'udp':value('UDP','inuse')+value('UDP6','inuse'),'sampled_at':time.time()}
async def connection_stats(request):
    return web.json_response(socket_counts())
async def update_check(request):
    return web.json_response(await bridge({'action':'update_check'}))
async def update_start(request):
    return web.json_response(await bridge({'action':'update_start'}))
async def change(request):
    data=await request.json()
    if not isinstance(data,dict):raise web.HTTPBadRequest()
    data['action']=request.match_info['action']
    if data['action'] not in ('add','set','renew','revoke','delete','rename'):raise web.HTTPNotFound()
    return web.json_response(await bridge(data))
async def download(request):
    name=request.match_info.get('name',request.query.get('name'));kind=request.match_info['kind']
    if kind not in ('config','qr'):raise web.HTTPNotFound()
    result=await bridge({'action':kind,'name':name})
    if kind=='qr':return web.Response(body=base64.b64decode(result['png']),content_type='image/png')
    return web.Response(text=result['config'],content_type='application/octet-stream',headers={'Content-Disposition':"attachment; filename=WireGuard.conf; filename*=UTF-8''"+quote(name+'.conf',safe='')})
async def health(request):return web.json_response({'status':'ok'})
def create_app():
    STATE.mkdir(exist_ok=True,mode=0o700)
    with db() as con:
        con.execute('create table if not exists sessions(token text primary key,csrf text not null,expires real not null)')
        con.execute('create table if not exists failures(ip text not null,at real not null)')
    app=web.Application(middlewares=[protection],client_max_size=8192)
    app['settings']=json.loads(SETTINGS.read_text())
    app.add_routes([web.get('/',index),web.get('/health',health),web.get('/assets/{name}',asset),web.post('/api/login',login),web.post('/api/logout',logout),web.get('/api/clients',listing),web.get('/api/speed',speed),web.get('/api/connection-stats',connection_stats),web.get('/api/update',update_check),web.post('/api/update',update_start),web.post('/api/clients/{action}',change),web.get('/api/client-download/{kind}',download),web.get('/api/client/{name}/{kind}',download)])
    return app
if __name__=='__main__':
    logging.basicConfig(level=logging.WARNING)
    app=create_app();settings=app['settings']
    tls=None
    cert=settings.get('tls_cert');key=settings.get('tls_key')
    if cert and key:
        tls=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(cert,key)
    web.run_app(app,host=settings.get('bind_host','127.0.0.1'),port=int(settings.get('port',18082)),ssl_context=tls,access_log=None,print=None)
