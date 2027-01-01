import hashlib, hmac, ipaddress, json, os, secrets, subprocess, time
from pathlib import Path
from urllib.parse import parse_qs
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

AUTH = json.loads(Path('/etc/vpn-panel/auth.json').read_text())
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=AUTH['session_key'], max_age=3600, same_site='strict', session_cookie='vpn_panel_session')
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost'])
env = Environment(loader=FileSystemLoader('/opt/vpn-panel'), autoescape=select_autoescape(['html']))
import base64, io, pyotp, qrcode
from qrcode.exceptions import DataOverflowError


def connection_qr(url):
    if not isinstance(url, str) or not url.startswith(('ss://', 'vless://')):
        return ''
    if len(url.encode('utf-8')) > 2331:
        return ''
    buf = io.BytesIO()
    try:
        qrcode.make(url, box_size=8, border=4).save(buf, format='PNG')
    except DataOverflowError:
        return ''
    return base64.b64encode(buf.getvalue()).decode('ascii')


env.filters['connection_qr'] = connection_qr
statefile = Path('/var/lib/vpn-panel/totp.json')
def persist(value):
    tmp = statefile.with_suffix('.tmp')
    tmp.write_text(json.dumps(value))
    tmp.chmod(0o600)
    tmp.replace(statefile)
    return value

state = json.loads(statefile.read_text()) if statefile.exists() else persist(dict(secret='',epoch=secrets.token_hex(16),last=-1))
pending = {}
failed = []
changes = []

def signed_in(request):
    return request.session.get('auth') == state['epoch']

def valid_code(secret,code,last):
    step = int(time.time())//30
    if len(code)==6 and code.isascii() and code.isdigit():
        totp = pyotp.TOTP(secret)
        for t in (step,step-1,step+1):
            if t>last and hmac.compare_digest(totp.at(t*30),code):
                return t
    return None

def password_ok(fields):
    check = hashlib.pbkdf2_hmac('sha256',fields.get('password','').encode(),bytes.fromhex(AUTH['salt']),600000).hex()
    return hmac.compare_digest(check,AUTH['password_hash'])

@app.post('/security')
async def security(request:Request):
    global state
    fields=await form(request)
    if not signed_in(request) or not hmac.compare_digest(fields.get('csrf','').encode(),csrf(request).encode()):
        return PlainTextResponse('Session expired',403)
    now=time.monotonic()
    changes[:]=[t for t in changes if now-t<60]
    if len(changes)>=5:
        return PlainTextResponse('Retry in one minute.',429)
    changes.append(now)
    op=fields.get('op')
    key=csrf(request)
    def setup(secret,error=''):
        buf=io.BytesIO()
        qrcode.make(pyotp.TOTP(secret).provisioning_uri(name=AUTH['username'],issuer_name='VPN Control'),box_size=6).save(buf,format='PNG')
        return render(request,'setup',qr=base64.b64encode(buf.getvalue()).decode(),error=error)
    if op=='start' and not state['secret'] and password_ok(fields):
        secret=pyotp.random_base32()
        pending.clear()
        pending[key]=(secret,now+300)
        return setup(secret)
    if op=='enable' and not state['secret'] and key in pending and pending[key][1]>now:
        secret=pending[key][0]
        step=valid_code(secret,fields.get('code',''),-1)
        if step is None:
            return setup(secret,'Incorrect code. Try again.')
    elif op=='disable' and state['secret'] and password_ok(fields) and valid_code(state['secret'],fields.get('code',''),state['last']) is not None:
        secret,step='',-1
    else:
        request.session['notice']='Check your password and a fresh code, or start setup again.'
        return RedirectResponse('/',303)
    state=persist(dict(secret=secret,last=step,epoch=secrets.token_hex(16)))
    pending.clear()
    changes.clear()
    request.session.clear()
    request.session['auth']=state['epoch']
    request.session['notice']='Two-step verification enabled.' if secret else 'Two-step verification disabled.'
    return RedirectResponse('/',303)

def csrf(request):
    if 'csrf' not in request.session:
        request.session['csrf'] = secrets.token_urlsafe(32)
    return request.session['csrf']

def render(request,page,**values):
    return HTMLResponse(env.get_template('panel.html').render(page=page,enabled=bool(state['secret']),csrf=csrf(request),**values))

@app.middleware('http')
async def headers(request,call_next):
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Pragma'] = 'no-cache'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Content-Security-Policy'] = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; connect-src 'self'"
    return response

async def form(request):
    if not request.headers.get('content-type','').startswith('application/x-www-form-urlencoded'):
        return {}
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body)>8192:
            return {}
    try:
        return {k:v[0] for k,v in parse_qs(body.decode(),max_num_fields=10).items()}
    except (UnicodeError,ValueError):
        return {}

def bridge(action, password=None):
    payload = {'action':action}
    if action == 'set_socks_password':
        payload['password'] = password
    result = subprocess.run(['/usr/bin/sudo','-n','/usr/local/sbin/vpn-panel-helper'], input=json.dumps(payload),text=True,capture_output=True,timeout=55,check=True)
    return json.loads(result.stdout)

@app.get('/login',response_class=HTMLResponse)
def login_page(request:Request):
    if signed_in(request):
        return RedirectResponse('/',status_code=303)
    return render(request,'login')

@app.post('/login')
async def login(request:Request):
    global state
    fields = await form(request)
    if not hmac.compare_digest(fields.get('csrf','').encode(),csrf(request).encode()):
        return PlainTextResponse('Invalid request',status_code=403)
    now = time.monotonic()
    failed[:] = [t for t in failed if now-t<60]
    if len(failed)>=5:
        return render(request,'login',error='Too many attempts. Retry in one minute.')
    if not (password_ok(fields) and hmac.compare_digest(fields.get('username','').encode(),AUTH['username'].encode())):
        failed.append(now)
        return render(request,'login',error='Invalid credentials.')
    if state['secret']:
        step=valid_code(state['secret'],fields.get('code',''),state['last'])
        if step is None:
            failed.append(now)
            return render(request,'login',error='Invalid credentials or expired code.')
        state=persist(dict(state,last=step))
    failed.clear()
    request.session.clear()
    request.session['auth'] = state['epoch']
    csrf(request)
    return RedirectResponse('/',status_code=303)

def xui_panel_link(xui, public_ip=''):
    try:
        port = int(xui['XUI_PANEL_PORT'])
        path = xui['XUI_WEB_BASE_PATH'].strip('/')
        if not 1 <= port <= 65535 or not path.isascii() or not path.isalnum():
            return '', False
        if public_ip:
            try:
                ip = ipaddress.IPv4Address(public_ip)
                if ip.is_global and not ip.is_multicast and not ip.is_reserved:
                    return f'https://{ip}:8444/{path}/', True
            except ValueError:
                pass
        return f'http://127.0.0.1:{port}/{path}/', False
    except (KeyError, ValueError, TypeError, AttributeError):
        return '', False


@app.get('/',response_class=HTMLResponse)
def dashboard(request:Request):
    if not signed_in(request):
        return RedirectResponse('/login',status_code=303)
    try:
        data = bridge('snapshot')
    except Exception:
        data = {'errors':{'helper':'Management bridge unavailable.'},'health':{},'outline':{},'outline_clients':[],'xui':{},'v2ray_clients':[],'socks':{}}
    xui = data.get('xui',{})
    panel_url, panel_public = xui_panel_link(xui, os.environ.get('VPN_XUI_PUBLIC_IP',''))
    manager = json.dumps({'apiUrl':data['outline'].get('apiUrl',''),'certSha256':data['outline'].get('certSha256','')},ensure_ascii=False)
    return render(request,'dashboard',d=data,socks_notice=request.session.pop('socks_notice',''),panel_url=panel_url,panel_public=panel_public,manager=manager,notice=request.session.pop('notice',''))

@app.post('/action')
async def action(request:Request):
    if not signed_in(request):
        return PlainTextResponse('Unauthorized',status_code=401)
    fields = await form(request)
    if not hmac.compare_digest(fields.get('csrf','').encode(),csrf(request).encode()):
        return PlainTextResponse('Invalid request',status_code=403)
    op = fields.get('action')
    if op=='logout':
        request.session.clear()
        return RedirectResponse('/login',status_code=303)
    if op == 'set_socks_password':
        password = fields.get('socks_password','')
        if not password.strip() or not password.isprintable() or len(password.encode('utf-8')) > 255:
            msg = 'Enter a nonblank printable password of at most 255 UTF-8 bytes.'
        elif password != fields.get('socks_confirm'):
            msg = 'Passwords do not match. Please try again.'
        else:
            msg = 'Password change failed. Check the SOCKS5 account on the server.'
            try:
                if bridge(op,password).get('ok'):
                    msg = 'SOCKS5 password saved. Update your clients using the new connection URLs.'
            except (subprocess.SubprocessError, OSError, ValueError):
                pass
        request.session['socks_notice'] = msg
        return RedirectResponse('/#socks',status_code=303)
    if op not in ('restart_socks','rotate_socks'):
        return PlainTextResponse('Invalid action',status_code=400)
    try:
        result = bridge(op)
        request.session['notice'] = 'Operation completed.' if result.get('ok') else 'Operation failed.'
    except Exception:
        request.session['notice'] = 'Operation failed. Check service status locally.'
    return RedirectResponse('/',status_code=303)
