#!/usr/bin/python3
"""Root-only fixed-operation bridge for VPN Control."""
import hashlib, http.client, json, os, pwd, grp, secrets, ssl, subprocess, sys, tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlencode, quote

OUTLINE = Path('/opt/outline/access.txt')
XUI = Path('/etc/x-ui/install-result.env')
SOCKS = Path('/root/socks5-credentials.txt')
MARKER = Path('/etc/socks5-installer.user')

def kv(path, sep='='):
    data = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if sep in line and not line.startswith('#'):
            key, val = line.split(sep, 1)
            if path != SOCKS and sep == '=' and len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                val = val[1:-1]
            data[key] = val
    return data

def run(*args, check=True, input=None):
    return subprocess.run(args, text=True, encoding='utf-8', capture_output=True, input=input, timeout=15, check=check).stdout.strip()

def outline_call(info):
    url = urlsplit(info['apiUrl'])
    if url.scheme != 'https' or not url.port:
        raise ValueError('Invalid Outline URL')
    conn = http.client.HTTPSConnection('127.0.0.1', url.port, timeout=8, context=ssl._create_unverified_context())
    try:
        conn.connect()
        actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if not secrets.compare_digest(actual, info['certSha256'].lower()):
            raise ValueError('Outline TLS fingerprint mismatch')
        conn.request('GET', url.path.rstrip('/') + '/access-keys')
        res = conn.getresponse()
        if res.status != 200:
            raise RuntimeError('Outline API error')
        return json.loads(res.read(2000000))['accessKeys']
    finally:
        conn.close()

def xui_call(info):
    port = int(info['XUI_PANEL_PORT'])
    path = '/' + info['XUI_WEB_BASE_PATH'].strip('/') + '/panel/api/inbounds/list'
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.request('GET', path, headers={'Authorization': 'Bearer ' + info['XUI_API_TOKEN']})
        res = conn.getresponse()
        if res.status != 200:
            raise RuntimeError('3X-UI API error')
        data = json.loads(res.read(4000000))
        if data.get('success') is not True:
            raise RuntimeError('3X-UI API failed')
        return data['obj']
    finally:
        conn.close()

def unpack(x):
    return json.loads(x) if isinstance(x, str) else x

def vless_links(inbounds, host):
    result = []
    for inbound in inbounds:
        if inbound.get('protocol') != 'vless':
            continue
        stream = unpack(inbound['streamSettings'])
        if stream.get('security') != 'reality' or stream.get('network') not in ('tcp','raw'):
            continue
        r = stream['realitySettings']
        for c in unpack(inbound['settings'])['clients']:
            params = {'encryption':'none','type':'tcp','security':'reality','flow':c.get('flow',''),
                      'fp':r['settings'].get('fingerprint','chrome'),'sni':r['serverNames'][0],
                      'pbk':r['settings']['publicKey'],'sid':r['shortIds'][0],
                      'spx':r['settings'].get('spiderX','/')}
            name = c['email']
            result.append({'name':name,'enabled':c.get('enable',True),
                           'url':f"vless://{c['id']}@{host}:{inbound['port']}?{urlencode(params,quote_via=quote)}#{quote(name,safe='')}"})
    return result

def service(name):
    return run('/usr/bin/systemctl','is-active',name,check=False) or 'unknown'

def health():
    mem = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        name, val = line.split(':',1)
        mem[name] = int(val.split()[0])
    stat = os.statvfs('/')
    return {'services':{n:service(u) for n,u in [('SSH','ssh.socket'),('Docker','docker'),('3X-UI','x-ui'),('SOCKS5','danted')]},
            'containers':run('/usr/bin/docker','ps','--format','{{.Names}} | {{.Status}}',check=False),
            'ram_total':round(mem['MemTotal']/1024),'ram_available':round(mem['MemAvailable']/1024),
            'swap_used':round((mem['SwapTotal']-mem['SwapFree'])/1024),'swap_total':round(mem['SwapTotal']/1024),
            'disk_available':round(stat.f_bavail*stat.f_frsize/2**30,1),
            'disk_total':round(stat.f_blocks*stat.f_frsize/2**30,1),
            'load':' / '.join(Path('/proc/loadavg').read_text().split()[:3]),
            'uptime':run('/usr/bin/uptime','-p',check=False)}

def snapshot():
    result = {'errors':{},'health':{},'outline':{},'outline_clients':[],'xui':{},'v2ray_clients':[],'socks':{}}
    for section,fn in [('health',health),('socks',lambda:kv(SOCKS)),('outline',lambda:kv(OUTLINE,':')),('xui',lambda:kv(XUI))]:
        try:
            result[section] = fn()
        except Exception:
            result['errors'][section] = f'{section}: data unavailable'
    if result['outline']:
        try:
            result['outline_clients'] = [{'name':c.get('name',''),'id':c['id'],'url':c['accessUrl']} for c in outline_call(result['outline'])]
        except Exception:
            result['errors']['outline_clients'] = 'Outline API unavailable or fingerprint mismatch'
    if result['xui']:
        try:
            result['v2ray_clients'] = vless_links(xui_call(result['xui']),result['socks']['SOCKS_HOST'])
        except Exception:
            result['errors']['v2ray_clients'] = 'V2Ray links unavailable; check local panel API'
        result['xui'].pop('XUI_API_TOKEN',None)
    return result

def rotate_socks(password=None):
    if password is None:
        password = secrets.token_hex(16)
    if (not isinstance(password,str) or not password.strip() or
            not password.isprintable() or len(password.encode('utf-8')) > 255):
        raise ValueError('Invalid SOCKS5 password')
    info = kv(SOCKS)
    user = MARKER.read_text().strip()
    if user != 'mrn' or info['SOCKS_USER'] != user:
        raise RuntimeError('Unexpected account')
    account = pwd.getpwnam(user)
    if account.pw_uid == 0 or account.pw_shell != '/usr/sbin/nologin' or account.pw_gid != grp.getgrnam('socks5users').gr_gid:
        raise RuntimeError('Account is not restricted')
    old = info['SOCKS_PASSWORD']
    host,port = info['SOCKS_HOST'],int(info['SOCKS_PORT'])
    if not 1024 <= port <= 65535 or any(x in host for x in '\r\n /@'):
        raise ValueError('Invalid metadata')
    auth = f'{quote(user,safe="")}:{quote(password,safe="")}@{host}:{port}'
    new = {'SOCKS_HOST':host,'SOCKS_PORT':str(port),'SOCKS_USER':user,'SOCKS_PASSWORD':password,'SOCKS5_URL':'socks5://'+auth,'SOCKS5H_URL':'socks5h://'+auth}
    fd,tmp = tempfile.mkstemp(prefix='.socks5-',dir='/root')
    changed = False
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            f.write(''.join(f'{k}={v}\n' for k,v in new.items()))
            f.flush()
            os.fsync(f.fileno())
        run('/usr/sbin/chpasswd',input=f'{user}:{password}\n')
        changed = True
        os.replace(tmp,SOCKS)
    except Exception:
        if changed and '\n' not in old and '\r' not in old:
            run('/usr/sbin/chpasswd',input=f'{user}:{old}\n',check=False)
        raise
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {'ok':True}

def main():
    if os.geteuid()!=0:
        raise RuntimeError('Root required')
    payload = json.loads(sys.stdin.read(4096))
    action = payload['action']
    if action=='set_socks_password':
        if not isinstance(payload.get('password'), str):
            raise ValueError('Password required')
        return rotate_socks(payload['password'])
    if action=='snapshot':
        return snapshot()
    if action=='restart_socks':
        run('/usr/bin/systemctl','restart','danted')
        if service('danted')!='active':
            raise RuntimeError('Dante inactive')
        return {'ok':True}
    if action=='rotate_socks':
        return rotate_socks()
    raise ValueError('Unsupported operation')

if __name__=='__main__':
    try:
        print(json.dumps(main(),ensure_ascii=False))
    except Exception:
        print(json.dumps({'error':'Operation failed. Inspect service status locally.'}))
        sys.exit(1)
