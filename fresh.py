"""First installation only. Never reuse a partially configured host implicitly."""
import argparse
import runpy
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parent
XDIR = Path('/usr/local/x-ui')
XVER = 'v3.12.0'
XHASH = {
    'amd64': '1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2',
    'arm64': '0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3',
}
OUTLINE_REV = 'fccab3f426c55a9b642d33e588447f6dc9f88d55'
OUTLINE_HASH = '8e22f129b214c9a0d958a9c2467de8e9103acfc8c5887967f153d3600806946d'
CERT = '/opt/vpn-certbot/bin/certbot'
EXISTING = ('/etc/x-ui', '/usr/local/x-ui', '/etc/default/x-ui', '/usr/bin/x-ui',
            '/etc/systemd/system/x-ui.service', '/opt/outline', '/etc/danted.conf',
            '/etc/socks5-installer.user', '/root/socks5-credentials.txt',
            '/etc/vpn-panel', '/opt/vpn-panel', '/var/lib/vpn-panel',
            '/root/vpn-panel-credentials.txt', '/opt/vpn-control-tls',
            '/etc/systemd/system/vpn-control-tls.service', '/etc/letsencrypt',
            '/opt/vpn-certbot', '/var/lib/docker', '/etc/docker',
            '/etc/vpn-xui-tls', '/etc/systemd/system/vpn-xui-tls.service',
            '/etc/systemd/system/vpn-panel.service.d/20-xui-public.conf')
stage = 'preflight'


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def phase(name):
    global stage
    stage = name
    print('==>', name, flush=True)


def run(*cmd, data=None, cwd=None, timeout=120):
    return subprocess.run(cmd, check=True, text=True, input=data, capture_output=True,
                          timeout=timeout, cwd=cwd).stdout.strip()


def private(path, data):
    with open(path, 'x', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)


def preflight(ip, https):
    addr = ipaddress.IPv4Address(ip)
    require(addr.is_global and not addr.is_multicast and not addr.is_reserved,
            'Supply a public IPv4 address assigned to this server.')
    require(sys.platform == 'linux' and os.geteuid() == 0, 'Run on Linux as root.')
    release = platform.freedesktop_os_release()
    require(release.get('ID') == 'ubuntu' and release.get('VERSION_ID') in ('24.04', '26.04')
            and Path('/run/systemd/system').is_dir(), 'Ubuntu 24.04 or 26.04 with systemd required.')
    arch = run('dpkg', '--print-architecture')
    require(arch in XHASH, 'Supported CPUs: amd64 and arm64.')
    for path in EXISTING:
        require(not os.path.lexists(path), 'Existing installation detected: ' + path)
    for kind, name in [('passwd','mrn'), ('group','socks5users'), ('passwd','vpn-panel')]:
        require(subprocess.run(['getent', kind, name], capture_output=True).returncode == 2,
                'Account or group already present: ' + name)
    ports = {443, 8765, 60148, 56996, 50443, 50444}
    if https:
        ports.update([80, 8443, 8444])
    for line in run('ss', '-H', '-lntu').splitlines():
        p = line.split()[4].rsplit(':',1)[-1]
        require(not p.isdigit() or int(p) not in ports, 'Port already occupied: ' + p)
    require(all((ROOT/f).is_file() for f in ('panel_admin.py','panel/app.py','panel/panel.html',
            'panel/helper.py','panel/gateway.py','install-vpn-panel.sh','install.sh','xui_https.py')),
            'Incomplete checkout.')
    return arch


def fetch(url, dest, digest):
    run('curl','-fsSL','--proto','=https','--proto-redir','=https','--retry','3',
        '--max-time','420','-o',str(dest),url,timeout=1400)
    with dest.open('rb') as f:
        require(hashlib.file_digest(f,'sha256').hexdigest() == digest,
                'Upstream checksum mismatch: ' + dest.name)


def prepare(work, arch, https):
    phase('Ubuntu dependencies and verified downloads')
    os.environ.update(DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
    run('apt-get','update',timeout=900)
    run('apt-get','install','-y','--no-install-recommends','ca-certificates','curl',
        'openssl','docker.io','dante-server','python3-cryptography','python3-venv',
        'python3-pyotp','python3-pil','python3-qrcode','python3-fastapi','python3-uvicorn',
        'python3-jinja2','python3-itsdangerous','sudo',timeout=1500)
    run('systemctl','stop','danted')
    run('systemctl','enable','--now','docker')
    run('docker','info')
    fetch('https://raw.githubusercontent.com/OutlineFoundation/outline-server/'
          + OUTLINE_REV + '/src/server_manager/install_scripts/install_server.sh',
          work/'outline.sh',OUTLINE_HASH)
    fetch(f'https://github.com/MHSanaei/3x-ui/releases/download/{XVER}/x-ui-linux-{arch}.tar.gz',
          work/'xui.tgz',XHASH[arch])
    if https:
        run('python3','-m','venv','/opt/vpn-certbot')
        run('/opt/vpn-certbot/bin/pip','install','certbot==5.12.1',timeout=600)


def configure_outline(work, ip):
    phase('Outline and seven keys')
    run('bash', str(work/'outline.sh'), '--hostname',ip,'--api-port','50443',
        '--keys-port','50444',data='',cwd=work,timeout=900)
    access = Path('/opt/outline/access.txt')
    access.chmod(0o600)
    cfg = dict(s.split(':',1) for s in access.read_text().splitlines() if ':' in s)
    url = urlsplit(cfg['apiUrl'])
    require(url.hostname==ip and url.port==50443 and url.scheme=='https','Bad Outline metadata.')

    def api(method, suffix='', name=None):
        conn = http.client.HTTPSConnection('127.0.0.1',url.port,timeout=12,
                                            context=ssl._create_unverified_context())
        try:
            conn.connect()
            fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            require(secrets.compare_digest(fingerprint,cfg['certSha256'].lower()),
                    'Unexpected Outline certificate.')
            body = json.dumps({'name':name}) if name else None
            headers = {'Content-Type':'application/json'} if name else {}
            conn.request(method,url.path.rstrip('/')+'/access-keys'+suffix,body,headers)
            res = conn.getresponse()
            require(res.status in (200,201,204),'Outline API returned ' + str(res.status))
            raw = res.read()
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    keys = api('GET')['accessKeys']
    require(len(keys)==1, 'Expected one initial Outline key.')
    for i in range(1,8):
        key = keys[0] if i==1 else api('POST')
        api('PUT','/'+str(key['id'])+'/name',f'{i:02}')
    keys = api('GET')['accessKeys']
    require(len(keys)==7 and all(k['port']==50444 for k in keys)
            and {k['name'] for k in keys}=={f'{i:02}' for i in range(1,8)},
            'Outline verification failed.')


def inbound(priv, pub):
    clients = [dict(id=str(uuid.uuid4()),email=f'{i:02}',enable=True,
                    flow='xtls-rprx-vision',subId=secrets.token_hex(8),
                    limitIp=0,totalGB=0,expiryTime=0,reset=0) for i in range(1,10)]
    reality = dict(show=False,xver=0,target='www.microsoft.com:443',
                   serverNames=['www.microsoft.com'],privateKey=priv,
                   shortIds=[secrets.token_hex(8)],maxTimeDiff=0,
                   settings=dict(publicKey=pub,fingerprint='chrome',spiderX='/'))
    return dict(remark='VPN Control',enable=True,port=443,listen='',protocol='vless',
                settings=json.dumps(dict(clients=clients,decryption='none',fallbacks=[])),
                streamSettings=json.dumps(dict(network='tcp',security='reality',
                                               realitySettings=reality,tcpSettings={'header':{'type':'none'}})),
                sniffing=json.dumps(dict(enabled=True,destOverride=['http','tls','quic'])),
                allocate=json.dumps(dict(strategy='always',refresh=5,concurrency=3)))


def wait_port(port, seconds=45):
    for _ in range(seconds):
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=1):
                return
        except OSError:
            time.sleep(1)
    raise SystemExit(f'Service did not start on TCP {port}.')


def configure_xui(work, arch):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import base64
    phase('Local 3X-UI and nine VLESS REALITY clients')
    run('tar','--no-same-owner','-xzf',str(work/'xui.tgz'),'-C','/usr/local')
    for exe in ('x-ui','bin/xray-linux-'+arch):
        (XDIR/exe).chmod(0o755)
    run('install','-m','0644',str(XDIR/'x-ui.service.debian'),'/etc/systemd/system/x-ui.service')
    user, password, path = 'admin_'+secrets.token_hex(5), secrets.token_hex(20), secrets.token_hex(14)
    def cli(*args):
        return run('./x-ui',*args,cwd=XDIR)
    cli('migrate')
    out = cli('setting','-username',user,'-password',password,'-port','60148',
              '-webBasePath','/'+path+'/','-listenIP','127.0.0.1')
    require('Username and password updated successfully' in out, '3X-UI credential setup failed.')
    token = re.search(r'apiToken:\s+(\S+)',cli('setting','-getApiToken'))
    require(token, 'No 3X-UI API token returned.')
    db = Path('/etc/x-ui/x-ui.db')
    require(db.is_file(), '3X-UI database missing.')
    with sqlite3.connect(db) as sql:
        for name,value in [('webListen','127.0.0.1'),('webPort','60148'),
                           ('webBasePath','/'+path+'/'),('subEnable','false')]:
            sql.execute('DELETE FROM settings WHERE key=?',(name,))
            sql.execute('INSERT INTO settings(key,value) VALUES (?,?)',(name,value))
    sql.close()
    private('/etc/x-ui/install-result.env',f'XUI_USERNAME={user}\nXUI_PASSWORD={password}\n'
            f'XUI_PANEL_PORT=60148\nXUI_WEB_BASE_PATH=/{path}/\nXUI_API_TOKEN={token[1]}\n')
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now','x-ui')
    wait_port(60148)
    key = X25519PrivateKey.generate()
    def encode(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip('=')
    payload = inbound(encode(key.private_bytes_raw()),encode(key.public_key().public_bytes_raw()))
    conn = http.client.HTTPConnection('127.0.0.1',60148,timeout=30)
    try:
        conn.request('POST','/'+path+'/panel/api/inbounds/add',json.dumps(payload),
                     {'Content-Type':'application/json','Authorization':'Bearer '+token[1]})
        res = conn.getresponse()
        require(res.status==200 and json.load(res).get('success') is True,
                '3X-UI rejected inbound creation.')
    finally:
        conn.close()
    run('systemctl','restart','x-ui')
    wait_port(60148)
    wait_port(443)


def dante_config(interface):
    require(re.fullmatch(r'[A-Za-z0-9_.-]+', interface), 'Invalid default network interface.')
    return f"""logoutput: syslog
internal: 0.0.0.0 port = 56996
external: {interface}
clientmethod: none
socksmethod: username
user.privileged: root
user.unprivileged: nobody
client pass {{
    from: 0.0.0.0/0 to: 0.0.0.0/0
}}
socks pass {{
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: connect
    socksmethod: username
    user: mrn
}}
"""


def configure_socks(ip):
    phase('Dante SOCKS5')
    interface = json.loads(run('ip','-j','-4','route','get','1.1.1.1'))[0]['dev']
    password = secrets.token_hex(20)
    run('groupadd','--system','socks5users')
    run('useradd','--system','--no-create-home','-g','socks5users','-s','/usr/sbin/nologin','mrn')
    run('chpasswd',data=f'mrn:{password}\n')
    private('/etc/socks5-installer.user','mrn\n')
    auth = f'mrn:{password}@{ip}:56996'
    private('/root/socks5-credentials.txt', f'SOCKS_HOST={ip}\nSOCKS_PORT=56996\n'
            f'SOCKS_USER=mrn\nSOCKS_PASSWORD={password}\n'
            f'SOCKS5_URL=socks5://{auth}\nSOCKS5H_URL=socks5h://{auth}\n')
    Path('/etc/danted.conf').write_text(dante_config(interface))
    run('/usr/sbin/danted','-V','-f','/etc/danted.conf')
    run('systemctl','enable','--now','danted')
    wait_port(56996)
    with socket.create_connection(('127.0.0.1',56996),timeout=10) as sock:
        with sock.makefile('rb') as reply:
            sock.sendall(b'\x05\x01\x02')
            require(reply.read(2)==b'\x05\x02','Dante does not require username authentication.')
            sock.sendall(b'\x01\x03mrn'+bytes([len(password)])+password.encode())
            require(reply.read(2)==b'\x01\x00','Dante authentication failed.')


def verify_snapshot(snapshot):
    require(not snapshot.get('errors'), 'Panel integration error: '+
            ', '.join(snapshot.get('errors',{})))
    for field,count,prefix in [('outline_clients',7,'ss://'),('v2ray_clients',9,'vless://')]:
        urls = [row['url'] for row in snapshot[field]]
        require(len(urls)==len(set(urls))==count and all(x.startswith(prefix) for x in urls),
                'Unexpected client inventory: '+field)


def certify(ip):
    phase('IP certificate and HTTPS')
    run(CERT,'certonly','--standalone','--preferred-profile','shortlived',
        '--ip-address',ip,'--non-interactive','--agree-tos','--register-unsafely-without-email',
        '--keep-until-expiring',timeout=480)
    folder = Path('/etc/letsencrypt/live') / ip
    run('bash','install.sh','https',ip,str(folder/'fullchain.pem'),str(folder/'privkey.pem'),
        cwd=ROOT,timeout=240)
    run('bash','install.sh','xui-https',ip,str(folder/'fullchain.pem'),str(folder/'privkey.pem'),
        cwd=ROOT,timeout=2400)
    run('systemctl','is-active','vpn-control-tls','vpn-cert-renew.timer','vpn-xui-tls')
    run('curl','--noproxy','*','-fsS','--connect-to',f'{ip}:8443:127.0.0.1:8443',
        f'https://{ip}:8443/login','-o','/dev/null')


def ask_admin():
    return runpy.run_path(str(ROOT/'panel_admin.py'))['prompt']()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ip',help='Public IPv4 of the new Ubuntu 24.04 or 26.04 host')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--agree-tos', action='store_true',help="Accept Let's Encrypt terms and install HTTPS")
    modes.add_argument('--local-only',action='store_true',help='Keep VPN Control on loopback only')
    parser.add_argument('--check', action='store_true',help='Read-only preflight')
    args = parser.parse_args()
    arch = preflight(args.ip, args.agree_tos)
    if args.check:
        print('Preflight passed. External port reachability is not checked.')
        return
    auth = ask_admin()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='vpn-install-',dir='/root') as tmp:
        work = Path(tmp)
        prepare(work,arch,args.agree_tos)
        configure_outline(work,args.ip)
        configure_xui(work,arch)
        configure_socks(args.ip)
        phase('VPN Control and authentication self-test')
        run('bash','install.sh','panel','--prepared',data=json.dumps(auth),cwd=ROOT,timeout=1200)
        run('python3','test.py',cwd=ROOT)
        run('bash','install.sh','check',cwd=ROOT)
        run('systemctl','is-active','vpn-panel')
        snapshot = run('sudo','-u','vpn-panel','--','sudo','-n','/usr/local/sbin/vpn-panel-helper',
                       data='{"action":"snapshot"}',timeout=90)
        verify_snapshot(json.loads(snapshot))
        if args.agree_tos:
            certify(args.ip)
    print('Verified 7 Outline keys, 9 VLESS configurations and SOCKS5 authentication.')
    print('Panel:', f'https://{args.ip}:8443/' if args.agree_tos else 'http://127.0.0.1:8765/ via SSH')
    print('VPN Control username: admin (use the password you chose)')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(f'{stage} failed: {Path(e.cmd[0]).name} exited with status {e.returncode}. '
                 'Check service logs privately. Do not retry fresh on a partial installation.')
    except Exception as e:
        sys.exit(f'{stage} failed ({type(e).__name__}). Check host and service logs privately.')
