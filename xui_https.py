"""Expose only the existing loopback 3X-UI web UI through an isolated HTTPS proxy."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys

UNIT = Path('/etc/systemd/system/vpn-xui-tls.service')
CONFIG = Path('/etc/vpn-xui-tls/nginx.conf')
DROPIN = Path('/etc/systemd/system/vpn-panel.service.d/20-xui-public.conf')
PUBLIC_PORT = 8444


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def run(*args, timeout=120):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=timeout).stdout.strip()


def public_ip(value):
    addr = ipaddress.IPv4Address(value)
    require(addr.is_global and not addr.is_multicast and not addr.is_reserved,
            'Supply a public IPv4 address.')
    return str(addr)


def parse_upstream(data):
    values = dict(line.split('=', 1) for line in data.splitlines() if '=' in line)
    port = int(values['XUI_PANEL_PORT'])
    path = values['XUI_WEB_BASE_PATH'].strip('/')
    require(1 <= port <= 65535 and port != PUBLIC_PORT, 'Invalid upstream port.')
    require(re.fullmatch(r'[A-Za-z0-9]+', path), 'Unsupported 3X-UI web base path.')
    return port, path


def validate_loopback(listeners, port):
    addresses = [line.split()[3] for line in listeners.splitlines() if line.strip()]
    require(f'127.0.0.1:{port}' in addresses and
            all(a in (f'127.0.0.1:{port}', f'[::1]:{port}') for a in addresses),
            '3X-UI must listen only on loopback; refusing public proxy setup.')


def nginx_config(ip, port, path):
    return f'''# Managed by VPN-Auto-Deploy; contains the private 3X-UI web base path.
daemon off;
worker_processes 1;
pid /run/vpn-xui-tls/nginx.pid;
lock_file /run/vpn-xui-tls/nginx.lock;
error_log stderr warn;
events {{ worker_connections 512; }}
http {{
    access_log off;
    client_body_temp_path /run/vpn-xui-tls/client_body;
    proxy_temp_path /run/vpn-xui-tls/proxy;
    fastcgi_temp_path /run/vpn-xui-tls/fastcgi;
    uwsgi_temp_path /run/vpn-xui-tls/uwsgi;
    scgi_temp_path /run/vpn-xui-tls/scgi;
    server_tokens off;
    map $http_upgrade $connection_upgrade {{
        default upgrade;
        '' close;
    }}
    # v3.12.0 uses the 3x-ui session cookie. Never forward VPN Control cookies.
    map $http_cookie $xui_cookie {{
        default "";
        "~(?:^|;[ ]*)(3x-ui=[^;]+)" $1;
    }}
    server {{
        listen 0.0.0.0:{PUBLIC_PORT} ssl;
        server_name {ip};
        ssl_certificate /run/credentials/vpn-xui-tls.service/cert;
        ssl_certificate_key /run/credentials/vpn-xui-tls.service/key;
        ssl_protocols TLSv1.2 TLSv1.3;
        if ($http_host != "{ip}:{PUBLIC_PORT}") {{ return 421; }}
        add_header Strict-Transport-Security "max-age=86400" always;
        location = /{path} {{ return 308 /{path}/; }}
        location ^~ /{path}/ {{
            proxy_pass http://127.0.0.1:{port};
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-Host $http_host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Cookie $xui_cookie;
            proxy_cookie_flags 3x-ui secure httponly samesite=strict;
            proxy_redirect http://127.0.0.1:{port}/ https://{ip}:{PUBLIC_PORT}/;
            proxy_redirect http://{ip}:{PUBLIC_PORT}/ https://{ip}:{PUBLIC_PORT}/;
            proxy_read_timeout 3600s;
            client_max_body_size 16m;
        }}
        location / {{ return 404; }}
    }}
}}
'''


def service_config(cert, key):
    return f'''[Unit]
Description=3X-UI isolated HTTPS reverse proxy
After=network.target x-ui.service vpn-control-tls.service
Requires=vpn-control-tls.service
PartOf=vpn-control-tls.service
[Service]
DynamicUser=yes
RuntimeDirectory=vpn-xui-tls
RuntimeDirectoryMode=0750
LoadCredential=config:{CONFIG}
LoadCredential=cert:{cert}
LoadCredential=key:{key}
ExecStartPre=/usr/sbin/nginx -t -e stderr -p /run/vpn-xui-tls/ -c %d/config
ExecStart=/usr/sbin/nginx -e stderr -p /run/vpn-xui-tls/ -c %d/config
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
'''


def exclusive_file(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as f:
        os.fchmod(f.fileno(), mode)
        f.write(content)


def install(ip, certificate, private_key):
    require(sys.platform == 'linux' and os.geteuid() == 0, 'Run on Linux as root.')
    ip = public_ip(ip)
    cert, key = str(certificate), str(private_key)
    require(all(re.fullmatch(r'/[A-Za-z0-9_./-]+', f) and Path(f).is_file()
                for f in (cert, key)), 'Certificate and key paths must be absolute.')
    for service in ('vpn-panel', 'vpn-control-tls', 'x-ui'):
        run('systemctl', 'is-active', service)
    require(all(not os.path.lexists(p) for p in (UNIT, CONFIG, DROPIN)),
            '3X-UI HTTPS configuration already exists; no files changed.')
    require(not run('ss', '-H', '-ltn', 'sport = :8444'), 'Port 8444 is occupied.')
    port, path = parse_upstream(Path('/etc/x-ui/install-result.env').read_text())
    validate_loopback(run('ss', '-H', '-ltn', f'sport = :{port}'), port)
    run('curl', '--noproxy', '*', '-fsS', '--max-time', '10',
        f'http://127.0.0.1:{port}/{path}/', '-o', '/dev/null')
    run('openssl', 'x509', '-in', cert, '-checkend', '300', '-noout')
    run('openssl', 'verify', '-verify_ip', ip, '-untrusted', cert, cert)
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    # An absent distribution NGINX service must not take port 80 from Certbot.
    # Do not alter an existing NGINX installation.
    if not Path('/usr/sbin/nginx').exists():
        run('systemctl', 'mask', 'nginx.service')
        os.environ['DEBIAN_FRONTEND'] = 'noninteractive'
        run('apt-get', 'update', timeout=900)
        run('apt-get', 'install', '-y', '--no-install-recommends', 'nginx', timeout=1200)
    require(Path('/usr/sbin/nginx').is_file(), 'NGINX executable not found.')
    created = []
    try:
        exclusive_file(CONFIG, nginx_config(ip, port, path), 0o600)
        created.append(CONFIG)
        exclusive_file(UNIT, service_config(cert, key), 0o644)
        created.append(UNIT)
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', '--now', 'vpn-xui-tls')
        # Test the HTTPS path, certificate, and upstream without revealing its secret path.
        run('curl', '--noproxy', '*', '--retry', '5', '--retry-connrefused',
            '--max-time', '10', '-fsSL', '--max-redirs', '3', '--connect-to',
            f'{ip}:{PUBLIC_PORT}:127.0.0.1:{PUBLIC_PORT}',
            f'https://{ip}:{PUBLIC_PORT}/{path}/', '-o', '/dev/null')
        exclusive_file(DROPIN, f'[Service]\nEnvironment=VPN_XUI_PUBLIC_IP={ip}\n', 0o644)
        created.append(DROPIN)
        run('systemctl', 'daemon-reload')
        run('systemctl', 'restart', 'vpn-panel')
        run('curl', '--noproxy', '*', '--retry', '5', '--retry-connrefused',
            '--max-time', '5', '-fsS', 'http://127.0.0.1:8765/login', '-o', '/dev/null')
        print('3X-UI HTTPS proxy verified locally. Reload VPN Control to see the new link.')
        print('Allow TCP 8444 in the provider firewall if needed. External reachability is not tested.')
    except BaseException:
        if UNIT in created:
            subprocess.run(['systemctl', 'disable', '--now', 'vpn-xui-tls'],
                           capture_output=True)
        for f in reversed(created):
            f.unlink(missing_ok=True)
        subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)
        if DROPIN in created:
            subprocess.run(['systemctl', 'restart', 'vpn-panel'], capture_output=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ip')
    parser.add_argument('fullchain', nargs='?')
    parser.add_argument('key', nargs='?')
    args = parser.parse_args()
    try:
        ip = public_ip(args.ip)
        require(bool(args.fullchain) == bool(args.key), 'Supply both certificate files or neither.')
        folder = Path('/etc/letsencrypt/live') / ip
        install(ip, args.fullchain or folder / 'fullchain.pem',
                args.key or folder / 'privkey.pem')
    except (RuntimeError, ValueError, KeyError) as e:
        # Do not print installation values or the private base path.
        if isinstance(e, RuntimeError):
            sys.exit(str(e))
        sys.exit('Invalid 3X-UI configuration or server IP.')
    except (OSError, subprocess.SubprocessError) as e:
        sys.exit(f'3X-UI HTTPS setup failed ({type(e).__name__}). Check service logs privately.')


if __name__ == '__main__':
    main()
