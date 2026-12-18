#!/usr/bin/env bash
# Install the localhost-only VPN Control panel on an existing VPN stack.
set -Eeuo pipefail
umask 077
[[ $(id -u) == 0 ]] || { echo 'Run as root.' >&2; exit 1; }
BASE="$(cd -- "$(dirname -- "$0")" && pwd)"
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || { echo 'Ubuntu 24.04 required.' >&2; exit 1; }
for f in /opt/outline/access.txt /etc/x-ui/install-result.env /root/socks5-credentials.txt /etc/socks5-installer.user "$BASE/panel/app.py" "$BASE/panel/helper.py" "$BASE/panel/panel.html"; do
    [[ -s $f ]] || { echo "Required file missing: $f" >&2; exit 1; }
done
if ss -H -ltn 'sport = :8765' | grep -q . && ! systemctl is-active --quiet vpn-panel; then
    echo 'Port 8765 is already occupied.' >&2; exit 1
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3-pyotp python3-qrcode python3-pil python3-fastapi python3-uvicorn python3-jinja2 python3-itsdangerous sudo curl
if ! id vpn-panel >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin vpn-panel
fi
[[ $(id -u vpn-panel) != 0 ]] || exit 1
install -d -m 0755 -o root -g root /opt/vpn-panel
install -d -m 0750 -o root -g vpn-panel /etc/vpn-panel
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
install -m 0755 -o root -g root "$BASE/panel/helper.py" /usr/local/sbin/vpn-panel-helper
install -m 0644 -o root -g root "$BASE/panel/app.py" /opt/vpn-panel/app.py
install -m 0644 -o root -g root "$BASE/panel/panel.html" /opt/vpn-panel/panel.html
printf '%s\n' 'vpn-panel ALL=(root) NOPASSWD: /usr/local/sbin/vpn-panel-helper ""' > "$WORK/sudoers"
chmod 0440 "$WORK/sudoers"
visudo -cf "$WORK/sudoers"
install -m 0440 -o root -g root "$WORK/sudoers" /etc/sudoers.d/vpn-panel
python3 - <<'PY'
import hashlib, json, secrets
from pathlib import Path
cfg = Path('/etc/vpn-panel/auth.json')
creds = Path('/root/vpn-panel-credentials.txt')
if cfg.exists() != creds.exists():
    raise SystemExit('Incomplete existing panel authentication files. Repair before rerunning.')
if not cfg.exists():
    username = 'vpn_' + secrets.token_hex(6)
    password = secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    auth = {'username': username, 'salt': salt.hex(),
            'password_hash': hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000).hex(),
            'session_key': secrets.token_urlsafe(48)}
    cfg.write_text(json.dumps(auth))
    creds.write_text(f'Panel URL (SSH tunnel): http://127.0.0.1:8765/\nUsername: {username}\nPassword: {password}\n')
PY
chown root:vpn-panel /etc/vpn-panel/auth.json
chmod 0640 /etc/vpn-panel/auth.json
chown root:root /root/vpn-panel-credentials.txt
chmod 0600 /root/vpn-panel-credentials.txt
runuser -u vpn-panel -- /usr/bin/sudo -n /usr/local/sbin/vpn-panel-helper <<<'{"action":"snapshot"}' >/dev/null
runuser -u vpn-panel -- /usr/bin/python3 -c 'import fastapi, uvicorn, jinja2, itsdangerous'
cat > "$WORK/vpn-panel.service" <<'UNIT'
[Unit]
Description=VPN Control local management panel
After=network.target docker.service x-ui.service danted.service
[Service]
Type=simple
StateDirectory=vpn-panel
StateDirectoryMode=0700
User=vpn-panel
Group=vpn-panel
WorkingDirectory=/opt/vpn-panel
ExecStart=/usr/bin/python3 -m uvicorn app:app --host 127.0.0.1 --port 8765 --no-access-log --workers 1
Restart=on-failure
RestartSec=3
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
install -m 0644 -o root -g root "$WORK/vpn-panel.service" /etc/systemd/system/vpn-panel.service
systemctl daemon-reload
systemctl enable vpn-panel
systemctl restart vpn-panel
ready=0
for i in {1..20}; do
    if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8765/login >/dev/null; then ready=1; break; fi
    sleep 1
done
if [[ $ready != 1 ]]; then
    systemctl status vpn-panel --no-pager || true
    exit 1
fi
printf '\n=== VPN CONTROL v0.3 ===\n'

printf 'Forward local TCP 8765 to remote 127.0.0.1:8765 over SSH.\n'
printf 'For 3X-UI, separately forward its panel port to remote localhost.\n'
printf 'Credentials file: /root/vpn-panel-credentials.txt (private)\n'
printf 'No UFW rules or existing VPN service settings were changed.\n'
