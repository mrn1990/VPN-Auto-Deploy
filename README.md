# VPN-Auto-Deploy

VPN Control **0.3** adds optional Google Authenticator verification and a separate HTTPS endpoint for an existing Ubuntu 24.04 VPN server. It does not provision Outline, 3X-UI/Xray or Dante on a fresh machine.

## Install or upgrade the panel

Run the following on the server as root from a trusted checkout. Back up the current panel files and configuration first. The installer preserves an existing matched authentication and credentials file pair. Upgrading signs out existing sessions.

```sh
git clone https://github.com/mrn1990/VPN-Auto-Deploy.git
cd VPN-Auto-Deploy
bash install.sh check
bash install.sh panel
python3 test.py
```

The check expects the existing service configuration and active Docker, x-ui and danted units. The test uses a temporary account and temporary storage. The panel binds to `127.0.0.1:8765`. For private access, forward this port over SSH and open `http://127.0.0.1:8765/` locally. Keep `/root/vpn-panel-credentials.txt` private.

The dashboard displays server resources, Outline keys, VLESS links and SOCKS5 settings. Manage Outline keys in Outline Manager and V2Ray clients in 3X-UI. Forward the 3X-UI port separately. The HTTPS endpoint below covers VPN Control only.

## Optional two-step verification

Sign in with the existing username and password. Open **Google Authenticator → Set up**, confirm the password, scan the private QR code and enter a six-digit code within five minutes. Verification stays off until a valid code is confirmed. Use a fresh code on every sign-in. Disabling requires the password and a fresh code.

Use one application worker. Keep the system clock synchronized. Preserve `/var/lib/vpn-panel/totp.json` and `/etc/vpn-panel/auth.json` in protected backups. Never share setup QR codes, passwords, private keys or client links.

## HTTPS on a public IPv4 address

For a new HTTPS installation, replace the example IP with the server's public IPv4. TCP 80 must be available to Certbot during validation and renewal. TCP 8443 serves the panel. This leaves 443 available to Xray. The installer does not change firewall rules. Review the [Let's Encrypt subscriber agreement](https://letsencrypt.org/repository/) before requesting a publicly logged certificate.

```sh
IP=192.0.2.1
apt-get install -y python3-venv
python3 -m venv /opt/vpn-certbot
/opt/vpn-certbot/bin/pip install 'certbot>=5.4'
/opt/vpn-certbot/bin/certbot certonly --standalone --preferred-profile shortlived --ip-address "$IP"
bash install.sh https "$IP" "/etc/letsencrypt/live/$IP/fullchain.pem" "/etc/letsencrypt/live/$IP/privkey.pem"
systemctl status vpn-control-tls vpn-cert-renew.timer
```

Open `https://<server-ip>:8443/`. The renewal timer checks every six hours and restarts the HTTPS service after renewal. For an existing installation, use `bash install.sh panel` to upgrade the local panel. The HTTPS installer is for initial setup only.

To stop public HTTPS and its renewal timer while retaining local access, run `systemctl disable --now vpn-cert-renew.timer vpn-control-tls`. Review 3X-UI exposure separately. SOCKS5 itself does not encrypt credentials.
