# VPN-Auto-Deploy

## Fresh Ubuntu 24.04 / 26.04 installation

Use a **new, disposable Ubuntu Server 24.04 or 26.04 VPS** (amd64 or arm64, systemd, system Python 3, iproute2, Ubuntu Universe and a public IPv4). This is a first-install path, not an upgrade. Both releases are accepted by the installer, but Ubuntu 26.04 dependency compatibility and end-to-end provisioning have not yet been validated on a clean VPS. Keep console access and take a snapshot before starting.

Run as root, replacing the example address with the new server's actual public IPv4. Review the [Let’s Encrypt terms](https://letsencrypt.org/repository/) first. The HTTPS command accepts those terms, requests a publicly logged IP certificate without a contact email and makes VPN Control reachable from the internet. Use `--local-only` instead of `--agree-tos` to skip public HTTPS and certificate registration.

```bash
apt-get update && apt-get install -y git ca-certificates && git clone --depth 1 https://github.com/mrn1990/VPN-Auto-Deploy.git /root/VPN-Auto-Deploy && bash /root/VPN-Auto-Deploy/install.sh fresh 192.0.2.1 --agree-tos
```

From an existing trusted checkout, the shorter command is `bash install.sh fresh PUBLIC_IPV4 --agree-tos`. Append `--check` for preflight only. The installer refuses recognized existing installations, conflicting port bindings and account collisions. It does not change the SSH port, configure swap or relax firewall rules. Docker manages its own networking.

| Component | New installation defaults |
| --- | --- |
| Outline | Seven named keys (01–07) on TCP/UDP 50444. Management API on TCP 50443. Restrict its network access to trusted administrators. |
| 3X-UI v3.12.0 / Xray | Nine VLESS TCP REALITY profiles (01–09) on TCP 443. Administration remains on 127.0.0.1:60148; HTTPS mode adds an isolated TLS proxy on TCP 8444. |
| Dante | Authenticated TCP SOCKS5 on 56996. Restrict to trusted clients. SOCKS5 does not encrypt credentials. |
| VPN Control 0.3 | Local TCP 8765. Optional Google Authenticator enrollment after login. |
| HTTPS mode | VPN Control on TCP 8443 and 3X-UI on TCP 8444, plus inbound TCP 80 for certificate issuance and renewal. Keep TCP 80 free. |

Allow required traffic in the provider firewall. No external reachability test is performed. Downloads need access to Ubuntu repositories, GitHub, PyPI, Docker Hub and Quay. The Outline installer and 3X-UI archives are checksum verified. Outline uses its upstream container update policy.

The installer checks Outline inventory, Xray's listening port, SOCKS5 authentication, the management bridge, panel self-tests and (when requested) HTTPS with the renewal timer. It does not test client traffic from another network. Use an interactive terminal. Before provisioning, choose and confirm the password for VPN Control user `admin`. There is no character composition rule. Only a salted verifier is retained. The private account note does not contain your chosen password. Open `https://PUBLIC_IPV4:8443/` or use the SSH tunnel below. Never post credentials or the contents of the Outline and 3X-UI installation files.

**Failure handling:** Installation is not transactional. If a stage fails, earlier services may remain active. Inspect the reported stage and private service logs. For a full retry restore the clean snapshot first. If only certificate issuance failed, correct port 80 or DNS/network access and follow the HTTPS steps below without recreating users or keys.

Run `python3 test_fresh.py` for offline tests. On a new test VPS, verify access from an external client, restart the VPS and repeat the service checks before relying on it.

## Install or upgrade only the panel on an existing stack

Run the following on the server as root from a trusted checkout. Back up the current panel files and configuration first. The installer preserves an existing matched authentication and credentials file pair. Upgrading signs out existing sessions.

```sh
git clone https://github.com/mrn1990/VPN-Auto-Deploy.git
cd VPN-Auto-Deploy
bash install.sh check
bash install.sh panel
python3 test.py
```

The check expects the existing service configuration and active Docker, x-ui and danted units. The test uses a temporary account and temporary storage. The panel binds to `127.0.0.1:8765`. For private access, forward this port over SSH and open `http://127.0.0.1:8765/` locally. Keep `/root/vpn-panel-credentials.txt` private.

The dashboard displays server resources, Outline keys, VLESS links and SOCKS5 settings. Manage Outline keys in Outline Manager and V2Ray clients in 3X-UI. In local-only mode forward the 3X-UI port separately. In HTTPS mode the authenticated dashboard links to 3X-UI through its separate TLS endpoint on TCP 8444, while the upstream HTTP port stays loopback-only.

### Existing installations and login errors

Run `git pull --ff-only && bash install.sh panel` as root from this checkout to apply the browser login fix without changing credentials. To switch an existing panel to **admin** and choose a new password instead, run `git pull --ff-only && bash install.sh panel --reset-admin`. The latter replaces the previous credential note, rotates the session key and retains any active Google Authenticator setting. Neither command reruns fresh provisioning. Close any old login form and load the HTTPS login page again.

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

Open `https://<server-ip>:8443/`. The renewal timer checks every six hours and restarts the HTTPS service after renewal. The initial HTTPS installer is for first setup only. To also enable 3X-UI HTTPS on a server where VPN Control HTTPS already works, follow the upgrade below.

To stop public HTTPS and its renewal timer while retaining local access, run `systemctl disable --now vpn-cert-renew.timer vpn-control-tls vpn-xui-tls` (omit vpn-xui-tls if not installed). SOCKS5 itself does not encrypt credentials.

### Upgrade an existing HTTPS installation: direct 3X-UI access

This is a one-time upgrade, not fresh provisioning. Take a snapshot or back up the existing panel configuration first. It leaves Outline, Xray, Dante and the 3X-UI HTTP listener unchanged. The isolated NGINX service uses the existing trusted IPv4 certificate and restarts with VPN Control TLS after certificate renewal. The distribution default NGINX unit is masked when NGINX is newly installed so it does not occupy TCP 80. Existing NGINX installations are not reconfigured.

```bash
IP=192.0.2.1  # replace with your public server IP
git pull --ff-only
python3 test_xui_https.py
bash install.sh panel
bash install.sh xui-https "$IP"
```

The command validates the local upstream and the existing certificate and verifies the new TLS endpoint locally before writing the dashboard's public address. Custom certificate paths may be supplied as two additional absolute arguments. Allow inbound TCP 8444 in your cloud firewall and host firewall if necessary; restrict administrative access to trusted client addresses where possible. Reload VPN Control and choose **Open 3X-UI securely via HTTPS**, then sign in using its own credentials. The link uses the public IP and the configured private web base path. TCP 60148 must remain loopback-only. External reachability and browser login must be verified from a client; setup does not automatically expose the port through firewalls.

If upgrading fails, inspect `journalctl -u vpn-xui-tls` privately. The installer removes its new unit, configuration and panel drop-in on failure; installed NGINX packages and the default-unit mask can remain. Do not share the generated NGINX configuration (it contains the 3X-UI web base path).

## Change the SOCKS5 password

Open **SOCKS5 management → Change password**, enter the same new password twice and select **Save password**. Use printable text up to 255 UTF-8 bytes. The separate **Generate random password** button still creates a random password. Both actions update the restricted Dante account and the root-only credentials file, including both connection URLs. Treat this file as data, never as a shell script. Update client settings for future connections. The panel login and other VPN profiles are unchanged.

For an existing installation, run `git pull --ff-only && bash install.sh panel` in the project directory as root. This restarts VPN Control and preserves its login.

## Import an Outline or V2Ray connection on mobile

Expand the chosen connection and click **Show QR Code** next to its copy button. Scan it in a compatible mobile client. Confirm the client name above the QR before importing. Close with **Close**, Escape or a click outside. Each QR contains the full private connection URL. The panel generates the image locally without contacting an external QR service. Use the copy button if your mobile client does not offer scanning.
