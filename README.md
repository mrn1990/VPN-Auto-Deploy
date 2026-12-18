# VPN-Auto-Deploy

Private Ubuntu 24.04 project for Outline, 3X-UI/Xray, Dante SOCKS5 and VPN Control.

## VPN Control v0.1 (existing configured server)

Clone the private repository with an authorized GitHub credential. For HTTPS cloning, use a fine-grained token limited to this repository with read-only Contents access, entered at the password prompt, never in the command or URL.

    git -c credential.helper= clone https://github.com/mrn1990/VPN-Auto-Deploy.git
    cd VPN-Auto-Deploy
    sudo bash install-vpn-panel.sh

The installer generates a random admin username/password, stored in /root/vpn-panel-credentials.txt (mode 600). It binds only to 127.0.0.1:8765 and does not change UFW or existing VPN settings.

Configure Termius local port forwarding over the existing SSH host: local 127.0.0.1:8765 to remote 127.0.0.1:8765. Open http://127.0.0.1:8765/ in the local browser. Forward the 3X-UI panel port separately for its link.

Features: live service and resource snapshot, Outline Manager JSON and access keys, VLESS links and 3X-UI link, SOCKS5 credentials, password rotation and service restart. Outline key management remains in Outline Manager; V2Ray editing remains in 3X-UI.

## Defaults
- SSH: 46996; swap: 2 GiB; UFW activation omitted.
- Outline keys: Mohammad, SH, BAB, Mad Aki, B SH, M SH, M Azar.
- V2Ray clients: Mohammad-iPhone, Mohammad-TV, Mohammad-Windows, SH, BAB, Mad-Aki, B-SH, M-SH, M-Azar; VLESS REALITY TCP 443.
- SOCKS5: mrn, TCP 56996.

## Status and security

Panel prototype committed. Live installation testing and fresh-server full automation remain pending. Public HTTPS, QR codes, integrated Outline key management and backup/restore are not implemented.

Never commit generated passwords, API tokens, access keys, databases or reports. Do not expose the local panel via public HTTP. Existing 3X-UI HTTP exposure and previously disclosed credentials must be secured and rotated separately. SOCKS5 credentials are not encrypted by SOCKS5 itself. The installation-time 3X-UI credentials may become stale after rotation.
