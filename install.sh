#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-check}" in
fresh)
 shift
 exec /usr/bin/python3 -I fresh.py "$@"
 ;;
check)
 for f in /opt/outline/access.txt /etc/x-ui/install-result.env /root/socks5-credentials.txt /etc/socks5-installer.user; do
   test -s "$f" || { echo "Missing $f"; exit 1; }
 done
 python3 -m compileall -q panel
 systemctl is-active docker x-ui danted
 ;;
panel) shift; bash install-vpn-panel.sh "$@" ;;
xui-https) shift; exec /usr/bin/python3 -I xui_https.py "$@" ;;
https)
 test "$#" = 4 || { echo 'https SERVER_IP FULLCHAIN KEY'; exit 2; }
 test "$(id -u)" = 0
 systemctl is-active --quiet vpn-panel
 python3 - "$2" <<'PY'
import ipaddress,sys
for x in sys.argv[1:]:
 assert str(ipaddress.IPv4Address(x))==x
PY
 test -f "$3" && test -f "$4"
 [[ $3 =~ ^/[a-zA-Z0-9_./-]+$ && $4 =~ ^/[a-zA-Z0-9_./-]+$ ]] || exit 2
 openssl x509 -in "$3" -checkend 300 -noout
 openssl verify -verify_ip "$2" -untrusted "$3" "$3"
 python3 - "$3" "$4" <<'PY'
import ssl,sys
ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(*sys.argv[1:])
PY
 unit=/etc/systemd/system/vpn-control-tls.service
 test ! -e "$unit"
 test -z "$(ss -H -ltn 'sport = :8443')"
 install -d -m 755 /opt/vpn-control-tls
 install -m 644 panel/gateway.py /opt/vpn-control-tls/
 cat > "$unit" <<UNIT
[Unit]
Description=VPN Control HTTPS proxy
After=network.target vpn-panel.service
Wants=vpn-panel.service
[Service]
DynamicUser=yes
WorkingDirectory=/opt/vpn-control-tls
LoadCredential=cert:$3
LoadCredential=key:$4
Environment=SERVER_IP=$2
ExecStart=/usr/bin/python3 -m uvicorn gateway:app --host 0.0.0.0 --port 8443 --no-proxy-headers --ssl-certfile %d/cert --ssl-keyfile %d/key --no-access-log
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
 trap 'systemctl disable --now vpn-control-tls || true; unlink "$unit"; systemctl daemon-reload' ERR
 systemctl daemon-reload
 systemctl enable --now vpn-control-tls
 curl --noproxy '*' --retry 5 --retry-connrefused --max-time 5 --connect-to "$2:8443:127.0.0.1:8443" -fsS -D - "https://$2:8443/login" -o /dev/null | grep -qi '^set-cookie:.*secure'
 cat > /etc/systemd/system/vpn-cert-renew.service <<UNIT
[Unit]
Description=Renew VPN Control IP certificate
[Service]
Type=oneshot
ExecStart=/opt/vpn-certbot/bin/certbot renew --cert-name $2 --quiet --deploy-hook "/usr/bin/systemctl restart vpn-control-tls"
UNIT
 cat > /etc/systemd/system/vpn-cert-renew.timer <<UNIT
[Unit]
Description=Check VPN certificate every 6 hours
[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=600
Persistent=true
[Install]
WantedBy=timers.target
UNIT
 systemctl daemon-reload
 systemctl enable --now vpn-cert-renew.timer
 trap - ERR
 echo "https://$2:8443/"
 ;;
*) exit 2 ;;
esac
