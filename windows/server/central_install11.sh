#!/bin/bash
set -euo pipefail
test "$(id -u)" = 0
cd "$(dirname "$0")"
dir=/usr/local/lib/fg-central
unit=/etc/systemd/system/fg-panel.service
test ! -e "$unit" && test ! -e "$dir/deps" || exit 2
systemctl is-active fg-central fg-d9
sha256sum -c panel.sha256
for f in central.py central_api.py central_trust.py d9.py; do cmp "$f" "$dir/$f"; done
deb=python3-waitress_3.0.2-2_all.deb
echo "f59df0812cb6b1ab34443afe05047d917d5dbce0a26687e26d7f8118674a9035  $deb" | sha256sum -c -
tailscale serve status | grep -F 'tailnet only'
tailscale serve status | grep -F '/ proxy http://127.0.0.1:27443'
if tailscale serve status | grep -F /central; then exit 3; fi
umask 022
dpkg-deb -x "$deb" "$dir/deps"
install -m644 central_portal.py central_web.py central.{html,css,js} "$dir/"
install -m644 central_panel.service "$unit"
systemctl daemon-reload
systemctl enable --now fg-panel.service
for i in {1..20}; do
    if curl --noproxy '*' -s -o /dev/null http://127.0.0.1:27444/; then break; fi
    sleep 1
done
test -S /run/fg-panel/guard.sock
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' http://127.0.0.1:27444/)" = 403
systemctl is-active fg-panel
tailscale serve --bg --https=443 --set-path=/central http://127.0.0.1:27444
tailscale serve status
systemctl is-active fg-central fg-d9 fg-panel
echo 'D11 instalado. Administrador pendiente de alta local.'
