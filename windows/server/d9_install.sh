#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" = 0
/usr/bin/python3 -IB -c 'import cryptography'
if ! getent passwd fgd9 >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /var/lib/fg-d9 --shell /usr/sbin/nologin fgd9
else
  test "$(getent passwd fgd9 | cut -d: -f6,7)" = /var/lib/fg-d9:/usr/sbin/nologin
fi
install -d -m755 /usr/local/lib/fg-d9
install -m644 d9.py /usr/local/lib/fg-d9/d9.py
install -m644 fg-d9.service /etc/systemd/system/fg-d9.service
systemctl daemon-reload
systemctl enable --now fg-d9.service
systemctl restart fg-d9.service
sleep 1
systemctl is-active fg-d9.service
ss -lnt | grep '127.0.0.1:27443'
nft list table inet fg_d9
tailscale serve --bg --https=443 http://127.0.0.1:27443
tailscale serve status
