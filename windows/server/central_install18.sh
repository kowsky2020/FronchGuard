#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" -eq 0
lib=/usr/local/lib/fg-player18
unit=/etc/systemd/system/fg-player18
test ! -L "$lib"
install -d -m 0755 "$lib"
tmp=$(mktemp -d "$lib/check.XXXXXXXX")
trap 'rm -f "$tmp/central_mail.py" "$tmp/central_mail18.py" "$tmp/central_delivery16.py"; rmdir "$tmp"' EXIT
for src in central_mail.py central_delivery16.py central_mail18.py; do
    test -f "$src" && test ! -L "$src"
    install -m 0644 "$src" "$tmp/$src"
done
(cd "$tmp"; sha256sum -c - <<'CHECK'
39137fc9c99922440f5ad86a31baabd392664ad39c9fe5c1e9df3cdc3426d7f9  central_mail.py
8d36bc7abedd0d6ab7231397fa421e78ac0ac1d490c9bfb620955d86eef8c626  central_delivery16.py
3270b0ec7b19a9df5d7e262a46e0447055d9ca2211aa501f4cc09dfb675e0c75  central_mail18.py
CHECK
)
for src in central_mail.py central_delivery16.py central_mail18.py; do
    install -m 0644 "$tmp/$src" "$lib/$src"
done
if ! test -f /etc/fg-player18/player-smtp; then
    /usr/bin/python3 -IB "$lib/central_mail18.py" setup
fi
cat >"$unit.socket" <<'SOCKET'
[Unit]
Description=FronchGuard D18 player mail
[Socket]
ListenStream=/run/fg-player18.sock
SocketGroup=fgcentral
SocketMode=0660
Accept=yes
MaxConnections=2
TriggerLimitIntervalSec=60s
TriggerLimitBurst=8
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
SOCKET
cat >"$unit@.service" <<'SERVICE'
[Unit]
Description=FronchGuard D18 dedicated delivery
[Service]
DynamicUser=yes
LoadCredential=player-smtp:/etc/fg-player18/player-smtp
ExecStart=/usr/bin/python3 -IB /usr/local/lib/fg-player18/central_mail18.py send
StandardInput=socket
StandardOutput=socket
StandardError=null
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectControlGroups=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RuntimeMaxSec=25s
UMask=0077
SERVICE
chmod 0644 "$unit.socket" "$unit@.service"
systemd-analyze verify "$unit.socket" "$unit@.service"
systemctl daemon-reload
systemctl enable --now fg-player18.socket
systemctl is-active --quiet fg-player18.socket
cd /
runuser -u fgcentral -- /usr/bin/python3 -IB "$lib/central_mail18.py" smoke
