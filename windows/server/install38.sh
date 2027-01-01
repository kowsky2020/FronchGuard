#!/bin/bash
# Run once on the lab VM. Only the pinned installer may be invoked by the operator.
set -euo pipefail
umask 077
test "$EUID" = 0
export PATH=/usr/bin:/usr/sbin
base=/var/lib/fg-deploy38
lib=/usr/local/lib/fg-deploy38
service=/etc/systemd/system/fg-deploy38.service
timer=/etc/systemd/system/fg-deploy38.timer
test "$(id -u fronch)" = 1000
test "$(id -g fronch)" = 1000
old=33b400bf9610dffd96846a6c9295c41e30c631113d6e8274a926574bda9be932
for p in "$base" "$lib" "$service" "$timer"; do test ! -e "$p" && test ! -L "$p" || exit 3; done
grep -qF "$old" /etc/fronchguard-lab04/config.json
grep -qF "$old" /usr/local/lib/fronchguard-d6/lan.sha256
install -d -m 755 "$lib" "$base"
install -d -m 700 "$base/rollback"
install -d -m 700 -o fronch -g fronch "$base/inbox"
cat > "$lib/deploy38.py"
echo "7e1047e6242c69cf3cd1acb94e7ad79ebb7778615e5cd35043a68e56fbd0ed1f  $lib/deploy38.py" | sha256sum -c -
chmod 644 "$lib/deploy38.py"
echo "37 $old" > "$base/state"
cat >"$service" <<'UNIT'
[Unit]
Description=FronchGuard signed Metamod update for fg-beta-lan
After=network.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /usr/local/lib/fg-deploy38/deploy38.py
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/fg-deploy38 /usr/local/lib/fronchguard-d6 /etc/fronchguard-lab04 /home/fronchguard-example/account-11/cstrike/addons/fronchguard/dlls
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
CapabilityBoundingSet=
MemoryMax=384M
TasksMax=24
TimeoutStartSec=420
UNIT
cat >"$timer" <<'UNIT'
[Unit]
Description=FronchGuard signed lab releases
[Timer]
OnActiveSec=12s
OnUnitInactiveSec=60s
AccuracySec=2s
Unit=fg-deploy38.service
[Install]
WantedBy=timers.target
UNIT
chmod 644 "$service" "$timer"
systemd-analyze verify "$service" "$timer"
systemctl daemon-reload
systemctl enable --now fg-deploy38.timer
systemctl is-active fg-deploy38.timer
echo D38-AUTOMATION-READY
