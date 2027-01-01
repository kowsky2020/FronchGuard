#!/bin/bash
# Fresh isolated install only. Never touch the D9 service, PKI or game server.
set -euo pipefail
test "$(id -u)" = 0
cd "$(dirname "$0")"
dir=/usr/local/lib/fg-central
unit=/etc/systemd/system/fg-central.service
test ! -e "$dir" && test ! -e "$unit" && test ! -e /var/lib/fg-central || exit 2
if getent passwd fgcentral >/dev/null; then exit 3; fi
sha256sum -c install.sha256
/usr/bin/python3 -IB -c 'import cryptography'
useradd --system --user-group --no-create-home --home-dir /var/lib/fg-central --shell /usr/sbin/nologin fgcentral
install -d -m755 "$dir/public/rc3"
install -m644 central.py central_api.py central_trust.py d9.py "$dir/"
install -m644 public/{client-ca.crt,server-ca.crt,updates.pub,transport-ca.crt,client.bundle,server.bundle} "$dir/public/"
install -m644 public/rc3/{fg-release.tsv,fg-release.sig,FronchGuardGuiRecoveryLab.exe,FronchGuardLauncherWorker.exe} "$dir/public/rc3/"
install -m644 central.service "$unit"
systemctl daemon-reload
systemctl enable --now fg-central.service
for i in {1..25}; do
  if test -S /var/lib/fg-central/central.sock; then break; fi
  sleep 1
done
test -S /var/lib/fg-central/central.sock
systemctl is-active fg-central.service
runuser -u fgcentral -- /usr/bin/python3 -IB "$dir/central_api.py" health
systemctl restart fg-central.service
for i in {1..25}; do
  if ss -xlH | grep -F '/var/lib/fg-central/central.sock' >/dev/null; then break; fi
  sleep 1
done
ss -xlH | grep -F '/var/lib/fg-central/central.sock'
systemctl is-active fg-central.service
runuser -u fgcentral -- /usr/bin/python3 -IB "$dir/central_api.py" health
