#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
unit=fronchguard-d5.service
dest=/usr/local/lib/fronchguard-d5
target=/etc/systemd/system/$unit
[[ $(id -un) == fronch && ! -e $target && ! -e $dest ]]
verify(){
    (cd "$1"
    sha256sum -c - <<'SUM'
a23ca30617ab5a9d6736650117eef26429413edfafb6b07c7c9a370b48897c4a  capture.py
a89b6a2b572f1cf0edc58293ac92a8d470ece55da3d95cf5c40bcf12ac999515  incidents.py
f66995658a06729ce09a8a98d972e3702f484f2b410f6cbb5b424691c568abbe  fronchguard-d5.service
SUM
    )
}
verify .
systemd-analyze verify "./$unit"
sudo -v
sudo -n mkdir -m 755 "$dest"
sudo -n install -m 644 -o root -g root capture.py incidents.py "$unit" "$dest/"
verify "$dest"
sudo -n install -m 644 -o root -g root "$dest/$unit" "$target"
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now "$unit"
sleep 4
systemctl is-active "$unit"
sudo -n systemctl restart "$unit"
sleep 4
systemctl is-active "$unit"
systemctl is-enabled "$unit"
