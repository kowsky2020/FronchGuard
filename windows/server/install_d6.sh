#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
src=$PWD
unit=fronchguard-d6.service
dest=/usr/local/lib/fronchguard-d6
target=/etc/systemd/system/$unit
lab=$HOME/fronchguard-dynamic-lab
[[ $(id -un) == fronch && ! -e $target && ! -e $dest ]]
verify(){
    (cd "$1"
    sha256sum -c - <<'SUM'
5aa9b7ad6f041aed36fbf9ecae62823f9ad813c8fbbdedcd9f0e35d2d137e169  lab04_preflight.py
2e6b4309efe3833a7467b3792afddd163e0c09ccc0e1b764ed527d2e274d6216  lan.sha256
fafa5b31cdbb2a01164d210c4fcbc8179da543dac03ef25923182691ab9cd454  fronchguard-d6.service
SUM
    )
}
empty_server(){
    local tmp players
    tmp=$(mktemp -d "/run/user/$(id -u)/fg-check.XXXXXXXX")
    screen -S fg-d3-lab -p 0 -X stuff $'status\n'
    sleep 1
    screen -S fg-d3-lab -p 0 -X hardcopy "$tmp/view"
    sleep 1
    players=$(grep -E '^players[[:space:]]*:' "$tmp/view" | tail -1 || true)
    unlink "$tmp/view"
    rmdir "$tmp"
    [[ $players =~ ^players[[:space:]]*:[[:space:]]+0[[:space:]]+active ]]
}
verify .
systemd-analyze verify "./$unit"
(cd "$lab" && sha256sum --strict -c "$src/lan.sha256")
python3 -I -B lab04_preflight.py "$lab"
sudo -v
empty_server
sudo -n mkdir -m 755 "$dest"
sudo -n install -m 644 -o root -g root lab04_preflight.py lan.sha256 "$unit" "$dest/"
verify "$dest"
sudo -n install -m 644 -o root -g root "$dest/$unit" "$target"
sudo -n systemctl daemon-reload
empty_server
screen -S fg-d3-lab -p 0 -X stuff $'quit\n'
sleep 5
! pgrep -x hlds_linux >/dev/null || exit 1
since=$(date +%s)
sudo -n systemctl start "$unit"
sleep 12
pid=$(pgrep -x hlds_linux)
[[ $pid =~ ^[0-9]+$ ]]
journalctl --since "@$since" -u fronchguard-lab04 --no-pager | grep -F "LEASE GRANTED pid=$pid"
journalctl --since "@$since" -u fronchguard-d5 --no-pager | grep -F 'D5 attached'
systemctl is-active "$unit"
sudo -n systemctl enable "$unit"
if [[ ${1:-} == --reboot-empty ]]; then
    empty_server
    sudo -n systemctl reboot
fi
