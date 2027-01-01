#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
src=$(pwd -P)
base=/usr/local/lib/fg-central
dest="$base/d26"
conf=/etc/systemd/system/fg-panel.service.d/26-guard.conf
empty(){
    local active
    active=$(ss -Hnt state established '( sport = :27031 )')
    test -z "$active" && ! pgrep -f '^python3 -IB central_resume16.py' >/dev/null
}
empty || { echo 'D26 occupied'; exit 1; }
systemctl is-active fg-panel fg-public
cd "$base"
sha256sum -c - <<'PINS'
963981311270365df6bb493a9d284c754fa3188549723bc3cbfe46b8b06d3411  central_web.py
5008b90a00faeb4f3d76d27d4f92ae01699b7ac92b56912b8d114ea180a93601  central.py
394a276b73a10a8b633a9bbb7739dc85d1bde240809ab2ef2c1a075107201ab5  central_trust.py
PINS
stage=$(mktemp -d /var/lib/fg26.XXXXXXXX)
echo "D26 stage $stage"
for file in central_guard26.py central_network.py central_external.py central_portal.py; do
    test -f "$src/$file" && test ! -L "$src/$file" || exit 1
    install -m644 "$src/$file" "$stage/$file"
done
(cd "$stage"; sha256sum -c - <<'PINS'
17727171bab040dbd5eb8dcad6fe74574096cc442dd5d2025e5a8ae72c06642d  central_guard26.py
546cf38a0c9f701f66f0c7a4d0c95e3f9f50c9cec959549d9a7fdadabe2df338  central_portal.py
d51f3c71d4ad2f977bded7e7e4a71c269b39700f8374cdff878f9404256f717b  central_external.py
4d50a0d1708f73b7eddaf70e922b6e59c3c519519886813c3ee79fda9f3551cd  central_network.py
PINS
)
if test ! -d "$dest"; then
    mkdir -m755 "$dest"
    install -m644 "$stage"/*.py "$dest/"
elif ! cmp -s "$stage/central_guard26.py" "$dest/central_guard26.py"; then
    sha256sum "$dest/central_guard26.py" | grep -Eq "^(1dfeabdccdfe88392c611066ddafe6ee3d680155aaf050906b25d8b5e60804f1|239d552644ea3c7fbf9c9c100b680e87995b4a89cee16a20f939423d868d3396)"
    cp -p "$dest/central_guard26.py" "$stage/before.py.orig"
    install -m644 "$stage/central_guard26.py" "$dest/guard.next"
    mv "$dest/guard.next" "$dest/central_guard26.py"
fi
for f in "$stage"/*.py; do cmp "$f" "$dest/$(basename "$f")"; done
printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 -IB %s/central_guard26.py serve\n' "$dest" > "$stage/new.conf"
check(){
    systemctl is-active fg-panel
    runuser -u fronch -- python3 -IB -c 'import socket
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(2)
    s.connect("/run/fg-panel/guard.sock")
    s.sendall(b"0"*64+b" "+b"1"*64+b"\n")
    assert s.recv(8)==b"NO\n"'
}
rollback(){
    trap - ERR
    mv "$conf" "$stage/failed.conf"
    systemctl daemon-reload
    systemctl restart fg-panel
    echo D26-RESTORED
}
if test ! -e "$conf"; then
    empty
    install -d -m755 /etc/systemd/system/fg-panel.service.d
    install -m644 "$stage/new.conf" "$conf"
    trap rollback ERR
    systemctl daemon-reload
    systemctl restart fg-panel
    check
    trap - ERR
else
    cmp "$stage/new.conf" "$conf"
    check
fi
echo D26-POLICY-READY
echo 'Ingresa ahora como jugador en la web. Si ya hay sesion, sali y volve a ingresar.'
echo 'Cuando aparezca el perfil, deja la web abierta e ingresa aqui solo el correo del jugador.'
runuser -u fgcentral -- python3 -IB "$dest/central_guard26.py" bind
empty
systemctl restart fg-panel
check
runuser -u fgcentral -- python3 -IB "$dest/central_guard26.py" check
echo D26-PERSISTENT
