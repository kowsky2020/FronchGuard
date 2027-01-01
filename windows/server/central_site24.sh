#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
src=$(pwd -P)
web=/usr/local/lib/fg-central/web14
cd "$web"
systemctl is-active fg-public fg-player21.socket
test -S /run/fg-player21.sock
sha256sum -c - <<'PINS'
930e8799d6025a040b844227bb5d83ea9b2ab372197b0b6d97588de412645798  central_public.py
448d62164e403626b912213a81355d2b387906d26e986ab1ce4b22675c7c5c47  central_compat23.py
350cda080caf69d8259e2afef7eb086520ca9cbed4588cd7fb8582acad90b0d3  central_public.html
978d29ef125f309d307dcf183e5829eb4c356f1be44e67aea6cfca690e69182c  central.js
PINS
files=(central_network.py central_players24.py central_players24.js central_players24.html)
for f in "${files[@]}"; do test ! -e "$f" && test ! -L "$f" || exit 1; done
b=$(mktemp -d /var/lib/fg24-site.XXXXXXXX)
echo "Respaldo $b"
cp -p central_public.py "$b/"
for f in "${files[@]}"; do install -m644 "$src/$f" "$b/$f"; done
(cd "$b"; sha256sum -c - <<'PINS'
4d50a0d1708f73b7eddaf70e922b6e59c3c519519886813c3ee79fda9f3551cd  central_network.py
2501fa1a3fdba6d3de2aa2734725ab4e9d06fbbad3735dd56a8b7e4ee09aa84e  central_players24.py
d1dad667eef1abec4e4941f620ceca646bd33c33a6ea4a977006998883cdf9d2  central_players24.js
243efc7fe8e28717a70e02e36d1a8645ee587cbe03fee50ef5568dddcf26369b  central_players24.html
PINS
)
sed '/^        app=Compat(app,ROOT)$/c\        from central_players24 import Players\n        app=Players(Compat(app,ROOT),app.c)' central_public.py > "$b/new.py"
grep -q 'app=Players(' "$b/new.py"
drop=/etc/systemd/system/fg-public.service.d
test ! -e "$drop/24-memory.conf"
install -d -m755 "$drop"
rollback(){
    trap - ERR
    cp -p "$b/central_public.py" central_public.py
    if test -f "$drop/24-memory.conf"; then mv "$drop/24-memory.conf" "$b/"; fi
    systemctl daemon-reload
    systemctl restart fg-public
    for f in "${files[@]}"; do if test -f "$f"; then mv "$f" "$b/failed-$f"; fi; done
    echo RESTORED
}
trap rollback ERR
for f in "${files[@]}"; do install -m644 "$b/$f" "$f"; done
runuser -u fgcentral -- python3 -IB -c 'import sys,pathlib,tempfile
sys.path.insert(0,str(pathlib.Path.cwd()))
import central_public as web,central_players24 as p
with tempfile.TemporaryDirectory() as tmp:
    c=web.Portal(pathlib.Path(tmp)/"state",web.ROOT/"public")
    p.Players(None,c)
    with c.tx() as db: p.player(db,"probe")
    assert len(p.derive("synthetic test password",bytes(16)))==32'
printf '[Service]\nMemoryMax=320M\n' > "$b/24-memory.conf"
install -m644 "$b/24-memory.conf" "$drop/"
systemctl daemon-reload
install -m644 "$b/new.py" central_public.py
systemctl restart fg-public
fetch(){ curl -fsS --max-time 10 -H 'Host: fg-beta.example.invalid:8443' "http://127.0.0.1:27445/central/$1" -o "$b/result"; }
for n in {1..20}; do if fetch '' 2>/dev/null; then break; fi; sleep 1; done
grep -q 'id="playerForm"' "$b/result"
grep -q 'class="compat23"' "$b/result"
grep -q 'id="signin"' "$b/result"
fetch players24.js
cmp "$b/result" central_players24.js
fetch panel.js
cmp "$b/result" central.js
systemctl is-active fg-public
trap - ERR
echo D24-SITE-OK
