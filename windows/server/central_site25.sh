#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
src=$(pwd -P)
cd /usr/local/lib/fg-central/web14
systemctl is-active fg-public fg-player21.socket
for n in beta central_download25.py; do test ! -e "$n" && test ! -L "$n" || exit 1; done
sha256sum -c - <<'PINS'
52eddd5bf2862bb776558099c4a9cf440c6f636b2a76c05e4b2357d6fb2cb940  central_public.py
350cda080caf69d8259e2afef7eb086520ca9cbed4588cd7fb8582acad90b0d3  central_public.html
448d62164e403626b912213a81355d2b387906d26e986ab1ce4b22675c7c5c47  central_compat23.py
2501fa1a3fdba6d3de2aa2734725ab4e9d06fbbad3735dd56a8b7e4ee09aa84e  central_players24.py
PINS
b=$(mktemp -d /var/lib/fg25-site.XXXXXXXX)
echo "Respaldo $b"
cp -p central_public.py "$b/"
mkdir "$b/beta"
for file in central_download25.py beta/FronchGuard.exe beta/release21.txt beta/release21.sig; do
    test -f "$src/$file" && test ! -L "$src/$file" || exit 1
    install -m644 "$src/$file" "$b/$file"
done
(cd "$b"; sha256sum -c - <<'PINS'
7f2e908419c84e407733e9d850273feda23d1f556e52741ebe7fa35890836eea  central_download25.py
fdfde8fde6b734a05e6380c5f848714ed8f95f1dbad9326be7068359c8e3b1c5  beta/FronchGuard.exe
0d6fc799485731de07c3c204149ae560fcf5357e520653227d1d98c362d0c7bd  beta/release21.txt
ad013109b52f6eec58214aa4a5a74ae87ff5854634a1cd6e9a3f33548404e817  beta/release21.sig
PINS
)
sed '/^        app=Players(Compat(app,ROOT),app.c)$/c\        from central_download25 import compose\n        app=compose(app,ROOT)' central_public.py > "$b/new.py"
grep -q 'app=compose(app,ROOT)' "$b/new.py"
rollback(){
    trap - ERR
    cp -p "$b/central_public.py" central_public.py
    systemctl restart fg-public
    if test -d beta; then mv beta "$b/failed"; fi
    if test -f central_download25.py; then mv central_download25.py "$b/failed.py"; fi
    echo RESTORED
}
trap rollback ERR
install -d -m755 beta
install -m644 "$b"/beta/* beta/
install -m644 "$b/central_download25.py" .
runuser -u fgcentral -- python3 -IB -c 'import sys,pathlib
p=pathlib.Path.cwd()
sys.path.insert(0,str(p))
import central_public,central_download25 as ch
ch.Download(None,p,p/"beta")'
install -m644 "$b/new.py" central_public.py
systemctl restart fg-public
fetch(){ curl -fsS --max-time 15 -H 'Host: fg-beta.example.invalid:8443' "http://127.0.0.1:27445/central/$1" -o "$b/result"; }
for n in {1..20}; do if fetch '' 2>/dev/null; then break; fi; sleep 1; done
grep -q 'id="playerForm"' "$b/result"
grep -q 'id="signin"' "$b/result"
grep -q 'download="FronchGuard.exe"' "$b/result"
fetch players24.js
cmp "$b/result" central_players24.js
fetch panel.js
cmp "$b/result" central.js
fetch descargar/version25
grep -qx '67180d309f95206e6a4b16ebaa0d513ade435be9ed2a5ae750920319f41a06f4' "$b/result"
fetch descargar/FronchGuard.exe
cmp "$b/result" beta/FronchGuard.exe
systemctl is-active fg-public
trap - ERR
echo D25-SITE-OK
