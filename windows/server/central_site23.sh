#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
src=$(pwd -P)
web=/usr/local/lib/fg-central/web14
cd "$web"
sha256sum -c - <<'PINS'
012e95f54f70a829b21c4a4e0dcd69da654a7e4cd5eca7737debc5c0ae411082  central_public.py
350cda080caf69d8259e2afef7eb086520ca9cbed4588cd7fb8582acad90b0d3  central_public.html
978d29ef125f309d307dcf183e5829eb4c356f1be44e67aea6cfca690e69182c  central.js
933aaa4400474d8adf6723f310dcfca614c87e681765af9803fc90364e0b9fa0  central.css
PINS
files=(central_compat23.py FronchGuard-Compatibilidad.exe compat23.txt compat23.sig)
for f in "${files[@]}"; do test ! -e "$f" && test ! -L "$f" || exit 1; done
b=$(mktemp -d /var/lib/fg23-site.XXXXXXXX)
cp -p central_public.py "$b/"
echo "Respaldo $b"
for f in "${files[@]}"; do install -m 0644 "$src/$f" "$b/$f"; done
(cd "$b"; sha256sum -c - <<'PINS'
448d62164e403626b912213a81355d2b387906d26e986ab1ce4b22675c7c5c47  central_compat23.py
c838399cfeef14d5c4adc35e3e2452eb38e40e04cc40f042ab043e1557d03b3d  FronchGuard-Compatibilidad.exe
b74b992dc895197c9154dc3e899d339d74a13b70c220875dd11f3aa1b0827f62  compat23.txt
d5092cc9d39268c96bb70f8d99206b0b5eb1091d7ace5bd4ec2f0aeccd1671da  compat23.sig
PINS
)
test "$(grep -c '^        serve(app,host=' central_public.py)" = 1
sed '/^        serve(app,host=/i\        from central_compat23 import Compat\n        app=Compat(app,ROOT)' central_public.py > "$b/new.py"
chmod 644 "$b/new.py"
trap 'cp -p "$b/central_public.py" central_public.py; systemctl restart fg-public; echo RESTORED' ERR
for f in "${files[@]}"; do install -m 0644 "$b/$f" "$f"; done
runuser -u fgcentral -- python3 -IB -c 'import sys,pathlib;sys.path.insert(0,str(pathlib.Path.cwd()));import central_public,central_compat23;central_compat23.Compat(None,pathlib.Path.cwd())'
install -m 0644 "$b/new.py" central_public.py
systemctl restart fg-public
base=http://127.0.0.1:27445/central
fetch(){ curl -fsS --max-time 15 -H 'Host: fg-beta.example.invalid:8443' "$base/$1" -o "$b/result"; }
for attempt in {1..20}; do if fetch '' 2>/dev/null; then break; fi; sleep 1; done
grep -q 'class="compat23"' "$b/result"
for f in FronchGuard-Compatibilidad.exe compat23.txt compat23.sig; do fetch "descargar/$f"; cmp "$b/result" "$f"; done
fetch panel.js
cmp "$b/result" central.js
systemctl is-active fg-public
trap - ERR
echo D23-SITE-OK
