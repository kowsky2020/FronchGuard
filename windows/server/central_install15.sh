#!/bin/bash
set -euo pipefail
umask 077
base=/usr/local/lib/fg-central
dir=$base/web14
cd "$dir"
sha256sum -c - <<'BEFORE'
dadbbab393080cc3bb15bc062748cd28aedf9f31bd9a87f3dcd79a87e1c1b0fa  central_public.py
15efca323f17bcbce3774562661b1018def71e5d17b92013ae750d744ee62404  central.js
BEFORE
zip=FronchGuard-D15-Beta.zip
test ! -e central_external.py && test ! -e "$zip" || exit 1
stage=$(mktemp -d "$dir/.d15.XXXXXXXX")
src=$OLDPWD
cd "$stage"
for f in central_public.py central_external.py central.js "$zip"; do
    install -m644 "$src/$f" "$f"
done
sha256sum -c - <<'HASH'
012e95f54f70a829b21c4a4e0dcd69da654a7e4cd5eca7737debc5c0ae411082  central_public.py
d51f3c71d4ad2f977bded7e7e4a71c269b39700f8374cdff878f9404256f717b  central_external.py
5f1ebd6b456b4eb8ffc1290ba87cecbfafb66f2864a9cc7f60d3ae5d00b7edbc  central.js
f7265bf64086936e215bd2bf8aec32e6bc094fe206f5db3f26f9e7f03b04bc59  FronchGuard-D15-Beta.zip
HASH
mkdir old
cp -p "$dir/central_public.py" "$dir/central.js" old/
(cd "$base"; runuser -u fgcentral -- python3 -IB -c 'import sys;sys.path.insert(0,"/usr/local/lib/fg-central"); import central_trust as t; from pathlib import Path; assert t.release(Path("public/rc4"))[0]==t.RC4')
rollback(){
    trap - ERR
    cp -p old/central* "$dir/"
    for f in central_external.py "$zip"; do
        if test -f "$dir/$f"; then mv "$dir/$f" .; fi
    done
    systemctl restart fg-public
    echo 'D15 rollback'
    exit 1
}
trap rollback ERR
mv central_external.py "$zip" central.js central_public.py "$dir/"
systemctl restart fg-public
url=http://127.0.0.1:27445/central
host='Host: fg-beta.example.invalid:8443'
curl --max-time 4 --retry 4 --retry-connrefused -fsS -H "$host" "$url/d15/version" | grep -qx '584356c2806fa42e846617f0bbcdd8408802f8affb405cc40ed4becb88666f40'
test "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -H "$host" -H 'Origin: https://fg-beta.example.invalid:8443' -H 'X-FG-Panel: 1' -H 'Content-Type: application/json' -d '{"op":"installer"}' "$url/api")" = 403
runuser -u fgcentral -- python3 -IB -c 'import sqlite3; db=sqlite3.connect("file:/var/lib/fg-central/central.db?mode=ro",uri=True); assert db.execute("pragma quick_check").fetchone()==("ok",); assert not db.execute("pragma foreign_key_check").fetchall(); db.execute("select count(*) from web_device")'
trap - ERR
echo 'D15 READY'
