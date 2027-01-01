#!/bin/bash
set -Eeuo pipefail
base=/usr/local/lib/fg-central
dest=$base/web14
unit=/etc/systemd/system/fg-public.service
test ! -e "$dest" && test ! -e "$unit" || exit 1
umask 022
stage=$(mktemp -d "$base/.web14.XXXXXXXX")
for f in central_public.py central_public.html central.js central_public.service python3-fido2_2.0.0-1_all.deb; do
    test -f "$f" && test ! -L "$f" || exit 1
    install -m644 "$f" "$stage/"
done
cd "$stage"
sha256sum -c - <<'EOF'
5a55014d5fd25c64eada1e0985d44823a5dc8d0ee09a8c6be5217fdd057fe526  central_public.py
59e23335a469c69ef00498922ac904c0f3dd273e5718b5a9de8b94169b475332  central_public.html
16449294d968523e7f09c8235d92642c099766d7b940ed77097d06160e688b08  central.js
5867c3b6033cbf32cc8edf1059e1926d0e39ccb0df8f3dec9037322b2a4e9301  central_public.service
eb7c4d9cd30f28b0c1fdb25bdd436a476ef0a272f6a37fa97e5a5bcf826f8557  python3-fido2_2.0.0-1_all.deb
EOF
dpkg-deb -x python3-fido2_2.0.0-1_all.deb lib
ln -s lib/usr/lib/python3/dist-packages/fido2 fido2
install -m644 "$base/central.css" .
chmod 755 "$stage"
mv -T "$stage" "$dest"
install -m644 "$dest/central_public.service" "$unit"
systemctl daemon-reload
systemctl enable --now fg-public
host=fg-beta.example.invalid:8443
curl --retry 4 --retry-connrefused -fsS -H "Host: $host" http://127.0.0.1:27445/central/ | cmp - central_public.html
test "$(curl -sS -o /dev/null -w '%{http_code}' -H "Host: $host" -H "Origin: https://$host" -H 'X-FG-Panel: 1' -H 'Content-Type: application/json' -d '{"op":"snapshot"}' http://127.0.0.1:27445/central/api)" = 403
systemctl is-active fg-public
echo 'D14 LOCAL OK'
tailscale funnel --bg --https=8443 http://127.0.0.1:27445
tailscale funnel status
echo 'D14 FUNNEL OK'
