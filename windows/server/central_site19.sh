#!/bin/bash
set -eu
umask 077
web=/usr/local/lib/fg-central/web14
test "$(id -u)" = 0
cd "$web"
sha256sum -c - <<'HASH'
58b870366c9e64007896a49eab89979a8a3458eb5e028bf89adcbc6ae729a064  central.css
d5c86e58b6b92ab714bed7cf79f6783e5ef11b18acb907d95854679643326484  central_public.html
HASH
backup=$(mktemp -d /var/lib/fg19-site.XXXXXXXX)
cp -p central.css central_public.html "$backup/"
install -m 644 "$1/central.css" "$backup/css"
install -m 644 "$1/central_public.html" "$backup/html"
(cd "$backup"; sha256sum -c - <<'HASH'
933aaa4400474d8adf6723f310dcfca614c87e681765af9803fc90364e0b9fa0  css
5b35723f7052df6f24913b7cb459d6b66e93d9a87b3f45cbf78651f255c12110  html
HASH
)
trap 'cp -p "$backup/central.css" "$backup/central_public.html" "$web/"' ERR
mv "$backup/css" central.css
mv "$backup/html" central_public.html
curl -fsS -H 'Host: fg-beta.example.invalid:8443' http://127.0.0.1:27445/central/ | grep -q 'Jugadores · Windows'
trap - ERR
echo D19-SITE-OK "$backup"
