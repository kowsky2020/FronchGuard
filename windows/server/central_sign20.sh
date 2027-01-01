#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
z=FronchGuard-Servidor-D20.zip
sha256sum -c - <<'PINS'
61d9652e67cc5c7c976e1bfd53a9abeff5199a49465441b504321e711cb35ed0  FronchGuard-Servidor-D20.zip
9603623ae606964c0acd1af699bb643566a7010659ce3aea8dcc11e94c14b196  FronchGuard-Servidor-D20.zip.manifest
PINS
test ! -e "$z.sig"
cat "$z.manifest"
read -r -p 'Operador, escribi FIRMAR para firmar el kit D20 de laboratorio: ' answer
test "$answer" = FIRMAR
openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in "$z.manifest" -out "$z.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$HOME/fronchguard-release-keys/release-public.pem" -in "$z.manifest" -sigfile "$z.sig"
