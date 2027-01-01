#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
sha256sum -c - <<'PINS'
c7552661de4f6a3ed1e616478a2043b3ba8cb133f966ef3060333e839adcc62e  FronchGuard-Servidor-D19.zip.manifest
d46836556e2a2bc7ed1be9fd16e3d835122a5577c461bacd1c21d819e4158afe  FronchGuard-LAN-D19.zip.manifest
PINS
sha256sum *.zip.manifest
read -r -p 'Operador D19, escriba FIRMAR para autorizar ambos manifiestos: ' answer
test "$answer" = FIRMAR
for z in FronchGuard-Servidor-D19.zip FronchGuard-LAN-D19.zip; do
    test ! -e "$z.sig"
    openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in "$z.manifest" -out "$z.sig"
    openssl pkeyutl -verify -rawin -pubin -inkey "$HOME/fronchguard-release-keys/release-public.pem" -in "$z.manifest" -sigfile "$z.sig"
done
