#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
file=FronchGuard-Compatibilidad.exe
hash=c838399cfeef14d5c4adc35e3e2452eb38e40e04cc40f042ab043e1557d03b3d
echo "$hash  $file" | sha256sum -c -
test "$(stat -c %s "$file")" = 7276032
test "$(date +%s)" -lt 1799712000
test ! -e compat23.sig
set -C
printf '%s\n' FG-COMPAT-23 fg-beta.example.invalid:8443 "$file" 7276032 "$hash" 1799712000 > compat23.txt
cat compat23.txt
read -r -p 'Operador, escribi FIRMAR para la prueba publica de Windows: ' answer
test "$answer" = FIRMAR
openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in compat23.txt -out compat23.sig
openssl pkeyutl -verify -rawin -pubin -inkey "$HOME/fronchguard-release-keys/release-public.pem" -in compat23.txt -sigfile compat23.sig
