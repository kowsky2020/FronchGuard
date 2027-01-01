#!/bin/bash
# The lab operator alone runs the signer on the VM.
set -euo pipefail
umask 077
export PATH=/usr/bin:/usr/sbin
test "$(id -un)" = fronch
file=t1/build39/fronchguard_mm_i386.so
old=67faf142acce079accd9bb6447f37f3b1d086e229e1dc7f7179386ab91c7ce5a
new=420f4c8bb450cd9cc6040e67e5074a1ec9fa4c830713d20406fd68b04b5811a4
size=15342412
queue=/home/fronchguard-example/account-06/queue38.py
systemctl is-active --quiet fg-deploy38.timer
test ! -e /var/lib/fg-deploy38/inbox/release.fg
test ! -e /var/lib/fg-deploy38/pending
sha256sum -c - <<CHECK
$new  $file
$old  /home/fronchguard-example/account-11/cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so
4e1a65f8d8533d4bee943bcc64a9893787fe773259763702715ec27316d99f53  $queue
7e1047e6242c69cf3cd1acb94e7ad79ebb7778615e5cd35043a68e56fbd0ed1f  /usr/local/lib/fg-deploy38/deploy38.py
CHECK
test "$(stat -c %s "$file")" = "$size"
work=$(mktemp -d ./sign39.XXXXXXXX)
printf 'FG-METAMOD-38 fg-beta-lan i386 40 %s %s %s %s\n' "$(( $(date +%s)+172800 ))" "$old" "$new" "$size" > "$work/manifest"
cat "$work/manifest"
read -r -p 'Solo operador. Escribi FIRMAR para autorizar D39b en fg-beta-lan: ' answer
test "$answer" = FIRMAR
openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in "$work/manifest" -out "$work/sig"
cat "$work/sig" "$work/manifest" "$file" > "$work/package39.fg"
python3 -IB "$queue" "$work/package39.fg" 40
echo D39b-QUEUED
