#!/bin/bash
# The lab operator alone runs the signer on the VM.
set -euo pipefail
umask 077
export PATH=/usr/bin:/usr/sbin
test "$(id -un)" = fronch
file=t2/build39/fronchguard_mm_i386.so
old=5dadeeb59e9f849f83c38cc4d7d0ed4e529b21c256c2df551427c9811c84370b
new=67faf142acce079accd9bb6447f37f3b1d086e229e1dc7f7179386ab91c7ce5a
size=15321024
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
printf 'FG-METAMOD-38 fg-beta-lan i386 39 %s %s %s %s\n' "$(( $(date +%s)+172800 ))" "$old" "$new" "$size" > "$work/manifest"
cat "$work/manifest"
read -r -p 'Solo operador. Escribi FIRMAR para autorizar D39 en fg-beta-lan: ' answer
test "$answer" = FIRMAR
openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in "$work/manifest" -out "$work/sig"
cat "$work/sig" "$work/manifest" "$file" > "$work/package39.fg"
python3 -IB "$queue" "$work/package39.fg" 39
echo D39-QUEUED
