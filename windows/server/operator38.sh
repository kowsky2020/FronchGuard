#!/bin/bash
# Only the human operator starts the existing signer.
set -euo pipefail
umask 077
export PATH=/usr/bin:/usr/sbin
cd /home/fronchguard-example/account-06
file=t1/build38/fronchguard_mm_i386.so
old=33b400bf9610dffd96846a6c9295c41e30c631113d6e8274a926574bda9be932
new=5dadeeb59e9f849f83c38cc4d7d0ed4e529b21c256c2df551427c9811c84370b
sha256sum -c - <<'CHECK'
6daa30f7b2d22cfaa9206b0ec4212960c5647cace61c543b8bc0f56281e96c29  install38.sh
7e1047e6242c69cf3cd1acb94e7ad79ebb7778615e5cd35043a68e56fbd0ed1f  deploy38.py
df831bdda1fad670c1ba534109811f9960268128dbd361c22ec2c450fcd27bc9  test38.py
5dadeeb59e9f849f83c38cc4d7d0ed4e529b21c256c2df551427c9811c84370b  t1/build38/fronchguard_mm_i386.so
CHECK
test "$(stat -c %s "$file")" = 15291072
if ! test -f package38.fg; then
    work=$(mktemp -d)
    printf 'FG-METAMOD-38 fg-beta-lan i386 38 %s %s %s 15291072\n' "$(( $(date +%s)+172800 ))" "$old" "$new" > "$work/manifest"
    cat "$work/manifest"
    read -r -p 'Solo operador. Escribi FIRMAR para autorizar este modulo en fg-beta-lan: ' answer
    test "$answer" = FIRMAR
    openssl pkeyutl -sign -rawin -inkey "$HOME/fronchguard-release-keys/release-private.pem" -in "$work/manifest" -out "$work/sig"
    cat "$work/sig" "$work/manifest" "$file" > "$work/package"
    python3 -IB test38.py "$work/package"
    mv -T "$work/package" package38.fg
fi
python3 -IB test38.py package38.fg
if ! systemctl is-active --quiet fg-deploy38.timer; then
    sudo -v
    cat install38.sh deploy38.py | sudo -n /bin/bash -c '
    set -eu
    umask 077
    f=$(mktemp /run/fg38.XXXXXXXX)
    head -c 2097 > "$f"
    echo "6daa30f7b2d22cfaa9206b0ec4212960c5647cace61c543b8bc0f56281e96c29  $f" | sha256sum -c -
    /bin/bash "$f"
    unlink "$f"'
fi
inbox=/var/lib/fg-deploy38/inbox
test ! -e "$inbox/release.fg"
tmp=$(mktemp "$inbox/.candidate.XXXXXXXX")
cat package38.fg >"$tmp"
mv -T "$tmp" "$inbox/release.fg"
echo D38-QUEUED
