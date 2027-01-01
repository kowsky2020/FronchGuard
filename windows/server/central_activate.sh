#!/bin/bash
# D12 lab only. Fail before service interruption on any mismatch.
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" = 0
umask 022
lab=/home/fronchguard-example/account-11
module=cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so
manifest=/usr/local/lib/fronchguard-d6/lan.sha256
config=/etc/fronchguard-lab04/config.json
dir=/usr/local/lib/fg-central
units=/etc/systemd/system
old=7342561fb251cc6e2c42210d5d82486e1b659e2535b50f084780b0c8851e2678
new=319589865f000a4134d78df4a8fd0a8f448b8051a96df6a961482c70265996f8
sha256sum -c activate12.sha256
check(){ echo "$1  $2" | sha256sum -c -; }
check "$old" "$lab/$module"
check "$new" candidate.so
(cd "$lab"; sha256sum -c "$manifest")
grep -F "$old" "$config" >/dev/null
grep -F "$old" "$manifest" >/dev/null
test ! -e "$dir/fixtures"
for name in fg-panel fronchguard-d6; do
    test ! -e "$units/$name.service.d/fg12.conf"
done
asgame(){ runuser -u fronch -- "$@"; }
ascentral(){ runuser -u fgcentral -- /usr/bin/python3 -IB "$dir/central_migrate.py" "$@"; }
empty(){ asgame /usr/bin/python3 -IB -c 'import sys;sys.path.insert(0,".");import central_rotation;central_rotation.empty()'; }
empty
asgame /usr/bin/python3 -IB central_migrate.py test
asgame /usr/bin/python3 -IB central_watch.py
restore=$(mktemp -d /var/lib/fg12-rollback.XXXXXXXX)
echo "D12 prior module and hashes $restore"
install -m600 "$lab/$module" "$restore/prior.so"
install -m600 "$manifest" "$restore/lan.sha256"
install -m600 "$config" "$restore/config.json"
install -m600 "$dir/central.js" "$dir/central_portal.py" "$restore/"
check "$old" "$restore/prior.so"
install -d -m755 "$dir/fixtures"
install -m644 fixtures/{server,1,player}.{crt,csr} "$dir/fixtures/"
install -m644 central_migrate.py "$dir/"
ascentral apply
install -m644 central_portal.py central.js "$dir/"
install -d -m755 "$units/fg-panel.service.d" "$units/fronchguard-d6.service.d"
printf '%s\n' '[Service]' 'ExecStartPost=/usr/bin/python3 -IB /usr/local/lib/fg-central/central_migrate.py permissions' >"$units/fg-panel.service.d/fg12.conf"
printf '%s\n' '[Unit]' 'Wants=fg-panel.service' 'After=fg-panel.service' >"$units/fronchguard-d6.service.d/fg12.conf"
systemctl daemon-reload
systemctl restart fg-panel
asgame /usr/bin/python3 -IB "$dir/central_migrate.py" check
if asgame test -r /var/lib/fg-central/central.db; then exit 4; fi
empty
candidate="$lab/$module.fg12"
test ! -e "$candidate"
asgame install -m755 candidate.so "$candidate"
check "$new" "$candidate"
# Roll back only the module and its two pin files on activation failure.
restart(){
    systemctl restart fronchguard-lab04
    for i in {1..15}; do
        if test -S /run/fronchguard-lab04/health.sock; then break; fi
        sleep 1
    done
    (cd "$lab"; sha256sum -c "$manifest")
    asgame /usr/bin/python3 -IB /usr/local/lib/fronchguard-d6/lab04_preflight.py "$lab"
    systemctl start fronchguard-d6
}
fallback(){
    trap - ERR
    echo 'D12 activation failed. Restoring pre-D12 module.'
    systemctl stop fronchguard-d6
    if pgrep -x hlds_linux >/dev/null; then exit 5; fi
    asgame sh -c 'umask 022; set -C; cat > "$1"; chmod 755 "$1"' sh "$lab/$module.prior" <"$restore/prior.so"
    check "$old" "$lab/$module.prior"
    asgame mv -T "$lab/$module.prior" "$lab/$module"
    install -m644 "$restore/config.json" "$config"
    install -m644 "$restore/lan.sha256" "$manifest"
    restart
    exit 6
}
trap fallback ERR
systemctl stop fronchguard-d6
! pgrep -x hlds_linux >/dev/null || fallback
asgame mv -T "$candidate" "$lab/$module"
check "$new" "$lab/$module"
sed -i "s/$old/$new/" "$manifest" "$config"
restart
sleep 8
systemctl is-active --quiet fronchguard-d6
ss -ltnH 'sport = :27031' | grep -F '192.0.2.10:27031'
asgame /usr/bin/python3 -IB central_watch.py
trap - ERR
echo 'D12 AUTH READY'
