#!/bin/bash
# VM only. Upgrade the reviewed D31 module to D31.1.
set -euo pipefail
umask 077
test "$EUID" = 0
lab=/home/fronchguard-example/account-11
module=$lab/cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so
manifest=/usr/local/lib/fronchguard-d6/lan.sha256
config=/etc/fronchguard-lab04/config.json
old=ff1f98ec6ce39fc319a3825f72e15039ae1e8939fdb6dfd3f3c7cc89f9a56aaf
new=de3116933b427f0a8a89a2b7a37559c6f1aa1f35a2f253cc70c2bb5d1e4312fa
candidate=/home/fronchguard-example/account-01/trial1/build31/fronchguard_mm_i386.so
asgame(){ runuser -u fronch -- "$@"; }
check(){ echo "$1  $2" | sha256sum -c -; }
empty(){
    local peers
    asgame python3 -IB - <<'PY'
import re,subprocess,tempfile,time,pathlib
with tempfile.TemporaryDirectory() as d:
    file=pathlib.Path(d)/'status'
    cmd=['screen','-S','fg-d3-lab','-p','0','-X']
    subprocess.run(cmd+['stuff','status\n'],check=True,timeout=5)
    time.sleep(1)
    subprocess.run(cmd+['hardcopy',str(file)],check=True,timeout=5)
    rows=re.findall(rb'(?m)^players\s*:\s*(\d+) active',file.read_bytes())
    if not rows or int(rows[-1]):raise SystemExit('HLDS busy or unknown')
    print('HLDS empty')
PY
    peers=$(ss -Hnt state established '( sport = :27031 )')
    test -z "$peers"
    if pgrep -f '^python3 -IB central_resume16.py' >/dev/null; then return 1; fi
}
ready(){
    systemctl restart fronchguard-lab04
    for i in {1..20}; do
        if test -S /run/fronchguard-lab04/health.sock; then break; fi
        sleep 1
    done
    test -S /run/fronchguard-lab04/health.sock
    (cd "$lab"; asgame sha256sum -c "$manifest")
    asgame python3 -IB /usr/local/lib/fronchguard-d6/lab04_preflight.py "$lab"
    systemctl start fronchguard-d6
    sleep 10
    systemctl is-active fronchguard-d6
    test "$(pgrep -xc hlds_linux)" = 1
    ss -Hlun 'sport = :27018' | grep -F '0.0.0.0:27018'
    ss -Hltn 'sport = :27031' | grep -F '192.0.2.10:27031'
}
for unit in fg-panel fronchguard-d6 fronchguard-d5 fronchguard-lab04; do
    systemctl is-active "$unit"
done
empty
check "$old" "$module"
check "$new" "$candidate"
for f in "$manifest" "$config"; do
    test ! -L "$f"
    test "$(stat -c %u "$f")" = 0
    test "$(grep -oF "$old" "$f" | wc -l)" = 1
done
(cd "$lab"; asgame sha256sum -c "$manifest")
save=$(mktemp -d /var/lib/fg311-rollback.XXXXXXXX)
echo "D31.1 rollback $save"
asgame cat "$module" >"$save/prior.so"
check "$old" "$save/prior.so"
cp -p "$config" "$manifest" "$save/"
swap(){
    local tmp
    tmp=$(asgame mktemp "$module.XXXXXXXX")
    asgame tee "$tmp" <"$1" >/dev/null
    asgame chmod 755 "$tmp"
    check "$2" "$tmp"
    asgame mv -T "$tmp" "$module"
    check "$2" "$module"
}
restore(){
    trap - EXIT
    echo 'D31 failed, restoring previous build'
    systemctl stop fronchguard-d6
    if pgrep -x hlds_linux >/dev/null; then exit 5; fi
    swap "$save/prior.so" "$old"
    cp -p "$save/config.json" "$config"
    cp -p "$save/lan.sha256" "$manifest"
    ready
    echo 'D31 restored'
    exit 6
}
empty
trap restore EXIT
systemctl stop fronchguard-d6
if pgrep -x hlds_linux >/dev/null; then exit 4; fi
swap "$candidate" "$new"
sed -i "s/$old/$new/" "$manifest" "$config"
ready
trap - EXIT
echo 'D31.1 READY'
