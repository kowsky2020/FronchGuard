#!/bin/bash
# Unprivileged D37 lab run. No updates or server restarts.
set -euo pipefail
umask 077
ulimit -c 0
test "$EUID" != 0
cd /home/fronchguard-example/account-05
lab=/home/fronchguard-example/account-11
module="$lab/cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so"
expected=33b400bf9610dffd96846a6c9295c41e30c631113d6e8274a926574bda9be932
check(){
    systemctl is-active --quiet fronchguard-d6
    for svc in fronchguard-lab04 fronchguard-d5 fg-panel; do systemctl is-active --quiet "$svc"; done
    echo "$expected  $module" | sha256sum -c -
    test "$(pgrep -x hlds_linux)" = "$pid"
    awk -v ino="$(stat -c %i "$module")" -v path="$module" '$5==ino && $6==path && NF==6 {ok=1} END{exit !ok}' "/proc/$pid/maps"
    python3 -IB /usr/local/lib/fronchguard-d6/lab04_preflight.py "$lab"
    ss -Hlun 'sport = :27018' | grep -Fq '0.0.0.0:27018'
    ss -Hltn 'sport = :27031' | grep -Fq '192.0.2.10:27031'
}
pid=$(pgrep -x hlds_linux)
[[ "$pid" =~ ^[0-9]+$ ]]
check
python3 -IB probe37.py test
run=$(mktemp -d ./checks.XXXXXXXX)
python3 -IB probe37.py 55 >"$run/summary"
awk '$1=="D37_TIMING" && NF==10 && $2>last && $4>0 && $5>=10000000 && $10<=$8 {last=$2; n++; overlap+=($10>0)} END{print "D37 windows",n,"overlaps",overlap;exit n<3}' "$run/summary"
check
echo "D37 CHECK OK $run"
