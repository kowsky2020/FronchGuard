#!/bin/bash
# Unprivileged D39 lab run. No updates or server restarts.
set -euo pipefail
umask 077
ulimit -c 0
test "$EUID" != 0
expected_players=${1:-any}
[[ "$expected_players" =~ ^(any|[0-9]|10)$ ]]
cd /home/fronchguard-example/account-07
lab=/home/fronchguard-example/account-11
module="$lab/cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so"
expected=67faf142acce079accd9bb6447f37f3b1d086e229e1dc7f7179386ab91c7ce5a
check(){
    systemctl is-active --quiet fg-deploy38.timer
    systemctl is-enabled --quiet fg-deploy38.timer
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
python3 -IB /home/fronchguard-example/account-06/probe38.py test
run=$(mktemp -d ./checks.XXXXXXXX)
python3 -IB /home/fronchguard-example/account-06/probe38.py 55 >"$run/summary"
awk -v players="$expected_players" '
    $1=="D38_TIMING" && NF==14 && (players=="any" || $3==players) &&
    $11>ticks && $12<=$13 && $14==0 && $2>last && $4>0 &&
    $5>=10000000 && $10<=$8 {ticks=$11;last=$2; n++; overlap+=($10>0)}
    END{print "D38 windows",n,"overlaps",overlap;exit (n<3 || n!=NR)}
' "$run/summary"
check
echo "D39 CHECK OK $run"
