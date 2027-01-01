#!/bin/bash
# Extend only the private panel. Keep the legacy channel and running HLDS.
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" = 0
sha256sum -c install12.sha256
dir=/usr/local/lib/fg-central
units=/etc/systemd/system
prior="$dir/pre-d12"
test ! -e "$prior" && test ! -e "$dir/public/rc4" || exit 2
for ext in service timer; do test ! -e "$units/fg-d12-watch.$ext"; done
(cd "$dir"; sha256sum -c - <<'EOF'
479a48095215feaa0e267baa2f44aba3d7cf2032de2b8b75416cc96d9b6b0911  central_web.py
87fb93831ec0adb16b8ee4e0fb5c00e03c98bdccb275c5b92a2fdfbd58583921  central_trust.py
4832ea36d0137e351fd549f77f56ec411db0d0da38cb081b422517fc0b33ca01  central_portal.py
4be2f39d8e5564cc9950967e2f32279da2b65eaaeefb7653b1ea30776695e521  central_api.py
EOF
)
systemctl is-active fg-central fg-panel fg-d9 fronchguard-d6
umask 022
install -d -m700 "$prior"
for src in central_{trust,web,portal,api}.py; do install -m644 "$dir/$src" "$prior/"; done
rollback(){
    echo 'D12 rollback'
    set +e
    systemctl disable --now fg-d12-watch.timer
    for src in central_{trust,web,portal,api}.py; do install -m644 "$prior/$src" "$dir/$src"; done
    systemctl restart fg-panel
}
trap rollback ERR
install -d -m755 "$dir/public/rc4"
install -m644 public/rc4/{fg-release.tsv,fg-release.sig,FronchGuardGuiRecoveryLab.exe,FronchGuardLauncherWorker.exe} "$dir/public/rc4/"
for src in central_{trust,web,portal,api,watch}.py; do
    install -m644 "$src" "$dir/$src.d12"
    mv -T "$dir/$src.d12" "$dir/$src"
done
for ext in service timer; do install -m644 "central_watch.$ext" "$units/fg-d12-watch.$ext"; done
systemctl daemon-reload
systemctl start fg-d12-watch.service
systemctl restart fg-panel
host=fg-beta.example.invalid
get(){ curl --noproxy '*' --resolve "$host:443:100.94.132.18" --max-time 8 --retry 4 --retry-all-errors -fsS "https://$host/central/$1"; }
get version | grep -x '369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849'
get v12/version | grep -x '584356c2806fa42e846617f0bbcdd8408802f8affb405cc40ed4becb88666f40'
systemctl enable --now fg-d12-watch.timer
systemctl is-active fg-panel fg-d9 fg-central fronchguard-d6 fg-d12-watch.timer
trap - ERR
echo 'D12 READY'
