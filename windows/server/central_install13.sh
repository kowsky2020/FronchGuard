#!/bin/bash
# D13 single lab upgrade. Run as fronch, elevate only after checking the live lab.
set -Eeuo pipefail
dir=/usr/local/lib/fg-central
zip=FronchGuard-D12-Beta.zip
files=(central_portal.py central_web.py central.js)
if (( EUID != 0 )); then
    sudo -v
    python3 -IB central_rotation.py check-empty
    exec sudo -n bash "$0"
fi
test "$SUDO_USER" = fronch
test ! -e "$dir/$zip"
(cd "$dir"; sha256sum -c - <<'EOF'
b60966775c187e9f86b0440b399ddb150536788465b26b421f2f4991a149e37f  central_portal.py
c390bac35b9752f8b0565ed75fca1f4c8f0e26814132163389922a1e0fee488e  central_web.py
ce9fd5795d0bf55260e5f1c9b80ded7c6a0f0718afd9d3d58b6b8ccd977bf96c  central.js
EOF
)
prior=$(mktemp -d "$dir/.d13.XXXXXXXX")
echo "D12 files saved at $prior"
for f in "${files[@]}"; do install -m644 "$dir/$f" "$prior/"; done
mkdir -m700 "$prior/new"
for f in "${files[@]}" "$zip"; do
    test -f "$f" && test ! -L "$f" || exit 1
    install -m644 "$f" "$prior/new/"
done
(cd "$prior/new"; sha256sum -c - <<'EOF'
963981311270365df6bb493a9d284c754fa3188549723bc3cbfe46b8b06d3411  central_web.py
fd205b7ea40a9fd83f0b5468094191dac60d37c0cda5ea31dfd21dc614a37d56  central_portal.py
48cd1cf13462a9a3f7ec870c6ea30a3d5e659c9144cccaf259cbfa6e7fac638e  central.js
ae531fff850334086460bb53cc6f10a04750dc0ae3920d492501803ba33460fc  FronchGuard-D12-Beta.zip
EOF
)
rollback(){
    trap - ERR
    set +e
    echo 'D13 rollback'
    for f in "${files[@]}"; do install -m644 "$prior/$f" "$dir/$f"; done
    if test -f "$dir/$zip"; then mv "$dir/$zip" "$prior/"; fi
    systemctl restart fg-panel
    exit 1
}
connections=$(ss -tnH state established '( sport = :27031 )')
test -z "$connections"
trap rollback ERR
for f in "$zip" "${files[@]}"; do mv -T "$prior/new/$f" "$dir/$f"; done
systemctl restart fg-panel
host=fg-beta.example.invalid
curl --noproxy '*' --resolve "$host:443:100.94.132.18" --max-time 8 --retry 3 --retry-all-errors -fsS "https://$host/central/panel.js" | cmp - "$dir/central.js"
runuser -u fronch -- python3 -IB "$dir/central_migrate.py" check
runuser -u fgcentral -- python3 -IB -c 'import sqlite3
with sqlite3.connect("file:/var/lib/fg-central/central.db?mode=ro",uri=True) as db:
    assert db.execute("pragma quick_check").fetchall()==[("ok",)]
    assert not db.execute("pragma foreign_key_check").fetchall()
    for table in ("panel_offer","panel_reset"):
        db.execute("SELECT 1 FROM "+table+" LIMIT 1")'
for svc in fg-panel fg-central fg-d9 fronchguard-d6 fg-d12-watch.timer; do systemctl is-active "$svc"; done
trap - ERR
echo 'D13 READY'
