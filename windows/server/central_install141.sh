#!/bin/bash
set -Eeuo pipefail
dir=/usr/local/lib/fg-central/web14
units=/etc/systemd/system
umask 022
test ! -e "$units/fg-mail.socket"
test ! -e "$units/fg-mail@.service"
systemctl is-active fg-public
stage=$(mktemp -d "$dir/.d141.XXXXXXXX")
old=$stage/old
mkdir -m700 "$old"
for f in central_public.py central_public.html central.js central.css; do
    install -m644 "$dir/$f" "$old/"
done
for f in central_public.py central_public.html central.js central.css central_factors.py central_mail.{py,socket,service}; do
    install -m644 "$f" "$stage/"
done
cd "$stage"
sha256sum -c - <<'EOF'
dadbbab393080cc3bb15bc062748cd28aedf9f31bd9a87f3dcd79a87e1c1b0fa  central_public.py
d5c86e58b6b92ab714bed7cf79f6783e5ef11b18acb907d95854679643326484  central_public.html
15efca323f17bcbce3774562661b1018def71e5d17b92013ae750d744ee62404  central.js
58b870366c9e64007896a49eab89979a8a3458eb5e028bf89adcbc6ae729a064  central.css
c6421341f1fafd98c80a127f74a6027cbe4a9d897bf3219d6d4a87e252937ac3  central_factors.py
39137fc9c99922440f5ad86a31baabd392664ad39c9fe5c1e9df3cdc3426d7f9  central_mail.py
bf3f31b805320bc97bac83b27ea62f2e5e30991b4a26e49fe392375153b9be8f  central_mail.service
02f59cdd6b4d2624491df4f13ee93906408c3b4464360e97d104a78e1f9918a9  central_mail.socket
EOF
rollback(){
    trap - ERR
    set +e
    for f in central_public.py central_public.html central.js central.css; do
        install -m644 "$old/$f" "$dir/$f"
    done
    systemctl disable --now fg-mail.socket
    for f in fg-mail.socket fg-mail@.service; do
        if test -f "$units/$f"; then mv "$units/$f" "$stage/"; fi
    done
    systemctl daemon-reload
    systemctl restart fg-public
    echo 'D14.1 rollback'
    exit 1
}
trap rollback ERR
install -m644 central_mail.socket "$units/fg-mail.socket"
install -m644 central_mail.service "$units/fg-mail@.service"
install -m644 central_mail.py "$dir/"
systemctl daemon-reload
systemctl enable --now fg-mail.socket
for f in central_factors.py central_public.py central.js central.css central_public.html; do
    mv -T "$f" "$dir/$f"
done
systemctl restart fg-public
curl -fsS --retry 4 --retry-connrefused -H 'Host: fg-beta.example.invalid:8443' http://127.0.0.1:27445/central/ | cmp - "$dir/central_public.html"
runuser -u fgcentral -- python3 -IB -c 'import sqlite3
db=sqlite3.connect("file:/var/lib/fg-central/central.db?mode=ro",uri=True)
assert db.execute("pragma quick_check").fetchall()==[("ok",)]
assert not db.execute("pragma foreign_key_check").fetchall()
assert db.execute("SELECT 1 FROM web_devices JOIN panel_admin USING(login)").fetchone()
print("Admin passkey OK")'
for u in fg-public fg-mail.socket fg-panel fg-central; do systemctl is-active "$u"; done
trap - ERR
echo 'D14.1 WEB OK'
if test -f /etc/fg-mail/account.json; then echo 'Gmail configured'; else echo 'Gmail setup pending'; fi
