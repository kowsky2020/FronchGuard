#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
test ! -e /etc/fg-player21/player-smtp
test ! -e /etc/systemd/system/fg-player21.socket
test ! -e /etc/systemd/system/fg-player21@.service
dir=/usr/local/lib/fg-player21
install -d -m 0755 "$dir"
install -m644 /usr/local/lib/fg-player18/{central_mail.py,central_delivery16.py} "$dir/"
install -m644 central_socket24.unit "$dir/fg-player21.socket"
install -m644 central_worker24.unit "$dir/fg-player21@.service"
cd "$dir"
sha256sum -c - <<'CHECK'
cd56bfa959b25f31fd2e95e4a5aa09462d20910f0462a10680a206ed5d3022bb  fg-player21.socket
34d779eef217033185f06fcb10659765ef053b808e354c042520b09c6008927c  fg-player21@.service
39137fc9c99922440f5ad86a31baabd392664ad39c9fe5c1e9df3cdc3426d7f9  central_mail.py
8d36bc7abedd0d6ab7231397fa421e78ac0ac1d490c9bfb620955d86eef8c626  central_delivery16.py
CHECK
systemd-analyze verify ./fg-player21.socket ./fg-player21@.service
install -d -m 0700 /etc/fg-player21
python3 -IB -c '
import sys,os,getpass,json,re
sys.path.insert(0,"/usr/local/lib/fg-player21")
from central_mail import gmail
if not sys.stdin.isatty(): raise SystemExit(1)
sender=input("Gmail exclusivo de jugadores: ").strip().lower()
if sender!="fg-example-3@example.invalid": raise SystemExit("Remitente incorrecto")
password="".join(getpass.getpass("Contrasena de aplicacion de jugadores (oculta): ").split())
if not re.fullmatch("[A-Za-z0-9]{16}",password): raise SystemExit("Formato incorrecto")
cfg=dict(sender=sender,password=password)
try: gmail(cfg)
except Exception: raise SystemExit("No se pudo validar Gmail")
with open("/etc/fg-player21/player-smtp","x") as f:
    json.dump(cfg,f)
    f.flush()
    os.fsync(f.fileno())
'
install -m644 fg-player21.socket fg-player21@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fg-player21.socket
systemctl is-active fg-player21.socket
echo D24-MAIL-OK
