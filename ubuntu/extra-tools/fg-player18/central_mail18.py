"""D18 isolated player SMTP worker. The lab allowlist contains only the operator's inbox."""
import sys
import os
import re
import json
import socket
import hashlib
import getpass
import secrets
import hmac
import time
import tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
ACCOUNT=Path('/etc/fg-player18/player-smtp')
LIB=Path('/usr/local/lib/fg-player18')
SOCK='/run/fg-player18.sock'
ADMIN='056ed49fc5c7b8814cf077c551bfcf3e8984f13e77400a9899725ed917a52fd3'
PRIOR='fbc8f413a4399b84fe1b25324ad57121303270cbffeab5a1a4fcbc80774f3ed0'


def require(ok):
    if not ok:
        raise ValueError('Invalid D18 input')


def pin(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def validate(sender,recipient):
    if not re.fullmatch('[a-z0-9]+(?:[.][a-z0-9]+)*@gmail[.]com',sender):
        raise ValueError('Formato del Gmail remitente incorrecto.')
    canonical=sender.split('@')[0].replace('.','')+'@gmail.com'
    if pin(canonical) in (ADMIN,PRIOR):
        raise ValueError('Ese Gmail ya pertenece a administracion. Usa otro remitente.')
    if pin(recipient)!=ADMIN:
        raise ValueError('El destino debe ser el correo de ingreso del administrador de Central.')


def send():
    from central_delivery16 import message
    from central_mail import gmail
    cfg=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'player-smtp').read_bytes())
    validate(cfg['sender'],cfg['recipient'])
    raw=sys.stdin.buffer.read(2049)
    require(len(raw)<=2048)
    req=json.loads(raw)
    require(set(req)=={'login','code','mode'} and req['login']==cfg['recipient'])
    gmail(cfg,message(cfg['sender'],req))
    print('OK',flush=True)


def request(login,code,mode):
    require(pin(login)==ADMIN)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(22)
        s.connect(SOCK)
        s.sendall(json.dumps(dict(login=login,mode=mode,code=code)).encode()+b'\n')
        s.shutdown(socket.SHUT_WR)
        require(s.makefile('rb').read(16)==b'OK\n')


def setup():
    from central_mail import gmail
    require(os.getuid()==0 and sys.stdin.isatty() and ROOT==LIB)
    require(not ACCOUNT.exists())
    for _ in range(4):
        sender=input('Gmail exclusivo para jugadores: ').strip().lower()
        recipient=input('Gmail personal de ingreso del administrador de Central: ').strip().lower()
        try:
            validate(sender,recipient)
            break
        except ValueError as error:
            print(error)
    else:
        raise ValueError()
    for _ in range(3):
        password=''.join(getpass.getpass('Contrasena de aplicacion de jugadores (oculta): ').split())
        if re.fullmatch('[a-zA-Z0-9]{16}',password):
            break
        print('Se necesitan 16 caracteres sin contar espacios.')
    else:
        raise ValueError()
    cfg=dict(sender=sender,recipient=recipient,password=password)
    gmail(cfg)
    ACCOUNT.parent.mkdir(mode=0o700,exist_ok=True)
    require(not ACCOUNT.parent.is_symlink() and ACCOUNT.parent.stat().st_uid==0 and ACCOUNT.parent.stat().st_mode&0o077==0)
    with tempfile.NamedTemporaryFile(dir=ACCOUNT.parent,mode='w',delete=False) as f:
        json.dump(cfg,f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,ACCOUNT)
    print('D18 SMTP OK',flush=True)


def smoke():
    require(os.getuid()!=0 and sys.stdin.isatty())
    login=input('Confirma el Gmail de destino del administrador: ').strip().lower()
    code=f'{secrets.randbelow(100000000):08d}'
    start=time.monotonic()
    request(login,code,'new')
    for attempt in range(3):
        received=getpass.getpass('Codigo de 8 digitos del correo (oculto): ').strip()
        require(time.monotonic()-start<300)
        if hmac.compare_digest(received,code):
            print('D18 MAIL VERIFIED')
            return
    raise ValueError()


if __name__=='__main__':
    os.umask(0o077)
    try:
        {'setup':setup,'send':send,'smoke':smoke}[sys.argv[1]]()
    except Exception as e:
        if sys.argv[1:]!=['send']:
            print('D18 detenido',type(e).__name__,getattr(e,'smtp_code',''))
        sys.exit(1)
