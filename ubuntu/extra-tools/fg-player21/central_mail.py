"""D14.1 operator setup and single-recipient Gmail transport. No HTTP listener."""
from email.message import EmailMessage
from pathlib import Path
import getpass
import json
import os
import re
import smtplib
import ssl
import sys
import tempfile

CONFIG=Path('/etc/fg-mail/account.json')


def gmail(config,message=None):
    with smtplib.SMTP_SSL('smtp.gmail.com',465,timeout=10,context=ssl.create_default_context()) as smtp:
        smtp.login(config['sender'],config['password'])
        if message is not None:
            from email.utils import make_msgid, formatdate

            if 'Message-ID' not in message:
                message['Message-ID'] = make_msgid()

            if 'Date' not in message:
                message['Date'] = formatdate(localtime=False)

            refused = smtp.send_message(message)

            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)

            print(
                'FG SMTP ACCEPTED',
                file=sys.stderr,
                flush=True
            )


def configure():
    if os.getuid()!=0 or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError()
    sender=input('Gmail del remitente: ').strip().lower()
    recipient=input('Correo exacto del administrador de Central que recibira los codigos: ').strip().lower()
    if not re.fullmatch(r'[a-z0-9._+-]+@gmail\.com',sender) or not re.fullmatch(r'[a-z0-9._+-]+@[a-z0-9.-]+',recipient):
        raise ValueError()
    print('Usa la contrasena de aplicacion del Gmail remitente. No uses la de inicio de sesion.')
    print('Son 16 caracteres, normalmente en 4 grupos. Para pegar en la terminal usa Ctrl+Shift+V o clic derecho.')
    for _ in range(4):
        raw=getpass.getpass('Contrasena de aplicacion de Google (oculta): ')
        password=''.join(raw.split())
        if not re.fullmatch('[a-zA-Z0-9]{16}',password):
            print('Formato incorrecto. Se requieren 16 caracteres sin contar espacios. No se envio nada.')
            continue
        config=dict(sender=sender,recipient=recipient,password=password)
        try:
            gmail(config)
        except smtplib.SMTPAuthenticationError:
            print('Google rechazo el acceso. Verifica que la contrasena de aplicacion corresponda al remitente.')
            continue
        break
    else:
        raise SystemExit('Configuracion cancelada sin guardar.')
    CONFIG.parent.mkdir(mode=0o700,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=CONFIG.parent,mode='w',delete=False) as f:
        json.dump(config,f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,CONFIG)
    print('D14.1 GMAIL OK')


def send(config,request):
    recipient,code=request.split()
    if recipient!=config['recipient'] or not re.fullmatch('[0-9]{8}',code):
        raise ValueError()
    msg=EmailMessage()
    msg['From']=config['sender']
    msg['To']=recipient
    msg['Subject']='FronchGuard Central · Inicio de sesión'
    msg.set_content(f'Tu código de acceso es {code}.\n\nVence en cinco minutos y solo sirve para el intento en curso. '
                    'Ingresalo únicamente en la ventana de Central donde lo pediste. '
                    'Nunca lo compartas. Si no lo pediste, revisá tu cuenta y avisá al operador.')
    gmail(config,msg)


if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['setup']:
            configure()
        elif sys.argv[1:]==['send']:
            cfg=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'gmail').read_text())
            send(cfg,sys.stdin.readline(300))
            print('OK',flush=True)
        else:
            raise ValueError()
    except Exception as exc:
        if sys.argv[1:]==['setup']:
            print('D14.1 Gmail fallo',type(exc).__name__)
        sys.exit(1)
