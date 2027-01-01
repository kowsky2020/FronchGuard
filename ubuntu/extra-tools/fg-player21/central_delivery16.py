"""Isolated mail worker. One systemd Accept=yes request per call.
The dedicated credential contains only a player SMTP account. No D14 fallback.
"""
from email.message import EmailMessage
import json
import os
from pathlib import Path
import re
import sys


def message(sender,request):
    recipient=request['login']
    mode=request['mode']
    code=request['code']
    if not (len(recipient)<=254 and '..' not in recipient and
            re.fullmatch(r'[a-z0-9][a-z0-9._+-]*@[a-z0-9-]+(?:[.][a-z0-9-]+)+',recipient)
            and re.fullmatch('[0-9]{8}',code)):
        raise ValueError()
    what={'new':'Crear cuenta','login':'Iniciar sesión','recover':'Recuperar cuenta'}[mode]
    msg=EmailMessage()
    msg['To']=recipient
    msg['From']=sender
    msg['Subject']='FronchGuard · '+what
    msg.set_content(f'{what}\n\nIngresá {code} en FronchGuard. El código vence en 5 minutos. '
                    'No se lo envíes a nadie. Si no pediste este código, ignorá el mensaje.')
    return msg


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from central_mail import gmail
    try:
        req=json.loads(sys.stdin.buffer.readline(2048))
        config=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'player-smtp').read_bytes())
        if set(config)!={'sender','password'}:
            raise ValueError()
        gmail(config,message(config['sender'],req))
        print('OK',flush=True)
    except Exception:
        sys.exit(1)
