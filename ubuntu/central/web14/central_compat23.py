"""Public diagnostic only. No access to accounts, sessions, or PKI."""
import hashlib
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from central_web import HEADERS,Limits,trust,require

SITE='fg-beta.example.invalid:8443'
NAME='FronchGuard-Compatibilidad.exe'
SHA='c838399cfeef14d5c4adc35e3e2452eb38e40e04cc40f042ab043e1557d03b3d'
END=1799712000
PREFIX='/central/descargar/'
LINK=f'<a class="compat23" href="{PREFIX}{NAME}" download="{NAME}">Descargar prueba de compatibilidad</a>'
CSS=b"""
a.compat23{display:inline-block;background:#54e3c0;color:#082820;padding:14px 18px;border-radius:9px;font-weight:700;text-decoration:none;margin:8px 0 14px}
a.compat23:hover,a.compat23:focus-visible{background:#8ef4d9;outline:2px solid #fff;outline-offset:3px}
.digest23{overflow-wrap:anywhere;font-size:.85rem;color:#a1b3c6}
"""


def verify(binary,manifest,signature):
    Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(signature,manifest)
    require(manifest==f'FG-COMPAT-23\n{SITE}\n{NAME}\n7276032\n{SHA}\n{END}\n'.encode())
    require(len(binary)==7276032 and hashlib.sha256(binary).hexdigest()==SHA)
    require(b'FG-COMPAT-23|RC5|1799712000|END' in binary)


def landing(html):
    head,rest=html.split('<div><small>BETA POR INVITACIÓN</small>',1)
    _,tail=rest.split('<details open><summary>Jugadores · Windows</summary>',1)
    require(tail.count('<nav id="tabs"')==1)
    tail=tail.replace('<nav id="tabs"',LINK+'<nav id="tabs"')
    return (head+f"""<div><small>PRUEBA GRATUITA · WINDOWS</small><h1>FronchGuard</h1>
<p>Comprobá los ocho requisitos de Windows para Counter-Strike 1.6. No necesitás una cuenta ni una invitación.</p>
{LINK}
<p>Ejecutá el archivo y elegí <strong>Comprobar Windows</strong>. El resultado queda en tu PC. Esta prueba no crea cuentas ni permite jugar. El acceso externo sigue en preparación.</p>
<div class="downloads">
<details><summary>Verificar la descarga · 6,9 MiB</summary>
<p>Firma de publicación Ed25519 de FronchGuard. El ejecutable no tiene firma Authenticode de Windows.</p>
<p class="digest23">SHA-256<br>{SHA}</p>
<a href="{PREFIX}compat23.txt">Manifiesto</a> · <a href="{PREFIX}compat23.sig">Firma</a></details>
<details><summary>Ya tengo una invitación para jugar</summary>"""+tail).encode()


class Compat:
    def __init__(self,other,folder):
        self.other=other
        self.limits=Limits()
        self.files={n:trust.read(folder/n,size) for n,size in
                    [(NAME,7276032),('compat23.txt',512),('compat23.sig',64)]}
        verify(self.files[NAME],self.files['compat23.txt'],self.files['compat23.sig'])
        self.html=landing(trust.read(folder/'central_public.html').decode())
        self.css=trust.read(folder/'central.css')+CSS

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        page=path in ('/','/central','/central/','/central/panel.css')
        if not path.startswith(PREFIX) and (not page or time.time()>=END):
            return self.other(env,start)
        try:
            require(env.get('REMOTE_ADDR')=='127.0.0.1' and env.get('HTTP_HOST')==SITE)
            require(env.get('REQUEST_METHOD') in ('GET','HEAD'))
            headers=list(HEADERS)+[('Cross-Origin-Resource-Policy','same-origin')]
            if page:
                data,mime=(self.css,'text/css') if path.endswith('.css') else (self.html,'text/html')
                mime+='; charset=utf-8'
            else:
                name=path[len(PREFIX):]
                require(name in self.files and time.time()<END)
                if name==NAME and env['REQUEST_METHOD']=='GET':
                    self.limits.check('compat23','installer')
                data,mime=self.files[name],'application/octet-stream'
                headers.append(('Content-Disposition',f'attachment; filename="{name}"'))
        except Exception:
            start('403 Forbidden',HEADERS+[('Content-Length','0')])
            return [b'']
        start('200 OK',headers+[('Content-Type',mime),('Content-Length',str(len(data)))])
        return [data if env['REQUEST_METHOD']=='GET' else b'']
