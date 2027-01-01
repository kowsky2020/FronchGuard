"""Anonymous signed RC6 channel. No issuer, accounts or membership logic."""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from central_compat23 import CSS, SITE, PREFIX, END, Limits, trust, require, HEADERS

NAME='FronchGuard.exe'
SHA='34c326081c6b9e2db8fa7eb0e34b06ac1ed0c4650d007ada1f05eb9fbaadb394'
RC6='36788ad2682bde2b433d1f99ba3dbaadd9577188b69c39061a4a8c238d8bf7ef'
START=1798745825
LINK=f'<a class="compat23" href="{PREFIX}{NAME}" download="{NAME}">Descargar FronchGuard</a>'


class Download:
    def __init__(self,other,root,folder):
        self.other=other
        self.limits=Limits()
        self.files={n:trust.read(folder/n,size) for n,size in
                    [(NAME,36595712),('release21.txt',512),('release21.sig',64)]}
        text=self.files['release21.txt']
        Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(self.files['release21.sig'],text)
        require(text==f'FG-PUBLIC-21\n{SITE}\n{NAME}\n{START}\n{END}\n{SHA}\n'.encode())
        require(hashlib.sha256(self.files[NAME]).hexdigest()==SHA)
        require(f'FG-BUILD-22|CANDIDATE409|play.fronchguard.net.ar|{RC6}|END'.encode() in self.files[NAME])
        self.files['version25']=RC6.encode()
        self.css=trust.read(root/'central.css')+CSS
        html=trust.read(root/'central_public.html').decode().replace('Beta privada','Beta')
        head,rest=html.split('<div><small>BETA POR INVITACIÓN</small>',1)
        _,tail=rest.split('<details><summary>Servidores · Linux i386</summary>',1)
        tail=tail.replace('<nav id="tabs"',LINK+'<nav id="tabs"')
        self.html=(head+f"""<div><small>WINDOWS · STEAM Y GOLDCLIENT</small><h1>FronchGuard</h1>
<p>Descargá el instalador para Counter-Strike 1.6 sin cuenta ni invitación.</p>
{LINK}
<p>Abrí FronchGuard antes que el juego. Ingresá con tu cuenta de jugador y confirmá el código del correo.</p>
<p><strong>Beta local.</strong> Solo equipos ya vinculados y autorizados pueden jugar en la red de prueba.
Podés crear tu cuenta ahora. La vinculación de equipos nuevos y las partidas por Internet todavía no están habilitadas.</p>
<div class="downloads"><details><summary>Verificar el instalador · D40.4</summary>
<p>Firma de publicación Ed25519 de FronchGuard. Sin firma Authenticode de Windows.</p>
<p class="digest23">SHA-256<br>{SHA}</p>
<a href="{PREFIX}release21.txt">Manifiesto</a> · <a href="{PREFIX}release21.sig">Firma</a></details>
<details><summary>Servidores · Linux i386</summary>"""+tail).encode()

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        page=path in ('/','/central','/central/','/central/panel.css')
        if not page and not path.startswith(PREFIX):
            return self.other(env,start)
        try:
            require(env.get('REMOTE_ADDR')=='127.0.0.1' and env.get('HTTP_HOST')==SITE)
            require(env.get('REQUEST_METHOD') in ('GET','HEAD'))
            headers=list(HEADERS)+[('Cross-Origin-Resource-Policy','same-origin')]
            if page:
                data,mime=(self.css,'text/css') if path.endswith('.css') else (self.html,'text/html')
                if not START<=trust.now()<END and mime=='text/html':
                    data=data.replace(LINK.encode(),b'<p>Actualizaci&oacute;n pendiente</p>')
                mime+='; charset=utf-8'
            else:
                name=path[len(PREFIX):]
                require(name in self.files and START<=trust.now()<END)
                if name==NAME and env['REQUEST_METHOD']=='GET':
                    self.limits.check('download25','installer')
                data,mime=self.files[name],'application/octet-stream'
                headers.append(('Content-Disposition',f'attachment; filename="{name}"'))
        except Exception:
            start('403 Forbidden',HEADERS+[('Content-Length','0')])
            return [b'']
        start('200 OK',headers+[('Content-Type',mime),('Content-Length',str(len(data)))])
        return [data if env['REQUEST_METHOD']=='GET' else b'']


def compose(app,root):
    from central_players24 import Players
    panel=Players(Download(app,root,root/'beta'),app.c)
    panel.form=panel.form.replace('La descarga disponible comprueba Windows. El acceso al juego por Internet sigue en preparación.'.encode(),
        'La cuenta está creada. Para jugar hace falta un equipo vinculado y un servidor autorizado.'.encode())
    return panel
