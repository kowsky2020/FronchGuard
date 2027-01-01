"""D14 temporary browser, virtual authenticator and disposable Central database."""
import io
import json
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server
import central_public as p
from central_browser import call,poll,ADMIN,PLAYER


def exercise(base):
    from central_network import Network
    c=Network(base/'db',Path('public'))
    admin=c.bootstrap(ADMIN)
    from central_migrate import migrate
    for role in p.trust.ROLES:
        c.sync(role,(c.public/(role+'.bundle')).read_bytes())
    c.update(c.public/'rc3')
    migrate(c)
    app=p.Web(c)
    pair=app.pair()
    session=c.login(ADMIN,admin)
    invite=c.action(ADMIN,session,'offer',dict(player=PLAYER,server='server-dynamic',create=True))['once']
    def deny(op,args,**changes):
        body=json.dumps(dict(op=op,args=args)).encode()
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=p.SITE,HTTP_ORIGIN=p.ORIGIN,
                 HTTP_X_FG_PANEL='1',HTTP_TAILSCALE_USER_LOGIN=ADMIN,REQUEST_METHOD='POST',
                 CONTENT_TYPE='application/json',CONTENT_LENGTH=str(len(body)),PATH_INFO='/central/api',
                 HTTP_COOKIE=p.COOKIE+'='+session)
        env.update(changes)
        env['wsgi.input']=io.BytesIO(body)
        status=[]
        app(env,lambda s,h:status.append(s))
        assert status==['403 Forbidden']
    args=dict(mode='pair',code=admin,pair=pair)
    deny('snapshot',{})
    deny('login',args)
    deny('begin',args,HTTP_ORIGIN='https://'+p.HOST)
    deny('begin',args,HTTP_HOST=p.HOST)
    deny('begin',args,HTTP_X_FG_PANEL='')
    deny('begin',dict(args,pair='0'*64))
    deny('begin',dict(mode='login',code=admin))
    deny('begin',dict(mode='register',code='0'*64))
    ticket=app.begin(args)['ticket']
    deny('finish',dict(ticket=ticket,response={}))
    with c.tx() as db:
        assert not db.execute('SELECT 1 FROM web_pending').fetchone()
    print('D14 isolated refusals OK',flush=True)
    with make_server('127.0.0.1',0,app) as http:
        p.SITE='localhost:'+str(http.server_port)
        p.ORIGIN='http://'+p.SITE
        p.FIDO=p.Fido2Server(p.PublicKeyCredentialRpEntity(id='localhost',name='Test'),
                            verify_origin=lambda value:value==p.ORIGIN)
        threading.Thread(target=http.serve_forever,daemon=True).start()
        s='/session/'+call('/session',{'capabilities':{'alwaysMatch':{'browserName':'firefox',
            'moz:firefoxOptions':{'args':['-headless'],'prefs':{'security.webauth.webauthn_enable_softtoken':True,
            'security.webauth.webauthn_enable_usbtoken':False}}}}})['sessionId']
        def js(code,*args):
            return call(s+'/execute/sync',dict(script=code,args=args))
        def submit(key,pairing=''):
            js("document.getElementById('key').value=arguments[0];document.getElementById('pair').value=arguments[1];document.getElementById('signin').requestSubmit()",key,pairing)
            poll(lambda:js("return !document.querySelector('#signin button').disabled"))
        try:
            call(s+'/url',{'url':p.ORIGIN+'/central/'})
            js("document.getElementById('factor').value='passkey';factorMode()")
            opts=dict(protocol='ctap2',transport='usb',hasResidentKey=True,
                      hasUserVerification=True,isUserConsenting=True,isUserVerified=True)
            first=call(s+'/webauthn/authenticator',opts)
            submit(admin,pair)
            print(js("return document.getElementById('authmsg').textContent"),flush=True)
            submit(admin)
            assert js("return document.getElementById('role').textContent==='ADMINISTRACIÓN'")
            print('D14 admin pair + login OK',flush=True)
            js("Array.from(document.querySelectorAll('#tabs button')).find(b=>b.textContent==='Red y sanciones').click()")
            js("Array.from(document.querySelectorAll('#view button')).find(b=>b.textContent==='Admitir la red').click()")
            js("document.querySelector('dialog input').value='server-dynamic';document.querySelector('dialog form').requestSubmit()")
            poll(lambda:js("return document.getElementById('view').textContent.includes('Pasar a privada')"))
            print('D16 browser switch OK',flush=True)
            js("Array.from(document.querySelectorAll('#tabs button')).find(b=>b.textContent==='Mi cuenta').click()")
            poll(lambda:js("return document.getElementById('view').textContent.includes('En uso')"))
            call(s+'/webauthn/authenticator/'+first,method='DELETE')
            call(s+'/webauthn/authenticator',opts)
            js("Array.from(document.querySelectorAll('#view button')).find(b=>b.textContent==='Agregar llave').click()")
            call(s+'/alert/text',dict(text='Equipo sintético'))
            call(s+'/alert/accept',{})
            poll(lambda:js("return document.getElementById('view').textContent.includes('Equipo sintético')"))
            js("document.getElementById('logout').click()")
            poll(lambda:js("return document.getElementById('dashboard').hidden"))
            submit(admin)
            assert js("return document.getElementById('role').textContent==='ADMINISTRACIÓN'")
            print('D14.1 second authenticator login OK',flush=True)
            js("document.getElementById('logout').click()")
            poll(lambda:js("return document.getElementById('dashboard').hidden"))
            received=[]
            p.factors.deliver=lambda login,code:received.append((login,code))
            js("document.getElementById('factor').value='email';factorMode()")
            submit(admin)
            assert len(received)==1 and received[0][0]==ADMIN
            assert js("return !document.getElementById('verify').hidden && !document.getElementById('signin').offsetWidth")
            js("document.getElementById('otp').value=arguments[0];document.getElementById('otpform').requestSubmit()",received[0][1])
            poll(lambda:js("return !document.getElementById('dashboard').hidden"))
            assert js("return document.getElementById('role').textContent==='ADMINISTRACIÓN'")
            print('D14.1 browser email OTP OK (synthetic delivery)',flush=True)
            js("document.getElementById('logout').click()")
            poll(lambda:js("return document.getElementById('dashboard').hidden"))
            js("document.getElementById('factor').value='passkey';factorMode()")
            js("document.getElementById('toggle').click()")
            submit(invite)
            secret=js("return document.querySelector('dialog code').textContent")
            js("document.getElementById('close').click()")
            submit(secret)
            assert js("return document.getElementById('role').textContent==='JUGADOR'")
            print('D14 player registration + login OK',flush=True)
            js("HTMLAnchorElement.prototype.click=function(){window.filename=this.download}")
            click="Array.from(document.querySelectorAll('#view button')).find(b=>b.textContent===arguments[0]).click()"
            js(click,'Descargar beta')
            poll(lambda:js("return window.filename==='FronchGuard-D15-Beta.zip' && document.querySelector('dialog code')?.textContent===arguments[0]",p.external.SHA))
            js("document.getElementById('close').click()")
            js(click,'Vincular equipo')
            js("document.querySelector('dialog form').requestSubmit()")
            poll(lambda:js("return document.querySelector('dialog code')?.textContent.startsWith(arguments[0])",p.HOST+':d15-'))
            print('D15 browser ZIP + SHA + device OK',flush=True)
        finally:
            call(s,method='DELETE')
            http.shutdown()


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        driver=subprocess.Popen(['geckodriver','--host','127.0.0.1','--port','4477','--profile-root',tmp],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            assert driver.poll() is None
            exercise(Path(tmp))
        finally:
            driver.terminate()
            driver.wait(timeout=10)
