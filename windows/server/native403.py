"""RC6 WSGI adapter and player-only queue. Never load issuer credentials."""
from pathlib import Path
import os,sys,re,time,socket,pwd,struct,json,hashlib,io
ROOT=Path(__file__).resolve().parent
BASE=Path('/usr/local/lib/fg-central')
WEB=BASE/'web14'
sys.path[:0]=[str(ROOT),str(WEB),str(BASE)]
import central_public as panel
from central_auto17 import Auto,Gateway,trust,current,one,require
import central_players24 as players
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import download403candidate as channel
from waitress import serve
NAME='server-dynamic'
FP='2ab4c1db2e1f5c5015a9963113ee674944e83b0c708f7412f7271c4fee4c67d3'
SOCK='/run/fg403/clients.sock'
def route():
    data=trust.read(ROOT/'route25.bin',512)
    require(hashlib.sha256(data).hexdigest()=='68e88dc51cb61984c1782d00e50a3e02c30343434bae1ae5bf0eb9ce2cffced2')
    Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(data[:64],data[64:])
    require(data[64:]==f'FG-DELIVERY-25\n{panel.SITE}\n{channel.RC6}\n1798504295\n1799712000\n203.0.113.12\n'.encode())
    require(1798504295<=trust.now()<channel.END)
    return data

class Accounts(Auto):
    def begin(self,login,mode,password,backup,deliver):
        require(mode in ('new','login','recover'))
        if mode=='login' and re.fullmatch('[a-z0-9][a-z0-9_]{2,23}',login):
            with self.tx() as db:
                user=players.player(db,login)
            if not user:
                from central_network import derive
                from central_portal import token
                derive(password,os.urandom(16))
                return token()
            login=user['login']
        require(players.address(login)==login)
        return super().begin(login,mode,password,backup,deliver)
    def ready(self,db):
        current(db)
        require(self.live(db,NAME,'server')['fp']==FP)
    def vetted(self,db,job):
        self.ready(db)
        require(job['role']=='client' and job==self.job(db,job['id']))
        p=self.player_row(db,job['id'])
        one(db,"""SELECT 1 FROM account a WHERE a.login=? AND a.kind='player' AND a.blocked=0
            AND NOT EXISTS(SELECT 1 FROM panel_admin m WHERE m.login=a.login)
            AND (EXISTS(SELECT 1 FROM player24 w WHERE w.login=a.login) OR
              EXISTS(SELECT 1 FROM audit WHERE actor=a.login AND action='d16-new' AND subject=?))""",
            p['login'],p['gid'])
        one(db,"SELECT 1 FROM audit WHERE actor=? AND action='d16-enroll' AND subject=?",p['login'],job['id'])
        self.clear(db,p['gid'],NAME)
        require(not db.execute('SELECT 1 FROM fg_deny WHERE server=? AND login=?',(NAME,p['login'])).fetchone())

class Native(Gateway):
    ops=Gateway.ops+('route25',)
    def native(self,op,raw,session):
        data=route()
        with self.c.tx() as db:self.c.ready(db)
        if op=='route25':
            require(raw==b'-' and session=='0'*64)
            return data
        return super().native(op,raw,session)

def compose(c):
    web=panel.Web(c)
    package=channel.Download(web,WEB,ROOT/'beta')
    before=('<p><strong>Beta local.</strong> Solo equipos ya vinculados y autorizados pueden jugar en la red de prueba.\n'
            'Podés crear tu cuenta ahora. La vinculación de equipos nuevos y las partidas por Internet todavía no están habilitadas.</p>').encode()
    require(package.html.count(before)==1)
    package.html=package.html.replace(before,('<p><strong>Beta de prueba por Internet.</strong> Creá tu cuenta una sola vez. '
        'Elegí Steam o GoldClient. Una vez en el juego, entrá al servidor adherido que prefieras. '
        'La validación con jugadores externos sigue en curso.</p>').encode())
    outer=players.Players(package,c)
    outer.form=outer.form.replace('La descarga disponible comprueba Windows. El acceso al juego por Internet sigue en preparación.'.encode(),
        'Abrí FronchGuard e ingresá con tu usuario o correo de jugador.'.encode())
    native=Native(c,panel.SITE,channel.RC6,players.send)
    def application(env,start):
        if env.get('PATH_INFO','').startswith(native.prefix):return native(env,start)
        return outer(env,start)
    return application

def rpc(raw):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(35)
        s.connect(SOCK)
        s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        with s.makefile('rb') as f:return f.read(16385)
def cycle(c):
    def issue(job):
        route()
        with c.tx() as db:c.vetted(db,job)
        data=rpc(json.dumps(job,separators=(',',':')).encode())
        require(data.startswith(b'-----BEGIN CERTIFICATE-----') and len(data)<=16384)
        with c.tx() as db:c.vetted(db,job)
        return data
    return c.cycle(issue)
def smoke(app):
    def post(op,token='0'*64):
        status=[]
        env=dict(PATH_INFO='/central/d17/'+op,REQUEST_METHOD='POST',REMOTE_ADDR='127.0.0.1',
            HTTP_HOST=panel.SITE,HTTP_X_FG_INVITE=token,CONTENT_TYPE='application/octet-stream',
            CONTENT_LENGTH='1')
        env['wsgi.input']=io.BytesIO(b'-')
        reply=b''.join(app(env,lambda code,h:status.append(code)))
        return status[0],reply
    require(post('route25')==('200 OK',route()))
    require(post('version')==('200 OK',channel.RC6.encode()))
    for op in ('assign','device','certificate','unknown'):
        require(post(op)[0]=='403 Forbidden')
    print('D403 NATIVE OK',flush=True)
if __name__=='__main__':
    require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
    mode=sys.argv[1]
    c=Accounts(panel.DB,BASE/'public')
    if mode=='worker':
        require(rpc(b'health')==b'D403-OK')
        print('D403 ISSUER CONNECTED',flush=True)
        while True:
            try:
                if cycle(c):print('D403 issued',flush=True)
            except Exception as exc:print('D403 deferred',type(exc).__name__,flush=True)
            time.sleep(3)
    elif mode in ('test','serve'):
        app=compose(c)
        if mode=='test':smoke(app)
        else:serve(app,host='127.0.0.1',port=27445,threads=4,channel_timeout=15,connection_limit=32,
            max_request_body_size=16384,max_request_header_size=16384,clear_untrusted_proxy_headers=True,expose_tracebacks=False)
    elif mode in ('open','close'):
        with c.tx() as db:
            if mode=='open':
                route()
                c.ready(db)
                db.execute('INSERT OR IGNORE INTO fg_public VALUES(?)',(NAME,))
            else:db.execute('DELETE FROM fg_public WHERE server=?',(NAME,))
            from central_portal import event
            event(db,'operator','d403-'+mode,NAME)
