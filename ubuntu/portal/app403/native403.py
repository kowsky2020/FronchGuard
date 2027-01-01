"""RC6 WSGI adapter and player-only queue. Never load issuer credentials."""
from pathlib import Path
import os,sys,re,time,socket,pwd,struct,json,hashlib,io
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
WEB=BASE/'web14'
sys.path[:0]=[str(ROOT),str(WEB),str(BASE)]
import central_public as panel
from central_auto17 import Auto,Gateway,trust,current,one,require
import central_players24 as players
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import download403candidate as channel
import domain407 as domain
import central_remember_h7 as h7
from central_portal import tag, event
NAME='server-dynamic'
FP='2ab4c1db2e1f5c5015a9963113ee674944e83b0c708f7412f7271c4fee4c67d3'
SOCK=None
def route():
    data=trust.read(ROOT/'route25.bin',512)
    require(hashlib.sha256(data).hexdigest()=='14ae6bdd2475a84be4a06e2fa60466c70fc4dbd6b7146deeff191a16e1997e96')
    Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(data[:64],data[64:])
    require(data[64:]==f'FG-DELIVERY-25\n{panel.SITE}\n{channel.RC6}\n1798671148\n1799712000\n203.0.113.12\n'.encode())
    require(1798671148<=trust.now()<channel.END)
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
    ops=Gateway.ops+('route25',)+h7.OPS
    def native(self,op,raw,session):
        data=route()
        with self.c.tx() as db:self.c.ready(db)
        if op=='route25':
            require(raw==b'-' and session=='0'*64)
            return data
        if op in h7.OPS:
            return h7.execute(self.c,op,raw,session,tag=tag,now=trust.now,event=event)
        return super().native(op,raw,session)

def compose(c, site, deliver):
    # Do not instantiate the admin application as a fallback on a public host.
    package=channel.Download(domain.reject,WEB,ROOT/'beta')
    outer=players.Players(package,c,deliver)
    outer.accounts.site=site
    outer.form=outer.form.replace('La descarga disponible comprueba Windows. El acceso al juego por Internet sigue en preparación.'.encode(),
        'Abrí FronchGuard e ingresá con tu usuario o correo de jugador.'.encode())
    # Players injects its own JS and form. The original panel, tabs and admin JS are private.
    head,sep,_=package.html.partition(b'<script defer src="/central/panel.js">')
    require(sep)
    package.html=head+("""</head><body><header><div class="brand">FronchGuard</div><div id="profile">Jugadores</div></header><main><section id="access">
    <div><small>WINDOWS · STEAM Y GOLDCLIENT</small><h1>FronchGuard</h1>
    <p>Descargá el instalador. Abrilo antes de iniciar Counter-Strike.</p>"""+channel.LINK+
    """<p>Ingresá con tu cuenta de jugador y confirmá el código por correo.</p>
    <details><summary>Verificar la descarga</summary><p>SHA-256 """+channel.SHA+
    """</p><a href="/central/descargar/release21.txt">Manifiesto</a> ·
    <a href="/central/descargar/release21.sig">Firma</a></details></div>""").encode()+outer.form+b'</div></section></main></body></html>'
    native=Native(c,site,channel.RC6,deliver)
    return domain.public_app(site,outer,native)
