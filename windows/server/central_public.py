"""Independent HTTPS entry point. Funnel terminates TLS, never authenticates users."""
from pathlib import Path
import json
import os
import secrets
import sys

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
if ROOT==Path('/usr/local/lib/fg-central/web14'):
    sys.path.insert(1,str(ROOT.parent))
from central_web import HOST, HEADERS, Portal, strict, trust, require, Limits
from central_portal import token, tag, one, event
import central_factors as factors
import central_external as external
from fido2.server import Fido2Server
from fido2.webauthn import (AttestedCredentialData, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity, UserVerificationRequirement, CollectedClientData)
from fido2.utils import websafe_decode

SITE=HOST+':8443'
ORIGIN='https://'+SITE
COOKIE='__Host-fg14'
DB=Path('/var/lib/fg-central')
FIDO=Fido2Server(PublicKeyCredentialRpEntity(id=HOST,name='FronchGuard Central'),
                 verify_origin=lambda origin: origin==ORIGIN)
FIDO.timeout=120000
UV=UserVerificationRequirement.REQUIRED
SCHEMA="""
CREATE TABLE IF NOT EXISTS web_key(
 login TEXT PRIMARY KEY REFERENCES account, credential BLOB UNIQUE NOT NULL,
 cid BLOB UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS web_pair(
 login TEXT PRIMARY KEY REFERENCES account, code TEXT UNIQUE NOT NULL, deadline INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_pending(
 ticket TEXT PRIMARY KEY, login TEXT NOT NULL, mode TEXT NOT NULL, challenge TEXT NOT NULL,
 proof TEXT NOT NULL, deadline INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_session(
 id TEXT PRIMARY KEY REFERENCES session(token) ON DELETE CASCADE);
"""


class Web:
    def __init__(self,c):
        self.c=c
        self.limits=Limits()
        with c.tx() as db:
            db.executescript(SCHEMA+factors.SCHEMA+external.SCHEMA)

    def pair(self):
        # Accessible only via the local operator command. One initial admin.
        code=token()
        with self.c.tx() as db:
            login=one(db,"""SELECT login FROM panel_admin JOIN account USING(login)
                WHERE blocked=0 AND secret IS NOT NULL""")[0]
            require(not db.execute('SELECT 1 FROM web_key WHERE login=?',(login,)).fetchone())
            db.execute('INSERT OR REPLACE INTO web_pair VALUES(?,?,?)',(login,tag(code),trust.now()+900))
            event(db,'operator','web-pair-start',login)
        return code

    def begin(self,args,session=None):
        mode=args['mode']
        proof=tag(session if mode=='add' else args['code'])
        now=trust.now()
        ticket=token()
        with self.c.tx() as db:
            db.execute('DELETE FROM web_pending WHERE deadline<=?',(now,))
            require(one(db,'SELECT COUNT(*) FROM web_pending')[0]<256)
            if mode=='add':
                login=self.c.actor(db,session)['login']
                auth=factors.method(db,login,session)
                require(auth['kind'] in ('passkey','recovery') and auth['created']>now-300)
            elif mode=='register':
                login=one(db,"""SELECT login FROM account WHERE invite=? AND deadline>?
                    AND blocked=0 AND secret IS NULL""",proof,now)[0]
            elif mode=='pair':
                login=one(db,"""SELECT login FROM web_pair JOIN account USING(login)
                    JOIN panel_admin USING(login) WHERE code=? AND web_pair.deadline>?
                    AND blocked=0 AND secret=?""",tag(args['pair']),now,proof)[0]
                proof=tag(args['pair'])
            else:
                require(mode=='login')
                login=one(db,"""SELECT login FROM account JOIN web_key USING(login)
                    WHERE secret=? AND blocked=0""",proof)[0]
            credentials=[AttestedCredentialData(r[0]) for r in db.execute(
                'SELECT credential FROM web_devices WHERE login=?',(login,))]
            if mode=='login':
                opts,state=FIDO.authenticate_begin(credentials,user_verification=UV)
            else:
                require(len(credentials)<5)
                user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(32),name=login,display_name=login)
                opts,state=FIDO.register_begin(user,credentials=credentials,user_verification=UV)
            db.execute('INSERT INTO web_pending VALUES(?,?,?,?,?,?)',
                       (tag(ticket),login,mode,state['challenge'],proof,now+120))
        return dict(ticket=ticket,options=dict(opts)['publicKey'])

    def finish(self,args,session=None):
        with self.c.tx() as db:
            row=one(db,'SELECT * FROM web_pending WHERE ticket=? AND deadline>?',
                    tag(args['ticket']),trust.now())
            db.execute('DELETE FROM web_pending WHERE ticket=?',(row['ticket'],))
        state=dict(challenge=row['challenge'],user_verification=UV)
        login,mode,proof=row['login'],row['mode'],row['proof']
        require((mode=='add')==(session is not None))
        reply=args['response']
        data=CollectedClientData(websafe_decode(reply['response']['clientDataJSON']))
        require(not data.cross_origin and reply['type']=='public-key')
        if mode=='login':
            with self.c.tx() as db:
                raw=one(db,'SELECT credential FROM web_devices WHERE login=? AND cid=?',
                        login,websafe_decode(reply['rawId']))[0]
            FIDO.authenticate_complete(state,[AttestedCredentialData(raw)],reply)
            with self.c.tx() as db:
                cid=one(db,'SELECT cid FROM web_devices WHERE login=? AND credential=?',login,raw)[0]
                session=factors.session_for(db,login,proof,'passkey',cid)
            return {'ok':True},session
        require(mode in ('register','pair','add'))
        cred=FIDO.register_complete(state,reply).credential_data
        require(cred and cred.credential_id==websafe_decode(reply['rawId']))
        with self.c.tx() as db:
            now=trust.now()
            require(not db.execute('SELECT 1 FROM web_devices WHERE cid=?',(cred.credential_id,)).fetchone())
            if mode=='add':
                require(tag(session)==proof)
                auth=factors.method(db,login,session)
                require(auth['kind'] in ('passkey','recovery') and auth['created']>now-300)
                require(one(db,'SELECT count(*) FROM web_devices WHERE login=?',login)[0]<5)
                label=args['label'].strip()
                require(1<=len(label)<=48 and label.isprintable())
                db.execute('INSERT INTO web_extra VALUES(?,?,?,?,?)',
                           (cred.credential_id,login,bytes(cred),label,now))
                event(db,login,'web-key-added',login)
                return {'ok':True},None
            if mode=='pair':
                require(db.execute('DELETE FROM web_pair WHERE login=? AND code=? AND deadline>?',
                                   (login,proof,now)).rowcount==1)
                one(db,"""SELECT 1 FROM account JOIN panel_admin USING(login)
                    WHERE login=? AND blocked=0 AND secret=?""",login,tag(args['code']))
                result={'paired':True}
            else:
                secret=token()
                require(db.execute("""UPDATE account SET invite=NULL,deadline=NULL,secret=?
                    WHERE login=? AND invite=? AND deadline>? AND blocked=0 AND secret IS NULL""",
                    (tag(secret),login,proof,now)).rowcount==1)
                result={'once':secret}
            db.execute('INSERT INTO web_key VALUES(?,?,?)',(login,bytes(cred),cred.credential_id))
            event(db,login,'web-'+mode,login)
        return result,None

    def __call__(self,env,start):
        def send(data,status='200 OK',mime='application/json',cookie=None):
            body=data if isinstance(data,bytes) else json.dumps(data).encode()
            headers=HEADERS+[('Content-Type',mime),('Content-Length',str(len(body))),
                             ('Cross-Origin-Resource-Policy','same-origin')]
            if cookie is not None:
                headers.append(('Set-Cookie',f'{COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={900 if cookie else 0}'))
            start(status,headers)
            return [body]
        try:
            require(env['REMOTE_ADDR']=='127.0.0.1' and env['HTTP_HOST']==SITE)
            path=env['PATH_INFO']
            if env['REQUEST_METHOD']=='GET':
                if path=='/central/d15/version':
                    self.limits.check('external','version')
                    with self.c.tx() as db:
                        external.current(db)
                    return send(trust.RC4.encode(),mime='text/plain')
                if path in ('/','/central','/central/'):
                    html=(ROOT/'central_public.html').read_bytes()
                    if hasattr(self,'native'):
                        html=html.replace(b'<section id="access">',b'<section id="access"><div class="box"><h2>Laboratorio D16</h2><p>Registrate desde el instalador. Alta y juego externo en pruebas.</p><a href="/central/d16/FronchGuard-D16.exe">Descargar para Windows</a></div>')
                    return send(html,mime='text/html; charset=utf-8')
                if path=='/central/panel.css':
                    return send((ROOT/'central.css').read_bytes(),mime='text/css')
                if path=='/central/panel.js':
                    return send((ROOT/'central.js').read_bytes(),mime='text/javascript; charset=utf-8')
                return send({},'404 Not Found')
            if path=='/central/d15/device':
                require(env['REQUEST_METHOD']=='POST' and env['CONTENT_TYPE']=='application/pkcs10'
                        and 'HTTP_ORIGIN' not in env and 'HTTP_COOKIE' not in env)
                self.limits.check('external','device')
                size=int(env['CONTENT_LENGTH'])
                require(0<size<=4096)
                csr=env['wsgi.input'].read(size)
                require(len(csr)==size)
                cert=external.bind(self.c,env['HTTP_X_FG_INVITE'],csr)
                return send(cert or b'pending','200 OK' if cert else '202 Accepted','application/octet-stream')
            require(env['REQUEST_METHOD']=='POST' and env['HTTP_ORIGIN']==ORIGIN and
                    env.get('HTTP_X_FG_PANEL')=='1' and env['CONTENT_TYPE']=='application/json'
                    and path=='/central/api')
            size=int(env['CONTENT_LENGTH'])
            require(0<size<=16384)
            raw=env['wsgi.input'].read(size)
            require(len(raw)==size)
            msg=json.loads(raw,object_pairs_hook=strict)
            op,args=msg['op'],msg.get('args',{})
            require(type(args) is dict and type(op) is str)
            if op in ('begin','finish','mail','confirm-mail','recover-code'):
                self.limits.check('public',op)
                if op=='begin':
                    require(args['mode']!='add')
                    return send(self.begin(args))
                if op=='mail':
                    return send(factors.request_mail(self.c,args))
                if op=='confirm-mail':
                    return send({'ok':True},cookie=factors.confirm_mail(self.c,args))
                if op=='recover-code':
                    return send({'ok':True},cookie=factors.recover(self.c,args))
                result,cookie=self.finish(args)
                return send(result,cookie=cookie)
            values=[v.strip()[len(COOKIE)+1:] for v in env.get('HTTP_COOKIE','').split(';')
                    if v.strip().startswith(COOKIE+'=')]
            require(len(values)==1)
            session=values[0]
            with self.c.tx() as db:
                one(db,'SELECT 1 FROM web_session WHERE id=?',tag(session))
                login=self.c.actor(db,session)['login']
            self.limits.check(login,'action')
            if op=='setup21' and hasattr(self.c,'setup') and getattr(self.c,'web_setup',False):
                return send(self.c.setup(login,session))
            if op=='host-link' and hasattr(self.c,'host_link'):
                return send(self.c.host_link(session,args))
            if op in ('visibility','ban','review') and hasattr(self.c,'moderate'):
                with self.c.tx() as db:
                    one(db,"SELECT 1 FROM web_method WHERE id=? AND kind='passkey' AND created>?",
                        tag(session),trust.now()-300)
                self.c.moderate(session,op,args)
                return send({'ok':True})
            if op=='installer':
                require(not getattr(self.c,'web_setup',False))
                self.limits.check(login,'installer')
                return send(external.download(self.c,session,login),mime='application/zip')
            if op=='device':
                require(not getattr(self.c,'web_setup',False))
                return send(external.issue(self.c,session,login,args))
            if op=='logout':
                self.c.logout(login,session)
                return send({},cookie='')
            if op=='snapshot':
                return send(self.c.snapshot(login,session))
            if op=='add-begin':
                return send(self.begin({'mode':'add'},session))
            if op=='add-finish':
                return send(self.finish(args,session)[0])
            if op in ('security','remove-key','backups'):
                with self.c.tx() as db:
                    return send(factors.manage(db,login,session,op,args))
            require(op in ('invite','offer','cancel','accept','grant','pause','resume',
                           'approve','revoke','certificate','server'))
            return send(self.c.action(login,session,op,args))
        except Exception:
            return send({'error':'denied'},'403 Forbidden')


if __name__=='__main__':
    os.umask(0o077)
    app=Web(Portal(DB,ROOT/'public'))
    if sys.argv[1:]==['pair']:
        require(sys.stdout.isatty())
        print('Codigo de vinculacion personal, valido 15 minutos. No compartir.')
        print(app.pair())
    elif sys.argv[1:]==['serve']:
        from waitress import serve
        serve(app,host='127.0.0.1',port=27445,threads=4,channel_timeout=15,
              connection_limit=32,max_request_body_size=16384,max_request_header_size=16384,
              clear_untrusted_proxy_headers=True,expose_tracebacks=False)
    else:
        raise SystemExit('serve | pair')
