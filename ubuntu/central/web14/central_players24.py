"""Player-only web accounts. Never issues an admission, device or admin session."""
import json
import re
import secrets
import socket
import threading
import time
from hashlib import sha256
from http.cookies import SimpleCookie
from pathlib import Path
from central_web import HEADERS, strict, Limits
from central_portal import require, one, event, token, tag
from central_network import derive, otp_hash

SITE='fg-beta.example.invalid:8443'
COOKIE='__Host-fgplayer24'
API='/central/players24'
ROOT=Path(__file__).resolve().parent
SCHEMA="""
CREATE TABLE IF NOT EXISTS fg_player(
 login TEXT PRIMARY KEY REFERENCES account, gid TEXT UNIQUE NOT NULL,
 salt BLOB NOT NULL, verifier BLOB NOT NULL, backup TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS player24(
 login TEXT PRIMARY KEY REFERENCES fg_player, username TEXT UNIQUE NOT NULL,
 created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pending24(
 ticket TEXT PRIMARY KEY, login TEXT NOT NULL, username TEXT NOT NULL, mode TEXT NOT NULL,
 salt BLOB NOT NULL, verifier BLOB NOT NULL, proof BLOB NOT NULL, expires INTEGER, tries INTEGER);
CREATE TABLE IF NOT EXISTS rate24(bucket TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS view24(
 id TEXT PRIMARY KEY, login TEXT UNIQUE REFERENCES player24, verifier BLOB, expires INTEGER);
"""
SLOTS=threading.BoundedSemaphore(2)


def send(login,code,mode):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(20)
        sock.connect('/run/fg-player21.sock')
        sock.sendall(json.dumps(dict(login=login,code=code,mode=mode)).encode()+b'\n')
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile('rb') as f:
            require(f.read(16)==b'OK\n')


def address(raw):
    login=raw.strip().lower()
    require(len(login)<=254 and '..' not in login and
            re.fullmatch(r'[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9-]+(?:[.][a-z0-9-]+)+',login))
    return login


def bucket(login):
    local,domain=login.split('@')
    if domain in ('gmail.com','googlemail.com'):
        local,domain=local.split('+')[0].replace('.',''),'gmail.com'
    return sha256((local+'@'+domain).encode()).hexdigest()


def player(db,who):
    return db.execute("""SELECT p.login,p.username,g.verifier,g.salt,g.gid
        FROM player24 p JOIN fg_player g USING(login) JOIN account a USING(login)
        WHERE (p.username=? OR p.login=?) AND a.kind='player' AND a.blocked=0
        AND NOT EXISTS(SELECT 1 FROM panel_admin m WHERE m.login=p.login)""",(who,who)).fetchone()


class Accounts:
    def __init__(self,c,deliver=send):
        self.c,self.deliver=c,deliver
        with c.tx() as db:
            db.executescript(SCHEMA)

    def begin(self,mode,user,email,password):
        require(mode in ('new','login') and all(type(x) is str for x in (user,email,password)))
        require(15<=len(password)<=128 and password.isprintable())
        user=user.strip().lower()
        if mode=='login' and '@' in user:
            user=address(user)
        else:
            require(re.fullmatch('[a-z0-9][a-z0-9_]{2,23}',user) and
                    user not in ('admin','administrador','fronchguard','soporte','staff','moderador'))
        now=int(time.time())
        with self.c.tx() as db:
            entry=player(db,user)
            login=address(email) if mode=='new' else (entry['login'] if entry else 'unknown@example.invalid')
            key=bucket(login) if entry or mode=='new' else sha256(user.encode()).hexdigest()
            db.execute('DELETE FROM pending24 WHERE expires<=?',(now,))
            db.execute('DELETE FROM view24 WHERE expires<=?',(now,))
            db.execute('DELETE FROM rate24 WHERE at<=?',(now-86400,))
            require(one(db,'SELECT count(*) FROM rate24')[0]<240)
            require(one(db,'SELECT count(*) FROM rate24 WHERE at>?',now-3600)[0]<60)
            require(one(db,'SELECT count(*) FROM rate24 WHERE bucket=? AND at>?',key,now-3600)[0]<6)
            db.execute('INSERT INTO rate24 VALUES(?,?)',(key,now))
            exists=db.execute('SELECT 1 FROM account WHERE login=?',(login,)).fetchone()
        salt=entry['salt'] if mode=='login' and entry else secrets.token_bytes(16)
        verifier=derive(password,salt)
        ticket=token()
        code=f'{secrets.randbelow(100000000):08d}'
        proof=otp_hash(code,ticket)
        valid=(not entry and not exists) if mode=='new' else entry and secrets.compare_digest(verifier,entry['verifier'])
        if valid:
            require(SLOTS.acquire(False))
            try:
                with self.c.tx() as db:
                    if db.execute('SELECT 1 FROM pending24 WHERE login=? AND expires>?',
                                  (login,now+240)).fetchone():
                        SLOTS.release()
                        return ticket
                    db.execute('INSERT INTO pending24 VALUES(?,?,?,?,?,?,?,?,0)',
                               (tag(ticket),login,entry['username'] if entry else user,mode,salt,verifier,proof,now+300))
                def deliver():
                    try:
                        self.deliver(login,code,mode)
                    except Exception:
                        with self.c.tx() as db:
                            db.execute('DELETE FROM pending24 WHERE ticket=?',(tag(ticket),))
                        print('D24 delivery failed',flush=True)
                    finally:
                        SLOTS.release()
                threading.Thread(target=deliver,daemon=True).start()
            except Exception:
                SLOTS.release()
                raise
        return ticket

    def finish(self,ticket,code):
        key=tag(ticket)
        proof=otp_hash(code,ticket)
        now=int(time.time())
        with self.c.tx() as db:
            row=one(db,'SELECT * FROM pending24 WHERE ticket=? AND tries<5 AND expires>?',key,now)
            if not secrets.compare_digest(proof,row['proof']):
                db.execute('UPDATE pending24 SET tries=tries+1 WHERE ticket=?',(key,))
                return None
            email,name=row['login'],row['username']
            backup=''
            if row['mode']=='new':
                backup=token()
                gid='FG-'+secrets.token_hex(16)
                db.execute("INSERT INTO account(login,kind,secret) VALUES(?,'player',?)",(email,tag(token())))
                db.execute('INSERT INTO fg_player VALUES(?,?,?,?,?)',(email,gid,row['salt'],row['verifier'],tag(backup)))
                db.execute('INSERT INTO player24 VALUES(?,?,?)',(email,name,now))
            entry=player(db,email)
            require(entry and entry['username']==name and secrets.compare_digest(entry['verifier'],row['verifier']))
            db.execute('DELETE FROM pending24 WHERE login=?',(email,))
            session=token()
            db.execute('INSERT OR REPLACE INTO view24 VALUES(?,?,?,?)',(tag(session),email,row['verifier'],now+900))
            event(db,email,'player24-'+row['mode'],entry['gid'])
            return session,dict(username=name,gid=entry['gid'],backup=backup)

    def session(self,key,logout):
        with self.c.tx() as db:
            if logout:
                db.execute('DELETE FROM view24 WHERE id=?',(tag(key),))
                return {}
            row=one(db,'SELECT * FROM view24 WHERE id=? AND expires>?',tag(key),int(time.time()))
            p=player(db,row['login'])
            require(p and secrets.compare_digest(p['verifier'],row['verifier']))
            return dict(username=p['username'],gid=p['gid'])


class Players:
    def __init__(self,other,c,deliver=send):
        self.other=other
        self.accounts=Accounts(c,deliver)
        self.limits=Limits()
        self.script=(ROOT/'central_players24.js').read_bytes()
        self.form=(ROOT/'central_players24.html').read_bytes()

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        if path not in (API,API+'.js'):
            if path not in ('/','/central','/central/') or env.get('REQUEST_METHOD')!='GET':
                return self.other(env,start)
            response=[]
            raw=b''.join(self.other(env,lambda status,h:response.extend((status,h))))
            status,headers=response
            if status=='200 OK':
                raw=raw.replace('Esta prueba no crea cuentas ni permite jugar. El acceso externo sigue en preparación.'.encode(),
                                'Podés crear tu cuenta gratis en esta página. El acceso al juego por Internet sigue en preparación.'.encode())
                raw=raw.replace('Ya tengo una invitación para jugar'.encode(),b'Acceso anterior de la beta')
                raw=raw.replace(b'</head>',b'<script defer src="/central/players24.js"></script></head>')
                raw=raw.replace(b'<div class="box"><h2 id="mode">',self.form+b'<details><summary>Administraci\xc3\xb3n y cuentas anteriores</summary><div class="box"><h2 id="mode">')
                raw=raw.replace(b'id="authmsg" role="alert"></p></div>',b'id="authmsg" role="alert"></p></div></details></div>')
                headers=[(k,v) for k,v in headers if k.lower()!='content-length']+[('Content-Length',str(len(raw)))]
            start(status,headers)
            return [raw]
        headers=list(HEADERS)+[('Cross-Origin-Resource-Policy','same-origin')]
        try:
            require(env['REMOTE_ADDR']=='127.0.0.1' and env['HTTP_HOST']==SITE)
            if path==API+'.js':
                require(env['REQUEST_METHOD']=='GET')
                start('200 OK',headers+[('Content-Type','text/javascript; charset=utf-8'),('Content-Length',str(len(self.script)))])
                return [self.script]
            require(env['REQUEST_METHOD']=='POST' and env['HTTP_ORIGIN']=='https://'+SITE
                    and env['CONTENT_TYPE']=='application/json' and env['HTTP_X_FG_PLAYER']=='1')
            size=int(env['CONTENT_LENGTH'])
            require(0<size<=2048)
            body=env['wsgi.input'].read(size)
            require(len(body)==size)
            msg=json.loads(body,object_pairs_hook=strict)
            op=msg.pop('op')
            require(op in ('new','login','verify','me','logout'))
            self.limits.check('players24',op)
            session=None
            if op in ('new','login'):
                result=dict(ticket=self.accounts.begin(op,**msg))
            elif op=='verify':
                session,result=self.accounts.finish(**msg)
            else:
                cookies=SimpleCookie(env.get('HTTP_COOKIE',''))
                result=self.accounts.session(cookies[COOKIE].value,op=='logout')
                if op=='logout':
                    session=''
            if session is not None:
                headers.append(('Set-Cookie',f'{COOKIE}={session}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={900 if session else 0}'))
            data=json.dumps(result).encode()
            status='200 OK'
        except Exception:
            data,status=b'{}','403 Forbidden'
        start(status,headers+[('Content-Length',str(len(data))),('Content-Type','application/json')])
        return [data]
