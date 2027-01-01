"""D21 opt-in. A public installer never grants a session, identity or game permit."""
import re
import json
import socket
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from central_cluster20 import Cluster
from central_portal import require,tag,token,one,trust,event,member,digest
from central_external import current
from central_public import Web,HEADERS,SITE

EXE='FronchGuard.exe'
PACKAGE_KEY=trust.RELEASE_KEY
PATH='/central/descargar/'+EXE
ROOT=Path(__file__).resolve().parent
MAIL_SOCKET=Path('/run/fg-player21.sock')


def player_mail(login,code,mode):
    # A dedicated, socket-activated central_delivery16 worker owns its SMTP credentials.
    # Never fall back to D18 or the administrator's sender.
    from central_delivery16 import message
    request=dict(login=login,code=code,mode=mode)
    message('validation@example.invalid',request)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect(str(MAIL_SOCKET))
        s.sendall(json.dumps(request).encode()+b'\n')
        s.shutdown(socket.SHUT_WR)
        with s.makefile('rb') as reply:
            require(reply.read(16)==b'OK\n')


class OpenCentral(Cluster):
    web_setup=True

    def __init__(self,state,public):
        super().__init__(state,public)
        from central_players24 import SCHEMA
        with self.tx() as db:
            db.executescript(SCHEMA)

    def begin(self,login,mode,password,backup,deliver):
        # Public usernames belong only to mail-verified D24 players.
        if mode=='login' and re.fullmatch('[a-z0-9][a-z0-9_]{2,23}',login):
            with self.tx() as db:
                row=db.execute('SELECT login FROM player24 WHERE username=?',(login,)).fetchone()
            if not row:
                # Consume the usual password work without sending mail.
                from central_network import derive
                import secrets
                derive(password,secrets.token_bytes(16))
                return token()
            login=row[0]
        return super().begin(login,mode,password,backup,deliver)

    @staticmethod
    def available(db,login):
        return db.execute("""SELECT 1 FROM account a WHERE a.login=? AND a.kind='player'
            AND a.secret IS NOT NULL AND a.blocked=0
            AND NOT EXISTS(SELECT 1 FROM fg_player WHERE login=a.login)
            AND NOT EXISTS(SELECT 1 FROM identity WHERE login=a.login)
            AND NOT EXISTS(SELECT 1 FROM panel_device WHERE login=a.login AND deadline>?)""",
            (login,trust.now())).fetchone() is not None

    def snapshot(self,login,session):
        data=super().snapshot(login,session)
        with self.tx() as db:
            data['setup21']=self.available(db,login)
        return data

    def setup(self,login,session):
        code=token()
        with self.tx() as db:
            current(db)
            require(member(db,login,session)=='player' and self.available(db,login))
            one(db,"SELECT 1 FROM web_method WHERE id=? AND kind='passkey' AND created>?",
                tag(session),trust.now()-300)
            db.execute('DELETE FROM fg_challenge WHERE login=?',(login,))
            db.execute('INSERT OR REPLACE INTO setup21 VALUES(?,?,?,?,NULL)',
                       (login,tag(session),tag(code),trust.now()+600))
            event(db,login,'installer-setup',login)
        return {'once':code}

    def consume_setup(self,db,login,proof,ticket):
        current(db)
        return self.available(db,login) and db.execute("""UPDATE setup21 SET ticket=?,proof=NULL
              WHERE login=? AND proof=? AND ticket IS NULL AND deadline>?""",
              (ticket,login,proof,trust.now())).rowcount==1

    def verify_setup(self,db,login,ticket):
        current(db)
        require(self.available(db,login))
        one(db,"""SELECT 1 FROM setup21 p JOIN session s ON s.token=p.web
            JOIN web_method m ON m.id=s.token WHERE p.ticket=? AND p.login=? AND s.login=p.login
            AND m.kind='passkey' AND s.until>? AND p.deadline>?""",
            ticket,login,trust.now(),trust.now())


def artifact(folder,host):
    """An operator signature covers the exact binary, channel, host and expiry."""
    raw=trust.read(folder/'release21.txt',512)
    Ed25519PublicKey.from_public_bytes(PACKAGE_KEY).verify(
        trust.read(folder/'release21.sig',64),raw)
    lines=raw.decode('ascii').split('\n')
    require(len(lines)==7 and lines[:3]==['FG-PUBLIC-21',host,EXE] and lines[-1]=='')
    start,end=map(int,lines[3:5])
    require(start<=trust.now()<end<=trust.RELEASES[trust.RC4][2] and 0<end-start<=30*86400)
    require(re.fullmatch('[0-9a-f]{64}',lines[5]))
    data=trust.read(folder/EXE,64*1024*1024)
    require(data.startswith(b'MZ') and digest(data)==lines[5])
    return data,start,end


class OpenWeb(Web):
    def __init__(self,c,folder):
        require(isinstance(c,OpenCentral))
        self.binary,self.start,self.end=artifact(folder,SITE)
        super().__init__(c)
        with c.tx() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS setup21(
                login TEXT PRIMARY KEY REFERENCES account, web TEXT REFERENCES web_session ON DELETE CASCADE,
                proof TEXT UNIQUE, deadline INTEGER NOT NULL, ticket TEXT UNIQUE)""")

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        if path.startswith('/central/d15/'):
            start('404 Not Found',HEADERS+[('Content-Length','0')])
            return [b'']
        if path not in ('/','/central','/central/',PATH):
            return super().__call__(env,start)
        try:
            require(env.get('REMOTE_ADDR')=='127.0.0.1' and env.get('HTTP_HOST')==SITE)
            require(env.get('REQUEST_METHOD') in ('GET','HEAD'))
            headers=list(HEADERS)
            if path==PATH:
                self.limits.check('public21','installer')
                require(self.start<=trust.now()<self.end)
                data=self.binary
                headers.extend([('Content-Type','application/octet-stream'),
                                ('Content-Disposition','attachment; filename="FronchGuard.exe"')])
            else:
                data=trust.read(ROOT/'central_public21.html')
                headers.append(('Content-Type','text/html; charset=utf-8'))
            start('200 OK',headers+[('Content-Length',str(len(data)))])
            return [data if env['REQUEST_METHOD']=='GET' else b'']
        except Exception:
            start('403 Forbidden',HEADERS+[('Content-Length','0')])
            return [b'']
