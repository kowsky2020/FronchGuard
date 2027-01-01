"""D10 transactional control plane. Admission remains an Auth v9 responsibility."""
from contextlib import closing, contextmanager
from pathlib import Path
import re
import secrets
import sqlite3

from d9 import LOGIN, digest, require
import central_trust as trust

SCHEMA = """
CREATE TABLE IF NOT EXISTS account(
 login TEXT PRIMARY KEY, kind TEXT CHECK(kind IN ('player','owner')) NOT NULL,
 invite TEXT UNIQUE, deadline INTEGER, secret TEXT UNIQUE, blocked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS session(
 token TEXT PRIMARY KEY, login TEXT REFERENCES account, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS identity(
 id TEXT PRIMARY KEY, role TEXT NOT NULL, login TEXT NOT NULL REFERENCES account,
 csr BLOB NOT NULL, proof TEXT UNIQUE, kh TEXT UNIQUE, status TEXT NOT NULL,
 ip TEXT, game INTEGER, auth INTEGER, cert BLOB, serial TEXT, fp TEXT UNIQUE,
 expires INTEGER, previous TEXT REFERENCES identity, UNIQUE(ip,game), UNIQUE(ip,auth),
 UNIQUE(role,serial));
CREATE UNIQUE INDEX IF NOT EXISTS player_device ON identity(login)
 WHERE role='client' AND status IN ('active','pending','approved') AND previous IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS rotation ON identity(previous)
 WHERE status IN ('pending','approved');
CREATE TABLE IF NOT EXISTS permit(
 server TEXT REFERENCES identity, player TEXT REFERENCES account, PRIMARY KEY(server,player));
CREATE TABLE IF NOT EXISTS trust(
 role TEXT PRIMARY KEY, number INTEGER, start INTEGER, end INTEGER, data BLOB);
CREATE TABLE IF NOT EXISTS denied(
 role TEXT, serial TEXT, PRIMARY KEY(role,serial));
CREATE TABLE IF NOT EXISTS renewal(
 id TEXT PRIMARY KEY REFERENCES identity, prior TEXT NOT NULL, requested INTEGER);
CREATE TABLE IF NOT EXISTS policy(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), manifest TEXT, level INTEGER,
 protocol INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS audit(
 seq INTEGER PRIMARY KEY, at INTEGER, actor TEXT, action TEXT, subject TEXT);
PRAGMA user_version=1;
"""


def token():
    return secrets.token_hex(32)


def tag(value):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value))
    return digest(value.encode())


def event(db, actor, action, subject):
    db.execute('INSERT INTO audit(at,actor,action,subject) VALUES(?,?,?,?)',
               (trust.now(), actor, action, subject))


def one(db, sql, *args):
    row = db.execute(sql, args).fetchone()
    require(row is not None)
    return row


class Central:
    def __init__(self, state, public):
        self.public = Path(public)
        self.state = Path(state)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not self.state.is_symlink() and self.state.stat().st_mode & 0o077 == 0)
        self.file = self.state / 'central.db'
        with self.tx() as db:
            require(db.execute('PRAGMA user_version').fetchone()[0] in (0, 1))
            db.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.file, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def invite(self, login, kind):
        require(kind in ('player', 'owner') and len(login) <= 254 and re.fullmatch(LOGIN, login))
        value = token()
        with self.tx() as db:
            db.execute('DELETE FROM account WHERE login=? AND secret IS NULL AND deadline<=?', (login, trust.now()))
            db.execute('INSERT INTO account(login,kind,invite,deadline) VALUES(?,?,?,?)',
                       (login,kind,tag(value),trust.now()+86400))
            event(db, 'operator', 'invite', login)
        return value

    def register(self, login, invitation):
        value = token()
        with self.tx() as db:
            require(db.execute('''UPDATE account SET secret=?,invite=NULL,deadline=NULL
                WHERE login=? AND invite=? AND deadline>? AND blocked=0''',
                (tag(value),login,tag(invitation),trust.now())).rowcount == 1)
            event(db, login, 'register', login)
        return value

    def login(self, login, credential):
        value = token()
        with self.tx() as db:
            one(db, 'SELECT 1 FROM account WHERE login=? AND secret=? AND blocked=0',login,tag(credential))
            db.execute('DELETE FROM session WHERE until<=? OR login=?',(trust.now(),login))
            db.execute('INSERT INTO session VALUES(?,?,?)',(tag(value),login,trust.now()+900))
            event(db,login,'login',login)
        return value

    @staticmethod
    def actor(db, session):
        return one(db, '''SELECT a.* FROM account a JOIN session s USING(login)
            WHERE s.token=? AND s.until>? AND a.blocked=0''',tag(session),trust.now())

    @staticmethod
    def live(db, ident, role):
        return one(db, '''SELECT i.* FROM identity i JOIN account a USING(login)
            JOIN trust t ON t.role=i.role
            WHERE i.id=? AND i.role=? AND i.status='active' AND a.blocked=0
            AND i.expires>? AND t.start<=? AND t.end>?
            AND NOT EXISTS (SELECT 1 FROM denied d WHERE d.role=i.role AND d.serial=i.serial)''',
            ident,role,trust.now(),trust.now(),trust.now())

    def enroll(self, session, csr, address=None, previous=None):
        role = 'client' if address is None else 'server'
        with self.tx() as db:
            actor = self.actor(db,session)
            login = actor['login']
            require(actor['kind'] == ('owner' if address is not None else 'player'))
            if previous is not None:
                require(role == 'client' and self.live(db,previous,role)['login'] == login)
            else:
                if role == 'client':
                    require(not db.execute("SELECT 1 FROM identity WHERE login=? AND status IN ('active','approved','pending')",(login,)).fetchone())
            raw = csr.encode('ascii')
            name, proof, kh = trust.request(role, raw, address)
            ip, game, auth = trust.endpoint(*address) if address is not None else (None,)*3
            db.execute('''INSERT INTO identity(id,role,login,csr,proof,kh,status,ip,game,auth,previous)
                VALUES(?,?,?,?,?,?,'pending',?,?,?,?)''',(name,role,login,raw,proof,kh,ip,game,auth,previous))
            event(db,login,'request',name)
            return dict(id=name,proof=proof)

    def approve(self, ident, proof, address=None):
        # Endpoint ownership and an independent fingerprint are operator decisions.
        with self.tx() as db:
            row = one(db, """SELECT i.* FROM identity i JOIN account a USING(login)
                         WHERE id=? AND proof=? AND status='pending' AND a.blocked=0""",ident,proof)
            if row['role']=='server':
                require(trust.endpoint(*address)==(row['ip'],row['game'],row['auth']))
            else:
                require(address is None)
            db.execute("UPDATE identity SET status='approved' WHERE id=?",(ident,))
            event(db,'operator','approve',ident)

    def publish(self, ident, pem):
        with self.tx() as db:
            row = one(db, """SELECT i.*, t.data FROM identity i JOIN account a USING(login)
                JOIN trust t USING(role) WHERE i.id=? AND i.status IN ('approved','active') AND a.blocked=0""",ident)
            serial, fp, expiry = trust.certificate(self.public,row,pem,row['data'])
            require(not db.execute('SELECT 1 FROM denied WHERE role=? AND serial=?',(row['role'],serial)).fetchone())
            if row['fp']==fp:
                return
            if row['status']=='active':
                self.live(db,ident,row['role'])
                one(db,'SELECT 1 FROM renewal WHERE id=? AND prior=?',ident,row['fp'])
                require(expiry>row['expires'] and serial!=row['serial'])
                db.execute('INSERT INTO denied VALUES(?,?)',(row['role'],row['serial']))
                db.execute('DELETE FROM renewal WHERE id=?',(ident,))
                event(db,'provider','renew',ident)
            elif row['previous']:
                old = self.live(db,row['previous'],'client')
                require(row['login']==old['login'] and expiry > old['expires'])
                self._revoke(db,old,'superseded')
            db.execute("UPDATE identity SET status='active',cert=?,serial=?,fp=?,expires=? WHERE id=?",
                       (pem,serial,fp,expiry,ident))
            event(db,'provider','activate',ident)

    def schedule(self):
        # Same-key renewal only. A new key requires a separate approved CSR.
        with self.tx() as db:
            for row in db.execute("""SELECT i.* FROM identity i JOIN account a USING(login)
                JOIN trust t USING(role) WHERE status='active' AND blocked=0
                AND expires>? AND expires<=? AND t.start<=? AND t.end>?
                AND NOT EXISTS(SELECT 1 FROM identity b WHERE b.previous=i.id
                               AND b.status IN ('pending','approved'))""",
                (trust.now(),trust.now()+604800,trust.now(),trust.now())).fetchall():
                if db.execute('INSERT OR IGNORE INTO renewal VALUES(?,?,?)',
                              (row['id'],row['fp'],trust.now())).rowcount:
                    event(db,'clock','renewal-due',row['id'])

    def jobs(self):
        with self.tx() as db:
            return [dict(id=r['id'],role=r['role'],proof=r['proof'],csr=r['csr'].decode(),prior=r['fp'],
                         address=[r['ip'],r['game'],r['auth']] if r['ip'] else None)
                    for r in db.execute("""SELECT i.* FROM identity i JOIN account a USING(login)
                        JOIN trust t USING(role) WHERE a.blocked=0 AND t.start<=? AND t.end>?
                        AND (status='approved' OR (status='active' AND expires>? AND
                          EXISTS(SELECT 1 FROM renewal r WHERE r.id=i.id AND r.prior=i.fp)))""",
                        (trust.now(),trust.now(),trust.now()))]

    def status(self, session):
        with self.tx() as db:
            actor = self.actor(db,session)
            result = []
            for row in db.execute('SELECT * FROM identity WHERE login=?',(actor['login'],)):
                out = dict(id=row['id'],status=row['status'],expires=row['expires'])
                if row['status']=='active':
                    try:
                        self.live(db,row['id'],row['role'])
                    except ValueError:
                        out['status']='unavailable'
                    else:
                        out['certificate']=row['cert'].decode()
                        out['renew']=row['expires'] <= trust.now()+7*86400
                result.append(out)
            return result

    @staticmethod
    def _revoke(db,row,reason):
        db.execute('DELETE FROM renewal WHERE id=?',(row['id'],))
        db.execute("UPDATE identity SET status=? WHERE id=? OR (previous=? AND status IN ('pending','approved'))",
                   (reason,row['id'],row['id']))
        if row['serial']:
            db.execute('INSERT OR IGNORE INTO denied VALUES(?,?)',(row['role'],row['serial']))
        event(db,'central',reason,row['id'])

    def revoke(self, ident):
        with self.tx() as db:
            self._revoke(db,one(db,'SELECT * FROM identity WHERE id=?',ident),'revoked')

    def block(self, login):
        with self.tx() as db:
            require(db.execute('UPDATE account SET blocked=1 WHERE login=?',(login,)).rowcount==1)
            db.execute('DELETE FROM session WHERE login=?',(login,))
            for r in db.execute('SELECT * FROM identity WHERE login=?',(login,)).fetchall():
                self._revoke(db,r,'blocked')
            event(db,'operator','block',login)

    def grant(self, session, server, player, allow):
        with self.tx() as db:
            actor = self.actor(db,session)
            require(type(allow) is bool and actor['kind']=='owner')
            row=one(db,"SELECT login FROM identity WHERE id=? AND role='server'",server)
            require(actor['login']==row['login'])
            one(db,"SELECT 1 FROM account WHERE login=? AND kind='player' AND blocked=0",player)
            if allow:
                self.live(db,server,'server')
                db.execute('INSERT OR IGNORE INTO permit VALUES(?,?)',(server,player))
            else:
                db.execute('DELETE FROM permit WHERE server=? AND player=?',(server,player))
            event(db,actor['login'],'grant' if allow else 'withdraw',server+'/'+player)

    def decision(self, session, server, player, server_fp, client_fp, manifest, protocol):
        # Advisory only. The trusted gate must still verify live mTLS, binding and D3 evidence.
        with self.tx() as db:
            actor=self.actor(db,session)
            s=self.live(db,server,'server')
            c=self.live(db,player,'client')
            require(s['login']==actor['login'] and s['fp']==server_fp and c['fp']==client_fp)
            one(db,'SELECT 1 FROM permit WHERE server=? AND player=?',server,c['login'])
            one(db,'SELECT 1 FROM policy WHERE manifest=? AND protocol=? AND expires>?',manifest,protocol,trust.now())
            return {'policy':'eligible','requires':'Auth-v9+mTLS+D3','cache':False}

    def sync(self, role, data, bootstrap=False):
        number,start,end,_,crl=trust.envelope(self.public,role,data)
        require(bootstrap or start<=trust.now()<end)
        with self.tx() as db:
            old=db.execute('SELECT * FROM trust WHERE role=?',(role,)).fetchone()
            if old:
                if data==old['data']:
                    return
                require(number>old['number'] and start>=old['start'] and end>=old['end'])
            db.execute('INSERT OR REPLACE INTO trust VALUES(?,?,?,?,?)',(role,number,start,end,data))
            for item in crl:
                serial=format(item.serial_number,'x')
                db.execute('INSERT OR IGNORE INTO denied VALUES(?,?)',(role,serial))
                row=db.execute("SELECT * FROM identity WHERE role=? AND serial=? AND status='active'",(role,serial)).fetchone()
                if row:
                    self._revoke(db,row,'crl')
            event(db,'publisher','crl-'+role,str(number))

    def update(self, folder):
        key,level,protocol,expiry=trust.release(folder)
        with self.tx() as db:
            old=db.execute('SELECT * FROM policy').fetchone()
            if old and old['manifest']==key:
                return
            require(not old or level>old['level'])
            db.execute('INSERT OR REPLACE INTO policy VALUES(1,?,?,?,?)',(key,level,protocol,expiry))
            event(db,'publisher','release',key)

    def version(self, session, installed):
        with self.tx() as db:
            self.actor(db,session)
            row=one(db,'SELECT * FROM policy WHERE expires>?',trust.now())
            return dict(manifest=row['manifest'],protocol=row['protocol'],expires=row['expires'],
                        required=installed!=row['manifest'])

    def health(self):
        with self.tx() as db:
            return dict(trust=[dict(r) for r in db.execute('SELECT role,number,start,end FROM trust')],
                        version=[dict(r) for r in db.execute('SELECT * FROM policy')],
                        due=[r[0] for r in db.execute("SELECT id FROM identity WHERE status='active' AND expires<=?",(trust.now()+604800,))],
                        counts={r[0]:r[1] for r in db.execute('SELECT status,count(*) FROM identity GROUP BY status')})
