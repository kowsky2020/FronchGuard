"""D16. Enabled only on a separate instance. Auth still supplies both mTLS fingerprints."""
import hashlib
import re
import secrets
import threading
from central_portal import Portal, member, one, rows, require, event, token, tag, trust, LOGIN
from central_external import current

SCHEMA="""
CREATE TABLE IF NOT EXISTS fg_player(
 login TEXT PRIMARY KEY REFERENCES account, gid TEXT UNIQUE NOT NULL,
 salt BLOB NOT NULL, verifier BLOB NOT NULL, backup TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS fg_challenge(
 ticket TEXT PRIMARY KEY, login TEXT UNIQUE, mode TEXT, salt BLOB, verifier BLOB,
 proof BLOB, expires INTEGER, tries INTEGER);
CREATE TABLE IF NOT EXISTS fg_rate(login TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fg_public(server TEXT PRIMARY KEY REFERENCES identity);
CREATE TABLE IF NOT EXISTS fg_assignment(
 gid TEXT PRIMARY KEY REFERENCES fg_player(gid), name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS fg_device(
 id TEXT PRIMARY KEY REFERENCES identity, gid TEXT UNIQUE REFERENCES fg_player(gid),
 device TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS fg_receipt(
 id TEXT PRIMARY KEY REFERENCES fg_device(id), proof TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS fg_case(
 ref TEXT PRIMARY KEY, gid TEXT NOT NULL REFERENCES fg_player(gid),
 server TEXT REFERENCES identity, reason TEXT NOT NULL, evidence TEXT NOT NULL,
 issuer TEXT NOT NULL, created INTEGER NOT NULL, until INTEGER, appeal TEXT,
 decision TEXT, reviewer TEXT, lifted INTEGER);
CREATE INDEX IF NOT EXISTS fg_scope ON fg_case(gid,server,lifted,until);
CREATE TABLE IF NOT EXISTS fg_deny(server TEXT,login TEXT,PRIMARY KEY(server,login));
CREATE TRIGGER IF NOT EXISTS fg_withdraw AFTER DELETE ON permit BEGIN
 INSERT OR IGNORE INTO fg_deny VALUES(OLD.server,OLD.player);
END;
CREATE TRIGGER IF NOT EXISTS fg_allow AFTER INSERT ON permit BEGIN
 DELETE FROM fg_deny WHERE server=NEW.server AND login=NEW.player;
END;
CREATE TRIGGER IF NOT EXISTS fg_withdraw_public AFTER INSERT ON audit WHEN NEW.action='withdraw' BEGIN
 INSERT OR IGNORE INTO fg_deny SELECT substr(NEW.subject,1,instr(NEW.subject,'/')-1),
 substr(NEW.subject,instr(NEW.subject,'/')+1);
END;
"""
KDF=threading.BoundedSemaphore(1)
KDF_SLOTS=threading.BoundedSemaphore(4)


def assign_name():
    return 'client-'+secrets.token_hex(16)


def derive(password,salt):
    require(isinstance(password,str) and 15<=len(password)<=128 and KDF_SLOTS.acquire(False))
    try:
        require(KDF.acquire(timeout=3))
        try:
            return hashlib.scrypt(password.encode(),salt=salt,n=131072,r=8,p=1,
                                  maxmem=160*1024*1024,dklen=32)
        finally:
            KDF.release()
    finally:
        KDF_SLOTS.release()


def otp_hash(code,ticket):
    require(re.fullmatch('[0-9]{8}',code))
    return hashlib.pbkdf2_hmac('sha256',code.encode(),ticket.encode(),300000)


def text(value):
    require(isinstance(value,str) and value.isprintable() and 8<=len(value.strip())<=500)
    return value.strip()


class Network(Portal):
    web_setup=False
    def __init__(self,state,public):
        super().__init__(state,public)
        with self.tx() as db:
            db.executescript(SCHEMA)

    def begin(self,login,mode,password,backup,deliver):
        require((mode in ('new','login','recover') or (self.web_setup and mode=='web')) and len(login)<=254 and
                re.fullmatch(LOGIN,login) and '..' not in login and
                re.fullmatch(r'[a-z0-9][a-z0-9._+-]*@[a-z0-9-]+(?:[.][a-z0-9-]+)+',login))
        now=trust.now()
        with self.tx() as db:
            db.execute('DELETE FROM fg_rate WHERE at<=?',(now-3600,))
            db.execute('DELETE FROM fg_challenge WHERE expires<=?',(now,))
            require(one(db,'SELECT count(*) FROM fg_rate WHERE login=?',login)[0]<6)
            require(one(db,'SELECT count(*) FROM fg_rate')[0]<120)
            db.execute('INSERT INTO fg_rate VALUES(?,?)',(login,now))
            row=db.execute("""SELECT * FROM account LEFT JOIN fg_player USING(login)
                WHERE login=?""",(login,)).fetchone()
        ticket=token()
        salt=row['salt'] if row and row['salt'] and mode=='login' else secrets.token_bytes(16)
        verifier=derive(password,salt)
        if mode=='new':
            ok=row is None
        elif mode=='web':
            ok=False
            if re.fullmatch('[a-f0-9]{64}',backup):
                with self.tx() as db:
                    ok=self.consume_setup(db,login,tag(backup),tag(ticket))
        else:
            ok=row and row['gid'] and not row['blocked'] and (
                secrets.compare_digest(verifier,row['verifier']) if mode=='login' else
                secrets.compare_digest(tag(backup),row['backup']))
        code=f'{secrets.randbelow(100000000):08d}'
        proof=otp_hash(code,ticket)
        if ok:
            with self.tx() as db:
                if row and mode!='web':
                    one(db,'SELECT 1 FROM fg_player WHERE login=? AND backup=?',login,row['backup'])
                if mode=='web':
                    self.verify_setup(db,login,tag(ticket))
                db.execute('INSERT OR REPLACE INTO fg_challenge VALUES(?,?,?,?,?,?,?,0)',
                           (tag(ticket),login,mode,salt,verifier,proof,now+300))
            deliver(login,code,'new' if mode=='web' else mode)
        return ticket

    def finish(self,ticket,code,remember_h7=False):
        tag(ticket)
        proof=otp_hash(code,ticket)
        with self.tx() as db:
            row=one(db,'SELECT * FROM fg_challenge WHERE ticket=? AND expires>? AND tries<5',
                    tag(ticket),trust.now())
            if not secrets.compare_digest(row['proof'],proof):
                db.execute('UPDATE fg_challenge SET tries=tries+1 WHERE ticket=?',(tag(ticket),))
                return None
            login,mode=row['login'],row['mode']
            db.execute('DELETE FROM fg_challenge WHERE login=?',(login,))
            backup=''
            if mode=='new':
                db.execute("INSERT INTO account(login,kind,secret) VALUES(?,'player',?)",(login,tag(token())))
            if mode=='web':
                require(self.web_setup)
                self.verify_setup(db,login,tag(ticket))
                db.execute('DELETE FROM setup21 WHERE login=?',(login,))
            if mode in ('new','web'):
                backup=token()
                db.execute('INSERT INTO fg_player VALUES(?,?,?,?,?)',
                           (login,'FG-'+secrets.token_hex(16),row['salt'],row['verifier'],tag(backup)))
            one(db,"SELECT 1 FROM account WHERE login=? AND blocked=0 AND kind='player'",login)
            if mode=='recover':
                backup=token()
                db.execute('UPDATE fg_player SET salt=?,verifier=?,backup=? WHERE login=?',
                           (row['salt'],row['verifier'],tag(backup),login))
            gid=one(db,'SELECT gid FROM fg_player WHERE login=? AND verifier=?',login,row['verifier'])[0]
            session=token()
            db.execute('DELETE FROM session WHERE login=? OR until<=?',(login,trust.now()))
            db.execute('INSERT INTO session VALUES(?,?,?)',(tag(session),login,trust.now()+900))
            if remember_h7:
                from central_remember_h7 import mark_fresh
                mark_fresh(db,login,tag(session),trust.now())
            event(db,login,'d16-'+mode,gid)
            return dict(session=session,gid=gid,backup=backup)

    def player(self,db,session):
        actor=self.actor(db,session)
        return one(db,'SELECT login,gid FROM fg_player WHERE login=?',actor['login'])

    @staticmethod
    def clear(db,gid,server):
        require(not db.execute("""SELECT 1 FROM fg_case WHERE gid=? AND lifted IS NULL
            AND (until IS NULL OR until>?) AND (server IS NULL OR server=?)""",
            (gid,trust.now(),server)).fetchone())

    def assignment(self,session):
        with self.tx() as db:
            current(db)
            gid=self.player(db,session)['gid']
            self.clear(db,gid,None)
            require(not db.execute('SELECT 1 FROM fg_device WHERE gid=?',(gid,)).fetchone())
            db.execute('INSERT OR IGNORE INTO fg_assignment VALUES(?,?)',(gid,assign_name()))
            return one(db,'SELECT name FROM fg_assignment WHERE gid=?',gid)[0]

    def device(self,session,raw):
        name,proof,kh=trust.request('client',raw)
        with self.tx() as db:
            current(db)
            login,gid=self.player(db,session)
            self.clear(db,gid,None)
            old=db.execute('SELECT * FROM fg_device WHERE gid=?',(gid,)).fetchone()
            if not old:
                one(db,'SELECT 1 FROM fg_assignment WHERE gid=? AND name=?',gid,name)
                require(not db.execute('SELECT 1 FROM identity WHERE login=?',(login,)).fetchone())
                db.execute("""INSERT INTO identity(id,role,login,csr,proof,kh,status)
                    VALUES(?,'client',?,?,?,?,'approved')""",(name,login,raw,proof,kh))
                db.execute('INSERT INTO fg_device VALUES(?,?,?)',(name,gid,secrets.token_hex(16)))
                event(db,login,'d16-enroll',name)
            dev=one(db,"""SELECT device,status FROM fg_device JOIN identity USING(id)
                WHERE gid=? AND id=? AND login=? AND proof=? AND kh=? AND status IN ('approved','active')""",
                gid,name,login,proof,kh)
            if dev['status']=='active':
                self.live(db,name,'client')
            receipt=token()
            db.execute('INSERT OR REPLACE INTO fg_receipt VALUES(?,?)',(name,tag(receipt)))
            return receipt

    def certificate(self,raw,receipt):
        name,proof,kh=trust.request('client',raw)
        with self.tx() as db:
            current(db)
            one(db,'SELECT 1 FROM fg_receipt WHERE id=? AND proof=?',name,tag(receipt))
            gid,status=one(db,"""SELECT gid,status FROM fg_device JOIN identity USING(id)
                JOIN account USING(login) WHERE id=? AND proof=? AND kh=? AND blocked=0""",name,proof,kh)
            self.clear(db,gid,None)
            if status=='approved':
                return None
            return self.live(db,name,'client')['cert']

    def cycle(self,issue):
        """Unattended scheduler. issue is an isolated public CSR/certificate transport."""
        self.schedule()
        count=0
        for job in self.jobs():
            if job['role']!='client':
                continue
            with self.tx() as db:
                row=db.execute('SELECT gid FROM fg_device WHERE id=?',(job['id'],)).fetchone()
                if not row:
                    continue
                current(db)
                try:
                    self.clear(db,row[0],None)
                except ValueError:
                    continue
            cert=issue(job)
            if cert:
                self.publish(job['id'],cert)
                with self.tx() as db:
                    updated=self.live(db,job['id'],'client')
                    count+=int(updated['fp']!=job['prior'])
        return count

    def admit(self,db,server,login):
        row=db.execute('SELECT gid FROM fg_player WHERE login=?',(login,)).fetchone()
        if row:
            self.clear(db,row[0],server)
            if db.execute('SELECT 1 FROM fg_public WHERE server=?',(server,)).fetchone():
                require(not db.execute('SELECT 1 FROM fg_deny WHERE server=? AND login=?',(server,login)).fetchone())
                return
        super().admit(db,server,login)

    def snapshot(self,login,session):
        data=super().snapshot(login,session)
        if data['role'] in ('admin','owner'):
            with self.tx() as db:
                member(db,login,session)
                data['network']=rows(db,"""SELECT i.id,p.server IS NOT NULL AS public
                    FROM identity i LEFT JOIN fg_public p ON p.server=i.id
                    WHERE i.role='server' AND (i.login=? OR ?='admin')""",login,data['role'])
                for entry in data['recent']+data.get('accounts',[]):
                    player=db.execute('SELECT gid FROM fg_player WHERE login=?',(entry['login'],)).fetchone()
                    entry['gid']=player[0] if player else ''
            data['cases']=self.dashboard(session)
        return data

    def dashboard(self,session):
        with self.tx() as db:
            login=self.actor(db,session)['login']
            role=member(db,login,session)
            if role=='player':
                gid=self.player(db,session)['gid']
                return rows(db,"""SELECT ref,server,reason,created,until,appeal,decision,lifted FROM fg_case
                    WHERE gid=? ORDER BY created DESC LIMIT 50""",gid)
            return rows(db,"""SELECT * FROM fg_case WHERE ?='admin' OR server IN
                (SELECT id FROM identity WHERE login=?) ORDER BY created DESC LIMIT 100""",role,login)

    def moderate(self,session,op,a):
        with self.tx() as db:
            login=self.actor(db,session)['login']
            role=member(db,login,session)
            if op=='appeal':
                gid=self.player(db,session)['gid']
                require(db.execute("""UPDATE fg_case SET appeal=? WHERE ref=? AND gid=? AND appeal IS NULL
                    AND lifted IS NULL AND (until IS NULL OR until>?)""",
                    (text(a['message']),a['ref'],gid,trust.now())).rowcount==1)
                ref=a['ref']
            else:
                require(role in ('owner','admin'))
                server=a.get('server') or None
                if op=='review':
                    server=one(db,'SELECT server FROM fg_case WHERE ref=?',a['ref'])[0]
                if server:
                    require(role=='admin' or one(db,"SELECT login FROM identity WHERE id=? AND role='server'",server)[0]==login)
                else:
                    require(role=='admin')
                if op=='visibility':
                    self.live(db,server,'server')
                    require(type(a['public']) is bool and a['confirm']==server)
                    db.execute('INSERT OR IGNORE INTO fg_public VALUES(?)' if a['public'] else
                               'DELETE FROM fg_public WHERE server=?',(server,))
                    ref=server
                    op='open' if a['public'] else 'private'
                elif op=='ban':
                    require(a['confirm']==a['gid'] and a['reason'] in
                        (('cheat-confirmed','tampering-confirmed','evasion-confirmed') if not server else ('rules','abuse')))
                    if server:
                        self.live(db,server,'server')
                    hours=a['hours']
                    require(type(hours) is int and (1<=hours<=8760 or (hours==0 and not server)))
                    ref=secrets.token_hex(12)
                    db.execute('INSERT INTO fg_case(ref,gid,server,reason,evidence,issuer,created,until) VALUES(?,?,?,?,?,?,?,?)',
                               (ref,a['gid'],server,a['reason'],text(a['evidence']),login,trust.now(),
                                trust.now()+hours*3600 if hours else None))
                else:
                    require(op=='review' and type(a['lift']) is bool)
                    ref=a['ref']
                    require(db.execute("""UPDATE fg_case SET decision=?,reviewer=?,lifted=?
                        WHERE ref=? AND lifted IS NULL AND (appeal IS NOT NULL OR ?)""",
                        (text(a['decision']),login,trust.now() if a['lift'] else None,ref,a['lift'])).rowcount==1)
            event(db,login,'d16-'+op,ref)
            return ref
