"""D11 roles and device protocol on the existing Central schema."""
import re
import sqlite3
import secrets
from central import Central, tag, token, one, event, trust, require
from d9 import LOGIN, digest

HOST = 'fg-beta.example.invalid'
ORIGIN = 'https://' + HOST
SCHEMA = """
CREATE TABLE IF NOT EXISTS panel_offer(
 server TEXT REFERENCES identity, player TEXT REFERENCES account ON DELETE CASCADE,
 issuer TEXT NOT NULL REFERENCES account, deadline INTEGER NOT NULL,
 PRIMARY KEY(server,player));
CREATE TABLE IF NOT EXISTS panel_reset(
 login TEXT PRIMARY KEY REFERENCES account, code TEXT UNIQUE NOT NULL, deadline INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS panel_granted AFTER INSERT ON permit BEGIN
 DELETE FROM panel_offer WHERE server=NEW.server AND player=NEW.player;
END;
CREATE TRIGGER IF NOT EXISTS panel_withdrawn AFTER INSERT ON audit WHEN NEW.action='withdraw' BEGIN
 DELETE FROM panel_offer WHERE server||'/'||player=NEW.subject;
END;
CREATE TABLE IF NOT EXISTS panel_admin(login TEXT PRIMARY KEY REFERENCES account);
CREATE TABLE IF NOT EXISTS panel_device(
 code TEXT PRIMARY KEY, login TEXT NOT NULL REFERENCES account, deadline INTEGER NOT NULL,
 prior TEXT, bound TEXT UNIQUE REFERENCES identity, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS panel_pause(
 server TEXT REFERENCES identity, player TEXT REFERENCES account, until INTEGER NOT NULL,
 reason TEXT NOT NULL, PRIMARY KEY(server,player));
CREATE TABLE IF NOT EXISTS panel_activity(
 server TEXT REFERENCES identity, client TEXT REFERENCES identity, seen INTEGER NOT NULL,
 PRIMARY KEY(server,client));
"""


def rows(db, sql, *args):
    return [dict(r) for r in db.execute(sql,args)]


def admin(db, login):
    return bool(db.execute('SELECT 1 FROM panel_admin WHERE login=?',(login,)).fetchone())


def member(db, login, session):
    actor = Central.actor(db,session)
    require(actor['login']==login)
    return 'admin' if admin(db,login) else actor['kind']


def live_role(db, login, ident, role):
    row=Central.live(db,ident,role)
    require(row['login']==login)
    return row


class Portal(Central):
    def register(self,login,invitation):
        with self.tx() as db:
            if db.execute('DELETE FROM panel_reset WHERE login=? AND code=? AND deadline>?',
                          (login,tag(invitation),trust.now())).rowcount:
                require(not admin(db,login))
                value=token()
                require(db.execute("""UPDATE account SET secret=? WHERE login=? AND blocked=0
                    AND kind='player' AND secret IS NOT NULL""",(tag(value),login)).rowcount==1)
                db.execute('DELETE FROM session WHERE login=?',(login,))
                event(db,login,'recovered',login)
                return value
        return super().register(login,invitation)

    def __init__(self,state,public):
        super().__init__(state,public)
        with self.tx() as db:
            db.executescript(SCHEMA)

    def bootstrap(self,login):
        """Local operator only. No browser route can create an administrator."""
        require(len(login)<=254 and re.fullmatch(LOGIN,login))
        password=token()
        with self.tx() as db:
            require(not db.execute('SELECT 1 FROM panel_admin').fetchone())
            db.execute("INSERT INTO account(login,kind,secret) VALUES(?,'owner',?)",(login,tag(password)))
            db.execute('INSERT INTO panel_admin VALUES(?)',(login,))
            event(db,'operator','bootstrap',login)
        return password

    def logout(self,login,session):
        with self.tx() as db:
            member(db,login,session)
            db.execute('DELETE FROM session WHERE token=?',(tag(session),))
            event(db,login,'logout',login)

    def bind(self,login,code,csr):
        require(len(csr)<=4096)
        name,proof,kh=trust.request('client',csr)
        with self.tx() as db:
            device=one(db,'''SELECT d.* FROM panel_device d JOIN account a USING(login)
                WHERE d.code=? AND d.login=? AND d.deadline>? AND a.blocked=0 AND a.kind='player' ''',
                tag(code),login,trust.now())
            if device['bound']:
                require(device['bound']==name)
                row=one(db,'SELECT * FROM identity WHERE id=? AND login=? AND proof=?',name,login,proof)
                if row['status']=='active':
                    return self.live(db,name,'client')['cert']
                require(row['status'] in ('pending','approved'))
                return None
            if device['prior']:
                live_role(db,login,device['prior'],'client')
            else:
                require(not db.execute("""SELECT 1 FROM identity WHERE login=?
                        AND status IN ('active','pending','approved')""",(login,)).fetchone())
            db.execute("""INSERT INTO identity(id,role,login,csr,proof,kh,status,previous)
                          VALUES(?,'client',?,?,?,?,'pending',?)""",
                       (name,login,csr,proof,kh,device['prior']))
            db.execute('UPDATE panel_device SET bound=?,deadline=? WHERE code=?',
                       (name,trust.now()+259200,tag(code)))
            event(db,login,'device-request',name)
        return None

    def snapshot(self,login,session):
        with self.tx() as db:
            role=member(db,login,session)
            who=() if role=='admin' else (login,)
            scoped='' if not who else ' WHERE login=?'
            result={'login':login,'role':role,'time':trust.now(),
                    'trust':rows(db,'SELECT role,number,start,end FROM trust ORDER BY role'),
                    'release':rows(db,'SELECT * FROM policy'),
                    'identities':rows(db,'''SELECT id,role,login,status,ip,game,auth,expires,previous,proof
                         FROM identity'''+scoped+' ORDER BY rowid DESC LIMIT 150',*who)}
            if role=='admin':
                result['accounts']=rows(db,'''SELECT a.login,CASE WHEN p.login IS NOT NULL THEN 'admin'
                  ELSE kind END kind,blocked,secret IS NOT NULL AS registered
                  FROM account a LEFT JOIN panel_admin p USING(login) ORDER BY a.rowid DESC LIMIT 150''')
                result['events']=rows(db,'SELECT * FROM audit ORDER BY seq DESC LIMIT 60')
                result['queue']=rows(db,"SELECT id,requested FROM renewal ORDER BY requested DESC LIMIT 100")
            else:
                result['events']=rows(db,'''SELECT * FROM audit WHERE actor=? OR subject IN
                    (SELECT id FROM identity WHERE login=?) ORDER BY seq DESC LIMIT 40''',login,login)
            cond={'admin':'1','owner':'s.login=?','player':'p.player=?'}[role]
            result['offers']=rows(db,f'''SELECT p.server,p.player,p.deadline,s.ip,s.game
                 FROM panel_offer p JOIN identity s ON s.id=p.server
                 WHERE p.deadline>? AND {cond} ORDER BY p.deadline LIMIT 200''',trust.now(),*who)
            result['permits']=rows(db,f'''SELECT p.server,p.player,s.ip,s.game,s.status,
                 b.until,b.reason FROM permit p JOIN identity s ON p.server=s.id
                 LEFT JOIN panel_pause b ON b.server=p.server AND b.player=p.player AND b.until>?
                 WHERE {cond} ORDER BY p.server,p.player LIMIT 200''',trust.now(),*who)
            visible={'admin':'1','owner':'s.login=?','player':'c.login=?'}[role]
            result['recent']=rows(db,f'''SELECT a.server,c.login,a.seen FROM panel_activity a
                JOIN identity s ON s.id=a.server JOIN identity c ON c.id=a.client
                WHERE a.seen>? AND {visible} ORDER BY a.seen DESC LIMIT 150''',trust.now()-60,*who)
            return result

    def action(self,login,session,op,args):
        require(type(args) is dict)
        with self.tx() as db:
            role=member(db,login,session)
            if op=='recover':
                player=args['player']
                require(role=='admin' and player==args['confirm'] and not admin(db,player))
                # Invalidate the old login immediately. Keep the account registered
                # even if the recovery code expires. Never alter mTLS identities.
                require(db.execute("""UPDATE account SET secret=? WHERE login=? AND kind='player'
                    AND blocked=0 AND secret IS NOT NULL""",(tag(token()),player)).rowcount==1)
                db.execute('DELETE FROM session WHERE login=?',(player,))
                db.execute('DELETE FROM panel_device WHERE login=? AND bound IS NULL',(player,))
                code=token()
                db.execute('INSERT OR REPLACE INTO panel_reset VALUES(?,?,?)',
                           (player,tag(code),trust.now()+900))
                event(db,login,'recovery-start',player)
                return {'once':code}
            if op=='offer':
                server,player=args['server'],args['player']
                require(role in ('admin','owner') and len(player)<=254 and re.fullmatch(LOGIN,player)
                        and not player.endswith('@device.invalid'))
                live_role(db,login,server,'server')
                result={}
                if args.get('create') is True:
                    require(role=='admin')
                    db.execute('DELETE FROM account WHERE login=? AND secret IS NULL AND deadline<=?',
                               (player,trust.now()))
                    code=token()
                    db.execute("INSERT INTO account(login,kind,invite,deadline) VALUES(?,'player',?,?)",
                               (player,tag(code),trust.now()+86400))
                    result={'once':code}
                else:
                    one(db,"SELECT 1 FROM account WHERE login=? AND kind='player' AND blocked=0 AND secret IS NOT NULL",player)
                require(not db.execute('SELECT 1 FROM permit WHERE server=? AND player=?',(server,player)).fetchone())
                db.execute('DELETE FROM panel_offer WHERE deadline<=?',(trust.now(),))
                db.execute('INSERT INTO panel_offer VALUES(?,?,?,?)',(server,player,login,trust.now()+345600))
                event(db,login,'offer',server+'/'+player)
                return result
            if op in ('accept','cancel'):
                server,player=args['server'],args['player']
                offer=one(db,'SELECT * FROM panel_offer WHERE server=? AND player=?',server,player)
                require(login in (offer['issuer'],player) or role=='admin')
                if op=='accept':
                    require(role=='player' and player==login and offer['deadline']>trust.now())
                    live_role(db,offer['issuer'],server,'server')
                    client=one(db,"SELECT id FROM identity WHERE login=? AND role='client' AND status='active'",login)
                    self.live(db,client['id'],'client')
                    db.execute('INSERT INTO permit VALUES(?,?)',(server,player))
                db.execute('DELETE FROM panel_offer WHERE server=? AND player=?',(server,player))
                if op=='cancel':
                    db.execute('DELETE FROM account WHERE login=? AND secret IS NULL AND invite IS NOT NULL',(player,))
                event(db,login,op,server+'/'+player)
                return {}
            if op=='device':
                require(role=='player')
                prior=args.get('previous') or None
                if prior:
                    live_role(db,login,prior,'client')
                else:
                    require(not db.execute("SELECT 1 FROM identity WHERE login=? AND status='active'",(login,)).fetchone())
                require(not db.execute("SELECT 1 FROM identity WHERE login=? AND status IN ('pending','approved')",(login,)).fetchone())
                code=token()
                db.execute('DELETE FROM panel_device WHERE login=? AND bound IS NULL',(login,))
                db.execute('INSERT INTO panel_device(code,login,deadline,prior,created) VALUES(?,?,?,?,?)',
                           (tag(code),login,trust.now()+86400,prior,trust.now()))
                event(db,login,'device-code',prior or 'new')
                return {'once':HOST+':d11-'+code}
            if op in ('pause','resume'):
                server,player=args['server'],args['player']
                one(db,'SELECT 1 FROM permit WHERE server=? AND player=?',server,player)
                require(role=='admin' or (role=='owner' and
                        one(db,"SELECT login FROM identity WHERE id=? AND role='server'",server)[0]==login))
                if op=='pause':
                    minutes=args['minutes']
                    require(type(minutes) is int and 1<=minutes<=1440)
                    reason=args['reason']
                    require(reason in ('conduct','review','requested'))
                    db.execute('INSERT OR REPLACE INTO panel_pause VALUES(?,?,?,?)',
                               (server,player,trust.now()+minutes*60,reason))
                else:
                    db.execute('DELETE FROM panel_pause WHERE server=? AND player=?',(server,player))
                event(db,login,op,server+'/'+player)
                return {}
            if op=='certificate':
                row=one(db,"SELECT * FROM identity WHERE id=? AND login=?",args['id'],login)
                return {'certificate':self.live(db,row['id'],row['role'])['cert'].decode()}
            if op=='invite':
                target,kind=args['login'],args['kind']
                require(role=='admin' and kind in ('player','owner') and
                        len(target)<=254 and re.fullmatch(LOGIN,target))
                code=token()
                db.execute("DELETE FROM account WHERE login=? AND secret IS NULL AND deadline<=?",(target,trust.now()))
                db.execute('INSERT INTO account(login,kind,invite,deadline) VALUES(?,?,?,?)',
                           (target,kind,tag(code),trust.now()+86400))
                event(db,login,'invite',target)
                return {'once':code}
            if op in ('approve','revoke'):
                require(role=='admin')
                row=one(db,'SELECT * FROM identity WHERE id=?',args['id'])
                if op=='revoke':
                    require(args['confirm']==row['id'] and row['status'] in ('active','approved','pending'))
                    self._revoke(db,row,'revoked')
                    event(db,login,'manual-revocation',row['id'])
                else:
                    require(row['status']=='pending' and row['proof']==args['proof']
                            and not one(db,'SELECT blocked FROM account WHERE login=?',row['login'])[0])
                    if row['role']=='server':
                        require(args['endpoint']==f"{row['ip']}:{row['game']}/{row['auth']}")
                    if row['previous']:
                        live_role(db,row['login'],row['previous'],'client')
                    db.execute("UPDATE identity SET status='approved' WHERE id=?",(row['id'],))
                    event(db,login,'approve',row['id'])
                return {}
        if op=='server':
            require(role=='owner')
            return self.enroll(session,args['csr'],[args['ip'],args['game'],args['auth']])
        if op=='grant':
            require(role in ('owner','admin'))
            self.grant(session,args['server'],args['player'],args['allow'])
            return {}
        raise ValueError('unknown action')

    def admit(self,db,server,login):
        one(db,'SELECT 1 FROM permit WHERE server=? AND player=?',server,login)

    def admit_identity(self,db,server,client):
        self.admit(db,server,client['login'])

    def policy(self,server_fp,client_fp):
        """Additional local restriction. Both fingerprints come from the Auth process."""
        tag(server_fp)
        tag(client_fp)
        with self.tx() as db:
            s=one(db,"SELECT id FROM identity WHERE fp=? AND role='server'",server_fp)
            c=one(db,"SELECT id FROM identity WHERE fp=? AND role='client'",client_fp)
            server=self.live(db,s['id'],'server')
            client=self.live(db,c['id'],'client')
            one(db,'SELECT 1 FROM policy WHERE manifest IN (?,?) AND protocol=9 AND expires>?',trust.RC3,trust.RC4,trust.now())
            self.admit_identity(db,s['id'],client)
            require(not db.execute('SELECT 1 FROM panel_pause WHERE server=? AND player=? AND until>?',
                                    (s['id'],client['login'],trust.now())).fetchone())
            db.execute('''INSERT INTO panel_activity VALUES(?,?,?) ON CONFLICT(server,client)
                 DO UPDATE SET seen=excluded.seen WHERE seen<=excluded.seen-15''',
                 (server['id'],client['id'],trust.now()))
        return True
