"""Owner-approved server bootstrap. The operator verifies ownership out of band."""
import secrets
import json
from central_auto17 import Gateway
from central_auto17 import Auto, current, one, require, trust, tag, event
from central_portal import member

SCHEMA = """
CREATE TABLE IF NOT EXISTS link20(
 id TEXT PRIMARY KEY REFERENCES identity, owner TEXT NOT NULL REFERENCES account,
 proof TEXT UNIQUE NOT NULL, ticket TEXT UNIQUE NOT NULL, until INTEGER NOT NULL,
 delivered INTEGER);
"""


class Cluster(Auto):
    def snapshot(self,login,session):
        data=super().snapshot(login,session)
        data['hostLink']=data['role']=='admin'
        return data

    def host_link(self,session,args):
        with self.tx() as db:
            one(db,"SELECT 1 FROM web_method WHERE id=? AND kind='passkey' AND created>?",
                tag(session),trust.now()-300)
            row=one(db,"SELECT * FROM identity WHERE role='server' AND id=?",args['id'])
            address=[row['ip'],row['game'],row['auth']]
            require(args['endpoint']==f"{address[0]}:{address[1]}/{address[2]}")
        return {'once':self.authorize_host(session,row['login'],args['id'],args['proof'],address)}

    def __init__(self,state,public):
        super().__init__(state,public)
        with self.tx() as db:
            db.executescript(SCHEMA)

    def authorize_host(self,session,owner,name,proof,address):
        # Only the Central administrator, after independent endpoint and CSR checks.
        ip,game,auth=trust.endpoint(*address)
        require((game,auth)==(27018,27031))
        code=secrets.token_hex(32)
        with self.tx() as db:
            current(db)
            actor=self.actor(db,session)['login']
            require(member(db,actor,session)=='admin' and actor!=owner)
            row=one(db,"""SELECT i.* FROM identity i JOIN account a USING(login)
                WHERE i.id=? AND i.login=? AND i.role='server' AND a.kind='owner'
                AND a.blocked=0 AND i.status IN ('pending','approved','active')
                AND i.proof=? AND i.ip=? AND i.game=? AND i.auth=?""",
                name,owner,proof,ip,game,auth)
            require(trust.request('server',row['csr'],address)==(name,proof,row['kh']))
            if row['status']=='active':
                self.live(db,name,'server')
            else:
                db.execute("UPDATE identity SET status='approved' WHERE id=?",(name,))
            db.execute('INSERT OR REPLACE INTO link20 VALUES(?,?,?,?,?,NULL)',
                       (name,owner,proof,tag(code),trust.now()+900))
            event(db,actor,'host-authorized',name)
        return code

    def issue_hosts(self,issue):
        completed=0
        for job in self.jobs():
            if job['role']!='server' or job['prior'] is not None:
                continue
            with self.tx() as db:
                current(db)
                if not db.execute("""SELECT 1 FROM link20 WHERE id=? AND proof=?
                       AND delivered IS NULL AND until>?""",
                       (job['id'],job['proof'],trust.now())).fetchone():
                    continue
            cert=issue(job)
            if cert:
                self.publish(job['id'],cert)
                completed+=1
        return completed

    def collect(self,code,csr,address):
        name,proof,kh=trust.request('server',csr,address)
        with self.tx() as db:
            current(db)
            row=one(db,"""SELECT i.* FROM link20 l JOIN identity i USING(id)
                JOIN account a ON a.login=l.owner
                WHERE l.ticket=? AND l.id=? AND l.proof=? AND i.proof=l.proof
                AND l.owner=i.login AND i.role='server' AND i.kh=?
                AND l.until>? AND l.delivered IS NULL AND a.blocked=0""",
                tag(code),name,proof,kh,trust.now())
            if row['status']=='approved':
                return None
            self.live(db,name,'server')
            bundles={r:one(db,'SELECT data FROM trust WHERE role=?',r)[0] for r in trust.ROLES}
            require(trust.certificate(self.public,row,row['cert'],bundles['server'])[1]==row['fp'])
            require(db.execute('UPDATE link20 SET delivered=? WHERE id=? AND delivered IS NULL',
                               (trust.now(),name)).rowcount==1)
            event(db,row['login'],'host-delivered',name)
            return dict(certificate=row['cert'].decode(),client=bundles['client'].hex(),
                        server=bundles['server'].hex())


class HostGateway(Gateway):
    """Same loopback, Host, POST, body, rate and origin controls as the player API."""
    ops=Gateway.ops+('host',)

    def native(self,op,raw,session):
        if op!='host':
            return super().native(op,raw,session)
        ip,csr=raw.split(b'\n',1)
        result=self.c.collect(session,csr,[ip.decode('ascii'),27018,27031])
        return json.dumps(result).encode('ascii') if result else None
