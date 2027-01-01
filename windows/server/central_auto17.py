"""D17 player queue. Only public requests and certificates cross the CA boundary."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from central_network import Network,current,require,trust,one,tag,event
from d9 import digest
import central_gateway as gateway

WINDOW=7*86400
SCHEMA="""
CREATE TABLE IF NOT EXISTS roll17(
 id TEXT PRIMARY KEY REFERENCES fg_device, prior TEXT UNIQUE NOT NULL,
 body BLOB NOT NULL, proof TEXT UNIQUE NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS done17(
 proof TEXT PRIMARY KEY, id TEXT NOT NULL, prior TEXT UNIQUE NOT NULL,
 next TEXT UNIQUE NOT NULL, bodyhash TEXT NOT NULL, completed INTEGER NOT NULL);
"""


def unpack(old,body):
    require(0<len(body)<=4096)
    sig,csr=body.split(b'\n',1)
    name,proof,kh=trust.request('client',csr)
    require(name==old['id'] and kh!=old['kh'])
    cert=x509.load_pem_x509_certificate(old['cert'])
    require(cert.fingerprint(hashes.SHA256()).hex()==old['fp'])
    data=b'FG-D16-ROTATE-1\n'+digest(old['cert']).encode()+b'\n'+csr
    cert.public_key().verify(bytes.fromhex(sig.decode('ascii')),data,ec.ECDSA(hashes.SHA256()))
    return csr,proof,kh


class Auto(Network):
    def __init__(self,state,public):
        super().__init__(state,public)
        with self.tx() as db:
            db.executescript(SCHEMA)

    def player_row(self,db,name):
        current(db)
        row=one(db,"""SELECT i.*,p.gid FROM identity i JOIN fg_device d USING(id)
            JOIN fg_player p ON p.gid=d.gid AND i.login=p.login
            JOIN fg_assignment a ON a.gid=p.gid AND a.name=i.id
            JOIN account u ON u.login=p.login
            WHERE i.id=? AND i.role='client' AND u.blocked=0""",name)
        self.clear(db,row['gid'],None)
        return row

    def check_ticket(self,db,ticket):
        return self.player_row(db,one(db,'SELECT id FROM fg_receipt WHERE proof=?',tag(ticket))[0])

    def due(self,ticket,csr):
        with self.tx() as db:
            row=self.check_ticket(db,ticket)
            require(row['csr']==csr)
            self.live(db,row['id'],'client')
            return b'rotate' if row['expires']<=trust.now()+WINDOW else b'current'

    def rotate(self,ticket,body):
        with self.tx() as db:
            row=self.check_ticket(db,ticket)
            name=row['id']
            if db.execute('SELECT 1 FROM done17 WHERE id=? AND next=? AND bodyhash=?',
                          (name,row['fp'],digest(body))).fetchone():
                return self.live(db,name,'client')['cert']
            pending=db.execute('SELECT body FROM roll17 WHERE id=?',(name,)).fetchone()
            if pending:
                require(pending[0]==body)
                return None
            self.live(db,name,'client')
            require(row['expires']<=trust.now()+WINDOW)
            _,proof,_=unpack(row,body)
            db.execute('INSERT INTO roll17 VALUES(?,?,?,?,?)',(name,row['fp'],body,proof,trust.now()))
            event(db,row['login'],'d17-queued',name)

    def job(self,db,name):
        row=self.player_row(db,name)
        if row['status']=='approved':
            require(row['fp'] is None and row['previous'] is None)
            ident,proof,kh=trust.request('client',row['csr'])
            require((ident,proof,kh)==(name,row['proof'],row['kh']))
            return dict(id=name,role='client',prior=None,proof=proof,address=None,csr=row['csr'].decode())
        q=one(db,'SELECT * FROM roll17 WHERE id=? AND prior=?',name,row['fp'])
        require(row['status'] in ('active','crl') and q['created']<row['expires']<=q['created']+WINDOW)
        csr,proof,_=unpack(row,q['body'])
        require(proof==q['proof'])
        return dict(id=name,role='client',prior=row['fp'],proof=proof,address=None,
                    csr=csr.decode(),body=q['body'].decode())

    def complete(self,job,crt):
        name=job['id']
        with self.tx() as db:
            require(job==self.job(db,name))
            row=self.player_row(db,name)
            csr=job['csr'].encode()
            _,proof,kh=trust.request('client',csr)
            bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
            serial,pin,end=trust.certificate(self.public,dict(role='client',id=name,kh=kh),crt,bundle)
            require(not db.execute("SELECT 1 FROM denied WHERE role='client' AND serial=?",(serial,)).fetchone())
            if job['prior']:
                crl=trust.envelope(self.public,'client',bundle)[4]
                require(row['status']=='crl' and end>row['expires'] and
                        crl.get_revoked_certificate_by_serial_number(int(row['serial'],16)) is not None)
                db.execute('INSERT INTO done17 VALUES(?,?,?,?,?,?)',
                    (proof,name,row['fp'],pin,digest(job['body'].encode()),trust.now()))
                db.execute('DELETE FROM roll17 WHERE id=?',(name,))
                db.execute('DELETE FROM renewal WHERE id=?',(name,))
            db.execute("""UPDATE identity SET status='active',csr=?,kh=?,proof=?,cert=?,fp=?,serial=?,expires=?
                          WHERE id=?""",(csr,kh,proof,crt,pin,serial,end,name))
            self.live(db,name,'client')
            event(db,'issuer17','rotated' if job['prior'] else 'issued',name)

    def cycle(self,issue):
        with self.tx() as db:
            names=[r[0] for r in db.execute("""SELECT id FROM roll17 UNION
                SELECT id FROM identity JOIN fg_device USING(id) WHERE status='approved'""")]
        total=0
        for name in names:
            try:
                with self.tx() as db:
                    job=self.job(db,name)
                cert=issue(job)
                if cert:
                    self.complete(job,cert)
                    total+=1
            except Exception as exc:
                print('D17 deferred',type(exc).__name__,flush=True)
        return total


class Gateway(gateway.Gateway):
    prefix='/central/d17/'
    ops=gateway.Gateway.ops+('version','rotate','due')

    def __init__(self,c,site,release,deliver=gateway.mail):
        super().__init__(c,deliver)
        self.site=site
        self.release=release

    def __call__(self,env,start):
        if not env.get('PATH_INFO','').startswith(self.prefix):
            start('404 Not Found',[('Content-Length','0')])
            return [b'']
        return super().__call__(env,start)

    def native(self,op,raw,session):
        if op=='version':
            with self.c.tx() as db:
                current(db)
            return self.release.encode()
        if op=='due':
            return self.c.due(session,raw)
        if op=='rotate':
            return self.c.rotate(session,raw)
        return super().native(op,raw,session)
