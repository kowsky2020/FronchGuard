"""Offline disposable lifecycle LAB. Trusted operator only; no network service."""
import datetime as dt
import secrets, sqlite3, tempfile, re
from pathlib import Path
import server_enroll as s
import client_enroll as c


def now(): return dt.datetime.now(dt.timezone.utc)
def timestamp(t): return t.strftime('%y%m%d%H%M%SZ')
def serial(cert):
    out,_=s.ssl('x509','-in',cert,'-noout','-serial')
    return format(int(out.decode().strip().split('=')[1],16),'X')
def cert_key(cert):
    pub,_=s.ssl('x509','-in',cert,'-pubkey','-noout')
    der,_=s.ssl('pkey','-pubin','-outform','DER',data=pub)
    return s.digest(der)

class Lifecycle:
    def __init__(self, root, role):
        if role not in ('server','client'): raise ValueError('invalid role')
        self.root=Path(root).resolve(); self.role=role
        self.ca=self.root/(role+'-ca.crt'); self.key=self.root/(role+'-ca.key')
    def db(self): return s.dbopen(self.root)
    def initialize(self):
        # One-time import from frozen enrollment registry; do not use old issuer afterward.
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE life(id TEXT, generation INTEGER, serial TEXT UNIQUE, key_hash TEXT UNIQUE, cert BLOB NOT NULL, revoked TEXT, PRIMARY KEY(id,generation))')
            db.execute('CREATE TABLE renew(id TEXT PRIMARY KEY, generation INTEGER, csr BLOB, csr_hash TEXT, key_hash TEXT UNIQUE, approval TEXT, state TEXT)')
            db.execute('CREATE TABLE crl_state(number INTEGER NOT NULL)')
            db.execute('INSERT INTO crl_state VALUES(0)')
            for r in db.execute("SELECT * FROM requests WHERE state='ISSUED'").fetchall():
                with tempfile.TemporaryDirectory(dir=self.root) as td:
                    p=Path(td)/'cert'; p.write_bytes(r['cert']); n=serial(p)
                    if int(n,16)!=int(r['serial'],16) or cert_key(p)!=r['key_hash']: raise ValueError('import mismatch')
                    db.execute('INSERT INTO life VALUES(?,?,?,?,?,NULL)',(r['id'],1,n,r['key_hash'],r['cert']))
    def current(self,db,name):
        r=db.execute('SELECT * FROM life WHERE id=? ORDER BY generation DESC LIMIT 1',(name,)).fetchone()
        if r is None or r['revoked'] is not None: raise ValueError('no active credential')
        return r
    def digest(self,name,r,meta,ch,kh):
        endpoint='' if self.role=='client' else f"{meta['ip']}:{meta['game']}:{meta['auth']}"
        return s.digest(f"FG-RENEW-LAB-v1\n{self.role}\n{name}\n{r['generation']}\n{r['serial']}\n{endpoint}\n{ch}\n{kh}\n".encode())
    def submit(self,name,csr):
        pem,ch,kh=s.parse_csr(csr)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE'); r=self.current(db,name)
            meta=db.execute('SELECT * FROM requests WHERE id=?',(name,)).fetchone()
            if db.execute('SELECT 1 FROM life WHERE key_hash=?',(kh,)).fetchone() or db.execute('SELECT 1 FROM requests WHERE key_hash=?',(kh,)).fetchone(): raise ValueError('historical key reuse')
            h=self.digest(name,r,meta,ch,kh)
            db.execute('INSERT INTO renew VALUES(?,?,?,?,?,?,?)',(name,r['generation'],pem,ch,kh,h,'PENDING'))
        return h
    def approve(self,name,h):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE'); r=self.current(db,name)
            if db.execute("UPDATE renew SET state='APPROVED' WHERE id=? AND generation=? AND approval=? AND state='PENDING'",(name,r['generation'],h)).rowcount!=1: raise ValueError('approval mismatch')
    def issue(self,name):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE'); r=self.current(db,name)
            q=db.execute("SELECT * FROM renew WHERE id=? AND generation=? AND state='APPROVED'",(name,r['generation'])).fetchone()
            if q is None: raise ValueError('not approved')
            meta=db.execute('SELECT * FROM requests WHERE id=?',(name,)).fetchone()
            with tempfile.TemporaryDirectory(dir=self.root) as td:
                t=Path(td); req=t/'req'; req.write_bytes(q['csr']); _,ch,kh=s.parse_csr(req)
                if (ch,kh)!=(q['csr_hash'],q['key_hash']) or q['approval']!=self.digest(name,r,meta,ch,kh): raise ValueError('approved request changed')
                if db.execute('SELECT 1 FROM life WHERE key_hash=?',(kh,)).fetchone() or db.execute('SELECT 1 FROM requests WHERE key_hash=?',(kh,)).fetchone(): raise ValueError('historical key reuse')
                if self.role=='server':
                    s.sid(name); ip,_,_=s.endpoint(meta['ip'],meta['game'],meta['auth']); san='IP:'+ip; eku='serverAuth'; purpose='sslserver'; extra=['-verify_ip',ip]
                else:
                    c.cid(name); san='URI:urn:fronchguard:installation:'+name; eku='clientAuth'; purpose='sslclient'; extra=[]
                (t/'ext').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName={san}\n')
                cert=t/'cert'; s.ssl('x509','-req','-in',req,'-subj','/CN='+name,'-copy_extensions','none','-CA',self.ca,'-CAkey',self.key,'-set_serial','0x'+secrets.token_hex(16),'-days','30','-sha256','-extfile',t/'ext','-out',cert)
                s.ssl('verify','-x509_strict','-partial_chain','-trusted',self.ca,'-purpose',purpose,*extra,cert)
                if cert_key(cert)!=kh: raise ValueError('issued key mismatch')
                b=cert.read_bytes(); n=serial(cert)
                db.execute('INSERT INTO life VALUES(?,?,?,?,?,NULL)',(name,r['generation']+1,n,kh,b))
                db.execute('UPDATE life SET revoked=? WHERE id=? AND generation=?',(timestamp(now()),name,r['generation']))
                db.execute('DELETE FROM renew WHERE id=?',(name,))
        return b
    def revoke(self,name):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE'); r=self.current(db,name)
            db.execute('UPDATE life SET revoked=? WHERE id=? AND generation=?',(timestamp(now()),name,r['generation']))
            db.execute('DELETE FROM renew WHERE id=?',(name,))
    def publish(self,out):
        # Immutable versioned output; publish/distribution itself is not atomic with revocation.
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            n=db.execute('SELECT number FROM crl_state').fetchone()[0]+1
            with tempfile.TemporaryDirectory(dir=self.root) as td:
                t=Path(td); rows=[]
                for r in db.execute('SELECT * FROM life WHERE revoked IS NOT NULL'):
                    p=t/'cert'; p.write_bytes(r['cert']); date,_=s.ssl('x509','-in',p,'-noout','-enddate'); expiry=dt.datetime.strptime(date.decode().strip().split('=',1)[1],'%b %d %H:%M:%S %Y GMT')
                    sn=r['serial']; sn=('0'+sn) if len(sn)%2 else sn
                    rows.append(f"R\t{timestamp(expiry)}\t{r['revoked']}\t{sn}\tunknown\t/CN={r['id']}\n")
                (t/'index').write_text(''.join(rows)); (t/'number').write_text(format(n,'X').zfill((len(format(n,'X'))+1)//2*2)+'\n')
                # Relative filenames avoid config injection through absolute paths.
                import subprocess
                (t/'ca.crt').write_bytes(self.ca.read_bytes()); (t/'ca.key').write_bytes(self.key.read_bytes())
                (t/'config').write_text('[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\ncertificate=ca.crt\nprivate_key=ca.key\ncrlnumber=number\ndefault_md=sha256\ndefault_crl_hours=24\n')
                p=subprocess.run(['openssl','ca','-config','config','-gencrl','-out','crl.pem','-batch'],cwd=t,capture_output=True,timeout=20)
                if p.returncode: raise ValueError(p.stderr.decode())
                s.ssl('crl','-in',t/'crl.pem','-verify','-CAfile',self.ca,'-noout')
                # Commit counter before publishing: failed output consumes a number, never reuses it.
                b=(t/'crl.pem').read_bytes(); db.execute('UPDATE crl_state SET number=?',(n,))
        s.write_new(out,b)
        return n
