"""Disposable offline CRL consumer. Trusted local filesystem, clock and pinned issuer required."""
import datetime as dt
import re, sqlite3, tempfile, time
from pathlib import Path
from contextlib import contextmanager, closing
import server_enroll as s

LIMIT=4*1024*1024

def read_limited(p, limit=LIMIT):
    with Path(p).open('rb') as f: b=f.read(limit+1)
    if not b or len(b)>limit: raise ValueError('invalid input size')
    return b

def epoch(text):
    return int(dt.datetime.strptime(text,'%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc).timestamp())

class Store:
    def __init__(self, path, ca, role):
        if role not in ('server','client'): raise ValueError('invalid role')
        self.path=Path(path).resolve(); self.role=role
        self.ca=read_limited(ca,65536)
        if not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?',self.ca): raise ValueError('expected single pinned issuer certificate')
        der,_=s.ssl('x509','-outform','DER',data=self.ca)
        self.pin=s.digest(der)
    def initialize(self, minimum):
        if not 1<=minimum<=2**63-1: raise ValueError('invalid checkpoint')
        # Explicit provisioning only; never recreate a missing state on use.
        with self.path.open('xb'): pass
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), role TEXT, pin TEXT, minimum INTEGER, number INTEGER, digest TEXT, pem BLOB, last INTEGER, next INTEGER, clock INTEGER)')
            db.execute('INSERT INTO state VALUES(1,?,?,?,NULL,NULL,NULL,NULL,NULL,0)',(self.role,self.pin,minimum))
    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=10)) as db, db:
            db.row_factory=sqlite3.Row; db.execute('BEGIN IMMEDIATE')
            r=db.execute('SELECT * FROM state WHERE id=1').fetchone()
            if r is None or (r['role'],r['pin'])!=(self.role,self.pin): raise ValueError('trust state mismatch')
            yield db,r
    def inspect(self,b):
        if len(b)>LIMIT or not re.fullmatch(rb'-----BEGIN X509 CRL-----\r?\n[A-Za-z0-9+/=\r\n]+-----END X509 CRL-----\r?\n?',b): raise ValueError('invalid CRL envelope')
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); (p/'ca').write_bytes(self.ca); (p/'crl').write_bytes(b)
            out,err=s.ssl('crl','-in',p/'crl','-verify','-CAfile',p/'ca','-noout')
            if (out+err).strip()!=b'verify OK': raise ValueError('CRL signature invalid')
            out,_=s.ssl('crl','-in',p/'crl','-noout','-crlnumber','-lastupdate','-nextupdate')
            fields=dict(line.split('=',1) for line in out.decode().splitlines())
            n=int(fields['crlNumber'],16); last=epoch(fields['lastUpdate']); end=epoch(fields['nextUpdate'])
            if not 1<=n<=2**63-1 or not 0<end-last<=86400: raise ValueError('invalid CRL number or lifetime')
            der,_=s.ssl('crl','-in',p/'crl','-outform','DER')
            pem,_=s.ssl('crl','-inform','DER','-outform','PEM',data=der)
            return n,s.digest(der),pem,last,end
    @staticmethod
    def clock(r, now):
        if now<r['clock']: raise ValueError('clock rollback')
    @staticmethod
    def valid(last,end,now):
        if not last<=now<end: raise ValueError('CRL not current')
    def accept(self,path,now=None):
        now=int(time.time()) if now is None else now
        n,d,pem,last,end=self.inspect(read_limited(path))
        with self.tx() as (db,r):
            self.clock(r,now); self.valid(last,end,now)
            if n<r['minimum'] or (r['number'] is not None and n<r['number']): raise ValueError('CRL rollback')
            if n==r['number'] and d!=r['digest']: raise ValueError('CRL number conflict')
            if r['last'] is not None and last<r['last']: raise ValueError('CRL timestamp rollback')
            db.execute('UPDATE state SET number=?,digest=?,pem=?,last=?,next=?,clock=? WHERE id=1',(n,d,pem,last,end,now))
        return n
    def current(self,now=None):
        now=int(time.time()) if now is None else now
        with self.tx() as (db,r):
            self.clock(r,now)
            if r['pem'] is None: raise ValueError('no CRL')
            n,d,pem,last,end=self.inspect(r['pem'])
            if (n,d,last,end)!=(r['number'],r['digest'],r['last'],r['next']) or n<r['minimum']: raise ValueError('CRL state inconsistent')
            # Persist observed time even on expiry, so a later clock rollback cannot revive it.
            db.execute('UPDATE state SET clock=? WHERE id=1',(now,))
        self.valid(last,end,now)
        return pem
    def verify_peer(self, cert_pem, ip=None, now=None):
        now=int(time.time()) if now is None else now
        if self.role=='server' and not ip: raise ValueError('server IP required')
        if self.role=='client' and ip is not None: raise ValueError('unexpected IP')
        pem=self.current(now)
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); (p/'ca').write_bytes(self.ca); (p/'crl').write_bytes(pem); (p/'peer').write_bytes(cert_pem)
            args=['-verify_ip',ip] if ip else []
            s.ssl('verify','-x509_strict','-partial_chain','-trusted',p/'ca','-CRLfile',p/'crl','-crl_check','-purpose','ssl'+self.role,'-attime',str(now),*args,p/'peer')
        return True
