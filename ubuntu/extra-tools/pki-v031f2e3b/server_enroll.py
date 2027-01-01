#!/usr/bin/env python3
"""Offline, disposable server enrollment LAB. Not a production issuer."""
import argparse, hashlib, ipaddress, os, re, secrets, sqlite3, subprocess, sys, tempfile
from pathlib import Path
os.umask(0o077)

def ssl(*args, data=None):
    p = subprocess.run(['openssl', *map(str,args)], input=data, capture_output=True, timeout=20, env={**os.environ, "LC_ALL":"C"})
    if p.returncode: raise ValueError('OpenSSL rejected operation: '+p.stderr.decode(errors='replace')[:400])
    return p.stdout, p.stderr

def digest(b): return hashlib.sha256(b).hexdigest()
def sid(s):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,47}', s): raise ValueError('invalid server ID')
    return s

def endpoint(ip, game, auth):
    a=ipaddress.IPv4Address(ip)
    if a.is_unspecified or a.is_multicast or str(a)=='255.255.255.255': raise ValueError('invalid server IPv4')
    if not all(1<=p<=65535 for p in (game,auth)): raise ValueError('invalid port')
    return str(a),game,auth

def key(path): ssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',path)
def write_new(path,data):
    with Path(path).open('xb') as f: f.write(data)

def init(root):
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    # Root key exists only in temporary directory during initialization.
    with tempfile.TemporaryDirectory(dir=root) as td:
        t=Path(td); key(t/'root.key')
        ssl('req','-new','-x509','-key',t/'root.key','-days','3650','-sha256','-subj','/CN=FG disposable LAB root','-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash','-out',root/'root.crt')
        key(root/'server-ca.key')
        ssl('req','-new','-key',root/'server-ca.key','-subj','/CN=FG disposable LAB server issuer','-out',t/'issuer.csr')
        (t/'ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        ssl('x509','-req','-in',t/'issuer.csr','-CA',root/'root.crt','-CAkey',t/'root.key','-set_serial','0x'+secrets.token_hex(16),'-days','365','-sha256','-extfile',t/'ext','-out',root/'server-ca.crt')
    with sqlite3.connect(root/'registry.db') as db:
        db.execute('''CREATE TABLE requests(id TEXT PRIMARY KEY, ip TEXT NOT NULL, game INTEGER NOT NULL, auth INTEGER NOT NULL, csr BLOB NOT NULL, csr_hash TEXT NOT NULL UNIQUE, key_hash TEXT NOT NULL UNIQUE, approval_hash TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('PENDING','APPROVED','ISSUED')), cert BLOB, serial TEXT UNIQUE, UNIQUE(ip,game), UNIQUE(ip,auth))''')
    print('DISPOSABLE LAB ISSUER READY')

def request(out, name):
    sid(name); out.mkdir(mode=0o700,parents=False,exist_ok=False)
    key(out/'server.key')
    ssl('req','-new','-key',out/'server.key','-subj','/CN='+name,'-out',out/'server.csr')
    print('CSR READY; share server.csr only')

def parse_csr(path):
    with Path(path).open('rb') as f: b=f.read(65537)
    if len(b)>65536 or not re.fullmatch(rb'-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\r?\n?',b): raise ValueError('invalid CSR envelope')
    der,_=ssl('req','-outform','DER',data=b)
    out,err=ssl('req','-verify','-noout',data=b)
    if b'self-signature verify OK' not in out+err: raise ValueError('CSR signature invalid')
    pub,_=ssl('req','-pubkey','-noout',data=b)
    desc,_=ssl('pkey','-pubin','-text','-noout',data=pub)
    if b'ASN1 OID: prime256v1' not in desc or b'Public-Key: (256 bit)' not in desc: raise ValueError('only named EC P-256 keys accepted')
    ssl('pkey','-pubin','-pubcheck','-noout',data=pub)
    spki,_=ssl('pkey','-pubin','-outform','DER',data=pub)
    pem,_=ssl('req','-inform','DER','-outform','PEM',data=der)
    return pem,digest(der),digest(spki)

def dbopen(root):
    db=sqlite3.connect((root/'registry.db').resolve().as_uri()+'?mode=rw',uri=True,timeout=10)
    db.row_factory=sqlite3.Row; return db

def approval_digest(name,ip,game,auth,ch,kh):
    return digest(f'FG-LAB-v1\n{name}\n{ip}\n{game}\n{auth}\n{ch}\n{kh}\n'.encode())

def submit(root,name,ip,game,auth,path):
    sid(name); ip,game,auth=endpoint(ip,game,auth)
    pem,ch,kh=parse_csr(path)
    approval=approval_digest(name,ip,game,auth,ch,kh)
    with dbopen(root) as db:
        db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL)',(name,ip,game,auth,pem,ch,kh,approval,'PENDING'))
    print('PENDING', name, ip, game, auth, 'approval='+approval)
    return approval

def approve(root,name,approval):
    with dbopen(root) as db:
        db.execute('BEGIN IMMEDIATE')
        n=db.execute("UPDATE requests SET state='APPROVED' WHERE id=? AND approval_hash=? AND state='PENDING'",(name,approval)).rowcount
        if n!=1: raise ValueError('approval mismatch or invalid state')
    print('APPROVED',name)

def issue(root,name):
    with dbopen(root) as db:
        db.execute('BEGIN IMMEDIATE')
        r=db.execute('SELECT * FROM requests WHERE id=? AND state=?',(name,'APPROVED')).fetchone()
        if r is None: raise ValueError('request not approved or already issued')
        with tempfile.TemporaryDirectory(dir=root) as td:
            t=Path(td); (t/'req').write_bytes(r['csr'])
            pem,ch,kh=parse_csr(t/'req')
            if (ch,kh)!=(r['csr_hash'],r['key_hash']): raise ValueError('CSR changed')
            ip,game,auth=endpoint(r['ip'],r['game'],r['auth'])
            if approval_digest(name,ip,game,auth,ch,kh)!=r['approval_hash']: raise ValueError('approved metadata changed')
            (t/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=IP:'+r['ip']+'\n')
            serial=secrets.token_hex(16)
            ssl('x509','-req','-in',t/'req','-subj','/CN='+sid(name),'-copy_extensions','none','-CA',root/'server-ca.crt','-CAkey',root/'server-ca.key','-set_serial','0x'+serial,'-days','30','-sha256','-extfile',t/'ext','-out',t/'cert')
            ssl('verify','-x509_strict','-partial_chain','-trusted',root/'server-ca.crt','-purpose','sslserver','-verify_ip',r['ip'],t/'cert')
            pub,_=ssl('x509','-in',t/'cert','-pubkey','-noout'); spki,_=ssl('pkey','-pubin','-outform','DER',data=pub)
            if digest(spki)!=kh: raise ValueError('issued key mismatch')
            db.execute("UPDATE requests SET state='ISSUED',cert=?,serial=? WHERE id=?",((t/'cert').read_bytes(),serial,name))
    print('ISSUED',name)

def export(root,name,out):
    with dbopen(root) as db:
        r=db.execute("SELECT cert FROM requests WHERE id=? AND state='ISSUED'",(name,)).fetchone()
        if r is None: raise ValueError('no issued certificate')
        write_new(out,r['cert'])
    print('PUBLIC CERTIFICATE EXPORTED')

def status(root):
    with dbopen(root) as db:
        for r in db.execute('SELECT id,ip,game,auth,state,approval_hash FROM requests ORDER BY id'): print(*r)

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd,fields in {'init':[('root',Path)],'request':[('out',Path),('name',str)],'submit':[('root',Path),('name',str),('ip',str),('game',int),('auth',int),('path',Path)],'approve':[('root',Path),('name',str),('approval',str)],'issue':[('root',Path),('name',str)],'export':[('root',Path),('name',str),('out',Path)],'status':[('root',Path)]}.items():
        s=sub.add_parser(cmd)
        for field,typ in fields:s.add_argument(field,type=typ)
    a=vars(p.parse_args()); cmd=a.pop('cmd')
    try: globals()[cmd](**a)
    except (ValueError,OSError,sqlite3.Error,subprocess.TimeoutExpired) as e: print('REFUSED:',e,file=sys.stderr); return 1
    return 0
if __name__=='__main__': sys.exit(main())
