#!/usr/bin/env python3
"""Disposable offline Client Enrollment LAB. Not a production issuer."""
import argparse, os, re, secrets, sqlite3, subprocess, sys, tempfile
from pathlib import Path
from server_enroll import ssl, key, digest, parse_csr, write_new, dbopen
os.umask(0o077)


def cid(name):
    if not re.fullmatch(r'client-[0-9a-f]{32}', name):
        raise ValueError('invalid installation ID')
    return name


def init(root):
    root.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=root) as td:
        t=Path(td); key(t/'root.key')
        ssl('req','-new','-x509','-key',t/'root.key','-days','3650','-sha256','-subj','/CN=FG disposable enrollment root','-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash','-out',root/'root.crt')
        for role, eku in [('client','clientAuth'),('server','serverAuth')]:
            d=root/role; d.mkdir(mode=0o700)
            key(d/f'{role}-ca.key')
            ssl('req','-new','-key',d/f'{role}-ca.key','-subj',f'/CN=FG disposable {role} issuer','-out',t/'issuer.csr')
            (t/'ext').write_text(f'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage={eku}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            ssl('x509','-req','-in',t/'issuer.csr','-CA',root/'root.crt','-CAkey',t/'root.key','-set_serial','0x'+secrets.token_hex(16),'-days','365','-sha256','-extfile',t/'ext','-out',d/f'{role}-ca.crt')
    with sqlite3.connect(root/'client'/'registry.db') as db:
        db.execute('''CREATE TABLE requests(id TEXT PRIMARY KEY, csr BLOB NOT NULL, csr_hash TEXT NOT NULL UNIQUE, key_hash TEXT NOT NULL UNIQUE, approval_hash TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('PENDING','APPROVED','ISSUED')), cert BLOB, serial TEXT UNIQUE)''')
    with sqlite3.connect(root/'server'/'registry.db') as db:
        db.execute('''CREATE TABLE requests(id TEXT PRIMARY KEY, ip TEXT NOT NULL, game INTEGER NOT NULL, auth INTEGER NOT NULL, csr BLOB NOT NULL, csr_hash TEXT NOT NULL UNIQUE, key_hash TEXT NOT NULL UNIQUE, approval_hash TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('PENDING','APPROVED','ISSUED')), cert BLOB, serial TEXT UNIQUE, UNIQUE(ip,game), UNIQUE(ip,auth))''')
    print('DISPOSABLE DUAL ISSUER LAB READY')


def request(out):
    out.mkdir(mode=0o700, exist_ok=False)
    name='client-'+secrets.token_hex(16)
    key(out/'client.key')
    ssl('req','-new','-key',out/'client.key','-subj','/CN='+name,'-out',out/'client.csr')
    write_new(out/'installation-id.txt',(name+'\n').encode())
    print('CSR READY',name,'; share ID and client.csr only')
    return name


def approval_digest(name,ch,kh):
    return digest(f'FG-CLIENT-LAB-v1\n{name}\n{ch}\n{kh}\n'.encode())


def lifecycle_enabled(db):
    expected = {'life', 'renew', 'crl_state'}
    found = {
        r[0] for r in db.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name IN "
            "('life','renew','crl_state')"
        )
    }
    if found and found != expected:
        raise ValueError('incomplete lifecycle schema')
    return bool(found)


def check_managed_key(db, kh):
    if db.execute(
        'SELECT 1 FROM life WHERE key_hash=?', (kh,)
    ).fetchone():
        raise ValueError('historical lifecycle key reuse')

    if db.execute(
        'SELECT 1 FROM renew WHERE key_hash=?', (kh,)
    ).fetchone():
        raise ValueError('key reserved by renewal')


def submit(root,name,path):
    cid(name); pem,ch,kh=parse_csr(path)
    approval=approval_digest(name,ch,kh)
    with dbopen(root) as db:
        db.execute('BEGIN IMMEDIATE')
        if lifecycle_enabled(db):
            check_managed_key(db, kh)
        db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,NULL,NULL)',(name,pem,ch,kh,approval,'PENDING'))
    print('PENDING',name,'approval='+approval)
    return approval


def approve(root,name,approval):
    cid(name)
    with dbopen(root) as db:
        db.execute('BEGIN IMMEDIATE')
        n=db.execute("UPDATE requests SET state='APPROVED' WHERE id=? AND approval_hash=? AND state='PENDING'",(name,approval)).rowcount
        if n!=1: raise ValueError('approval mismatch or invalid state')
    print('APPROVED',name)


def issue(root,name):
    cid(name)
    with dbopen(root) as db:
        db.execute('BEGIN IMMEDIATE')
        r=db.execute("SELECT * FROM requests WHERE id=? AND state='APPROVED'",(name,)).fetchone()
        if r is None: raise ValueError('request not approved or already issued')
        with tempfile.TemporaryDirectory(dir=root) as td:
            t=Path(td); (t/'req').write_bytes(r['csr'])
            _,ch,kh=parse_csr(t/'req')
            if (ch,kh)!=(r['csr_hash'],r['key_hash']) or approval_digest(name,ch,kh)!=r['approval_hash']:
                raise ValueError('approved request changed')
            (t/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=URI:urn:fronchguard:installation:'+name+'\n')
            managed = lifecycle_enabled(db)

            if managed:
                check_managed_key(db, kh)

                if db.execute(
                    'SELECT 1 FROM life WHERE id=?', (name,)
                ).fetchone():
                    raise ValueError('installation already managed')

            serial=secrets.token_hex(16)
            ssl('x509','-req','-in',t/'req','-subj','/CN='+name,'-copy_extensions','none','-CA',root/'client-ca.crt','-CAkey',root/'client-ca.key','-set_serial','0x'+serial,'-days','30','-sha256','-extfile',t/'ext','-out',t/'cert')
            ssl('verify','-x509_strict','-partial_chain','-trusted',root/'client-ca.crt','-purpose','sslclient',t/'cert')
            pub,_=ssl('x509','-in',t/'cert','-pubkey','-noout'); spki,_=ssl('pkey','-pubin','-outform','DER',data=pub)
            if digest(spki)!=kh: raise ValueError('issued key mismatch')
            cert = (t/'cert').read_bytes()

            if managed:
                db.execute(
                    'INSERT INTO life VALUES(?,?,?,?,?,NULL)',
                    (
                        name,
                        1,
                        format(int(serial,16),'X'),
                        kh,
                        cert
                    )
                )

            db.execute(
                "UPDATE requests SET state='ISSUED',"
                "cert=?,serial=? WHERE id=?",
                (cert, serial, name)
            )
    print('ISSUED',name)


def export(root,name,out):
    cid(name)
    with dbopen(root) as db:
        r=db.execute("SELECT cert FROM requests WHERE id=? AND state='ISSUED'",(name,)).fetchone()
        if r is None: raise ValueError('no issued certificate')
        write_new(out,r['cert'])
    print('PUBLIC CLIENT CERTIFICATE EXPORTED')


def install(out,cert,trust):
    # Trust file must be independently authenticated by the operator. No TOFU.
    name=cid((out/'installation-id.txt').read_text().strip())
    with tempfile.TemporaryDirectory(dir=out) as td:
        t=Path(td)/'candidate.crt'
        with cert.open('rb') as f: b=f.read(65537)
        if len(b)>65536 or not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?',b): raise ValueError('invalid certificate envelope')
        t.write_bytes(b)
        ssl('verify','-x509_strict','-partial_chain','-trusted',trust,'-purpose','sslclient',t)
        subject,_=ssl('x509','-in',t,'-noout','-subject','-nameopt','RFC2253')
        if subject.decode().strip()!='subject=CN='+name: raise ValueError('installation identity mismatch')
        san,_=ssl('x509','-in',t,'-noout','-ext','subjectAltName')
        if san.decode().splitlines()[1].strip()!='URI:urn:fronchguard:installation:'+name: raise ValueError('installation SAN mismatch')
        cp,_=ssl('x509','-in',t,'-pubkey','-noout'); kp,_=ssl('pkey','-in',out/'client.key','-pubout')
        if cp!=kp: raise ValueError('certificate does not match local key')
        write_new(out/'client.crt',b)
    print('CLIENT CERTIFICATE INSTALLED IN LAB DIRECTORY')


def status(root):
    with dbopen(root) as db:
        for r in db.execute('SELECT id,state,approval_hash FROM requests ORDER BY id'): print(*r)


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd,fields in {'init':[('root',Path)],'request':[('out',Path)],'submit':[('root',Path),('name',str),('path',Path)],'approve':[('root',Path),('name',str),('approval',str)],'issue':[('root',Path),('name',str)],'export':[('root',Path),('name',str),('out',Path)],'install':[('out',Path),('cert',Path),('trust',Path)],'status':[('root',Path)]}.items():
        s=sub.add_parser(cmd)
        for field,typ in fields: s.add_argument(field,type=typ)
    a=vars(p.parse_args()); cmd=a.pop('cmd')
    try: globals()[cmd](**a)
    except (ValueError,OSError,sqlite3.Error,subprocess.TimeoutExpired,IndexError) as e:
        print('REFUSED:',e,file=sys.stderr); return 1
    return 0
if __name__=='__main__': sys.exit(main())
