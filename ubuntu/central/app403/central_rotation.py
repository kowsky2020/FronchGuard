"""D12 server lifecycle. No signing in audit, rehearsal, or verification."""
from pathlib import Path
import contextlib
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from central import trust,require
from d9 import digest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

HOME=Path.home()
TOOLS=HOME/'fronchguard-experiments/v031f2e3c-pki-lab'
BASE=HOME/'fg-dynamic-v031f2e3b'
CA=BASE/'authority/server'
LAB=HOME/'fronchguard-dynamic-lab'
LIVE=LAB/'cstrike/addons/fronchguard/pki'
NEXT=HOME/'fg-renew-d12'
PUBLIC=ROOT/'public'
NAME='server-dynamic'
ADDR=['192.0.2.10',49946,27031]
PINS={'server_enroll':'2848ed19fdeeb63145003cfd5ae213b4da7df92b6a4db3a08782e4c3a03f032a',
      'client_enroll':'b8a7956e94e68dd7278eb5c957010c2b60ba4f6d9e13b41768f456963cd7591f',
      'lifecycle':'7114a4adbf52772f078f265401a1bcf591b5e503da1164a581dedb9c7d4f9499'}

def lifecycle(root):
    for name,h in PINS.items():
        require(digest(trust.read(TOOLS/(name+'.py')))==h)
    sys.path.insert(0,str(TOOLS))
    import lifecycle as api
    return api.Lifecycle(root,'server')

def registry(root):
    db=sqlite3.connect((root/'registry.db').as_uri()+'?mode=ro',uri=True)
    db.row_factory=sqlite3.Row
    return contextlib.closing(db)

def fresh(role):
    data=trust.fetch(PUBLIC,role)
    n,start,end,_,_=trust.envelope(PUBLIC,role,data)
    prev=trust.read(PUBLIC/(role+'.bundle'),4194437)
    floor,a,b,_,_=trust.envelope(PUBLIC,role,prev)
    require(start<=trust.now()<end and (prev==data or n>floor and start>=a and end>=b))
    return data

def plan(root,csr,active):
    service=lifecycle(root)
    bundle=fresh('server')
    data=trust.read(csr,4096)
    ident,_,kh=trust.request('server',data,ADDR)
    require(ident==NAME)
    ch=digest(x509.load_pem_x509_csr(data).public_bytes(serialization.Encoding.DER))
    with registry(root) as db:
        meta=db.execute('SELECT * FROM requests WHERE id=?',(NAME,)).fetchone()
        require(meta and meta['state']=='ISSUED' and [meta[k] for k in ('ip','game','auth')]==ADDR)
        current=service.current(db,NAME)
        require(active==current['cert'] and kh!=current['key_hash'])
        serial,fp,expires=trust.certificate(PUBLIC,dict(id=NAME,role='server',ip=ADDR[0],
                                kh=current['key_hash']),active,bundle)
        require(int(serial,16)==int(current['serial'],16))
        require(not db.execute('SELECT 1 FROM life WHERE key_hash=? UNION SELECT 1 FROM requests WHERE key_hash=?',
                               (kh,kh)).fetchone())
        proof=service.digest(NAME,current,meta,ch,kh)
        prior=db.execute('SELECT * FROM renew WHERE id=?',(NAME,)).fetchone()
        if prior:
            require(prior['approval']==proof and prior['generation']==current['generation']
                    and prior['key_hash']==kh and prior['csr_hash']==ch)
        return proof,current['generation'],kh,fp,expires

def empty():
    def run(*args):
        return subprocess.check_output(args,timeout=8,text=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        report=Path(tmp)/'status'
        run('screen','-S','fg-d3-lab','-p','0','-X','stuff','status\n')
        time.sleep(1)
        run('screen','-S','fg-d3-lab','-p','0','-X','hardcopy',str(report))
        rows=re.findall(rb'(?m)^players\s*:\s*(\d+) active',report.read_bytes())
        require(rows and int(rows[-1])==0)
    require(not run('ss','-tnH','state','established','( sport = :27031 )').strip())
    run('systemctl','is-active','fronchguard-lab04','fronchguard-d6','fronchguard-trust-delivery')
    run('/usr/bin/python3','-IB','/usr/local/lib/fronchguard-d6/lab04_preflight.py',str(LAB))
    print('HLDS empty, Auth empty, LAB04 matched')

def prepare(root,csr,proof):
    service=lifecycle(root)
    with registry(root) as db:
        pending=db.execute('SELECT state,approval FROM renew WHERE id=?',(NAME,)).fetchone()
    if pending is None:
        require(service.submit(NAME,csr)==proof)
    else:
        require(pending['approval']==proof)
    if pending is None or pending['state']=='PENDING':
        service.approve(NAME,proof)
    return service

def rehearse():
    csr=NEXT/'server.csr'
    active=trust.read(LIVE/'server.crt')
    proof,gen,kh,fp,expires=plan(CA,csr,active)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        tmp=Path(tmp)
        with registry(CA) as db,contextlib.closing(sqlite3.connect(tmp/'registry.db')) as copy:
            db.backup(copy)
        require(plan(tmp,csr,active)[0]==proof)
        prepare(tmp,csr,proof)
        prepare(tmp,csr,proof)
        with registry(tmp) as db:
            require(db.execute('SELECT state FROM renew WHERE id=?',(NAME,)).fetchone()[0]=='APPROVED')
            require(db.execute('SELECT count(*) FROM life WHERE revoked IS NULL').fetchone()[0]==1)
        for bad in [lambda:prepare(tmp,csr,'0'*64),lambda:plan(tmp,ROOT/'fixtures/server.csr',active),
                    lambda:plan(tmp,csr,b'invalid')]:
            try: bad()
            except ValueError: continue
            raise RuntimeError('negative test failed')
        with sqlite3.connect(tmp/'registry.db') as db:
            db.execute('UPDATE requests SET game=game+1')
        try: plan(tmp,csr,active)
        except ValueError: pass
        else: raise RuntimeError('endpoint changed')
    empty()
    print('D12 REHEARSAL OK',gen,fp,expires,proof)
    return proof

def export():
    ident,_,kh=trust.request('server',trust.read(NEXT/'server.csr'),ADDR)
    require(ident==NAME)
    with registry(CA) as db:
        current=lifecycle(CA).current(db,NAME)
        require(current['generation']>1 and kh==current['key_hash'])
        old=db.execute('SELECT * FROM life WHERE id=? AND generation=?',(NAME,current['generation']-1)).fetchone()
        require(old['revoked'] and old['serial']!=current['serial'])
        cert=current['cert']
        serial,fp,end=trust.certificate(PUBLIC,dict(id=NAME,role='server',ip=ADDR[0],kh=kh),cert,fresh('server'))
        require(int(serial,16)==int(current['serial'],16) and end>x509.load_pem_x509_certificate(old['cert']).not_valid_after_utc.timestamp())
        dest=NEXT/'server.crt'
        if not dest.exists():
            with dest.open('xb') as out:
                out.write(cert)
                out.flush()
                os.fsync(out.fileno())
        require(trust.read(dest)==cert)
        print('D12 ISSUED',current['generation'],fp,end)

def operator(proof):
    # Only the CA owner may invoke this mode in a separate interactive terminal.
    require(sys.stdin.isatty() and sys.stdout.isatty() and os.getuid()!=0)
    require(rehearse()==proof)
    require(input('Confirmar rotacion y revocacion anterior escribiendo server-dynamic: ')==NAME)
    empty()
    require(plan(CA,NEXT/'server.csr',trust.read(LIVE/'server.crt'))[0]==proof)
    service=prepare(CA,NEXT/'server.csr',proof)
    service.issue(NAME)
    export()

if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['check-empty']: empty()
    elif sys.argv[1:]==['rehearse']: rehearse()
    elif sys.argv[1:]==['export']: export()
    elif len(sys.argv)==3 and sys.argv[1]=='operator': operator(sys.argv[2])
    else: raise SystemExit('check-empty | rehearse | export | operator PROOF')
