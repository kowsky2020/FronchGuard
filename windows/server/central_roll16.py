"""Attended single rotation in the isolated D16 lab. No key material in the protocol."""
import sys
import os
import tempfile
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
import central_pipe16 as pc
import central_rotation as rot
from central_registry import CLIENT
from central_bridge16 import LAB_FIRST
from central_network import trust,one,require,tag,event,current
from central_migrate import fp

REQUEST=pc.STATE/'roll2.req'


def validate(old,raw):
    sig,csr=raw.split(b'\n',1)
    name,proof,kh=trust.request('client',csr)
    cert=x509.load_pem_x509_certificate(old['cert'])
    require(name==old['id'] and kh!=old['kh'] and cert.fingerprint(hashes.SHA256()).hex()==LAB_FIRST)
    msg=b'FG-D16-ROTATE-1\n'+rot.digest(old['cert']).encode()+b'\n'+csr
    cert.public_key().verify(bytes.fromhex(sig.decode('ascii')),msg,ec.ECDSA(hashes.SHA256()))
    return name,proof,kh,csr


def first(c,db):
    current(db)
    require((pc.STATE/'finish-resume').is_file() and one(db,'SELECT at FROM lab_status')[0]<trust.now()-20)
    old=one(db,'SELECT * FROM identity JOIN fg_device USING(id) WHERE fp=?',LAB_FIRST)
    c.live(db,old['id'],'client')
    c.clear(db,old['gid'],pc.SERVER)
    bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
    require(trust.certificate(c.public,old,old['cert'],bundle)[1]==LAB_FIRST)
    return old


def exchange(c,ticket,raw):
    with c.tx() as db:
        current(db)
        row=one(db,'SELECT i.* FROM identity i JOIN fg_receipt r ON i.id=r.id WHERE r.proof=?',tag(ticket))
        if row['fp']==LAB_FIRST:
            validate(first(c,db),raw)
            if not REQUEST.exists():
                with REQUEST.open('xb') as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                event(db,'lab','rotation-request',row['id'])
            require(trust.read(REQUEST)==raw)
            return None
    require(trust.read(REQUEST)==raw)
    if not (pc.STATE/'published2').is_file():
        return None
    c.sync('client',rot.fresh('client'))
    verify(c)
    return c.certificate(raw.split(b'\n',1)[1],ticket)


def service(root):
    for name,h in rot.PINS.items():
        require(rot.digest(trust.read(rot.TOOLS/(name+'.py')))==h)
    sys.path.insert(0,str(rot.TOOLS))
    import lifecycle
    return lifecycle.Lifecycle(root,'client')


def prepare(root,old,data):
    name,_,kh,csr=data
    api=service(root)
    ch=rot.digest(x509.load_pem_x509_csr(csr).public_bytes(serialization.Encoding.DER))
    with rot.registry(root) as db:
        row=api.current(db,name)
        require(row['generation']==1 and row['cert']==old['cert'])
        approval=api.digest(name,row,{},ch,kh)
        pending=db.execute('SELECT * FROM renew WHERE id=?',(name,)).fetchone()
        if pending:
            require(pending['approval']==approval and pending['key_hash']==kh and pending['csr_hash']==ch)
    if not pending:
        with tempfile.TemporaryDirectory(dir=pc.STATE) as tmp:
            path=Path(tmp)/'client.csr'
            path.write_bytes(csr)
            require(api.submit(name,path)==approval)
    if not pending or pending['state']=='PENDING':
        api.approve(name,approval)
    with rot.registry(root) as db:
        one(db,"SELECT 1 FROM renew WHERE id=? AND state='APPROVED' AND approval=?",name,approval)
    return api


def verify(c):
    with c.tx() as db:
        row=one(db,'SELECT * FROM identity JOIN fg_device USING(id)')
        c.live(db,row['id'],'client')
        bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
        with rot.registry(CLIENT) as reg:
            old=one(reg,'SELECT * FROM life WHERE generation=1 AND id=? AND revoked IS NOT NULL',row['id'])
            new=one(reg,'SELECT * FROM life WHERE generation=2 AND id=? AND revoked IS NULL',row['id'])
        require(new['cert']==row['cert'] and new['key_hash']!=old['key_hash'])
        require(x509.load_pem_x509_certificate(old['cert']).fingerprint(hashes.SHA256()).hex()==LAB_FIRST)
        require(trust.envelope(c.public,'client',bundle)[4].get_revoked_certificate_by_serial_number(int(old['serial'],16)) is not None)
        require(trust.certificate(c.public,row,row['cert'],bundle)[1]==row['fp'])
        require(one(db,'SELECT count(*) FROM fg_device')[0]==1)
    try: c.policy(fp('server'),LAB_FIRST)
    except ValueError: pass
    else: raise ValueError('old credential authorized')
    require(c.policy(fp('server'),row['fp']))
    return row


def run(mode):
    require(mode in ('audit','operator','verify'))
    c=pc.init()
    if mode=='verify':
        print('CRL OK generation 2',verify(c)['fp'])
        return
    rot.empty()
    raw=trust.read(REQUEST,4096)
    with c.tx() as db:
        old=first(c,db)
    data=validate(old,raw)
    name,proof,kh,csr=data
    if mode=='audit':
        for bad in (b'00\n'+csr,b'00\n'+old['csr']):
            try: validate(old,bad)
            except (InvalidSignature,ValueError): pass
            else: raise ValueError('invalid proof accepted')
        with tempfile.TemporaryDirectory(dir=pc.STATE) as tmp:
            dest=Path(tmp)
            with rot.registry(CLIENT) as source,closing(sqlite3.connect(dest/'registry.db')) as target:
                source.backup(target)
            prepare(dest,old,data)
            prepare(dest,old,data)
        print('D16 proof, different SPKI, negative tests and rehearsal OK',proof)
        return
    require(sys.stdin.isatty() and len(sys.argv)==3 and sys.argv[2]==proof)
    require(input('Escribi ROTAR para emitir la generacion 2 y revocar la 1 del jugador de laboratorio: ')=='ROTAR')
    subprocess.run(['sudo','-v'],check=True)
    rot.empty()
    with c.tx() as db:
        require(first(c,db)['fp']==LAB_FIRST and trust.read(REQUEST)==raw)
        with rot.registry(CLIENT) as reg:
            active=service(CLIENT).current(reg,name)
        if active['generation']==1:
            crt=prepare(CLIENT,old,data).issue(name)
        else:
            require(active['generation']==2 and active['key_hash']==kh)
            crt=active['cert']
        bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
        serial,fingerprint,expires=trust.certificate(c.public,dict(id=name,role='client',kh=kh),crt,bundle)
        require(serial!=old['serial'] and fingerprint!=LAB_FIRST)
        db.execute("INSERT OR IGNORE INTO denied VALUES('client',?)",(old['serial'],))
        db.execute('DELETE FROM renewal WHERE id=?',(name,))
        db.execute("""UPDATE identity SET csr=?,proof=?,kh=?,cert=?,serial=?,fp=?,expires=? WHERE id=?""",
                  (csr,proof,kh,crt,serial,fingerprint,expires,name))
        c.live(db,name,'client')
        event(db,'operator','lab-rotation-2',name)
    print('D16 ISSUED',flush=True)
    subprocess.run(['sudo','systemctl','start','fronchguard-trust-publish.service'],check=True)
    c.sync('client',rot.fresh('client'))
    verify(c)
    (pc.STATE/'published2').touch()
    print('D16 ROTATED')


if __name__=='__main__':
    run(sys.argv[1])
