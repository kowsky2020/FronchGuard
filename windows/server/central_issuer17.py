"""Operator-side D17 consumer. Never run in the web process. No signing by default."""
import sys
import os
import fcntl
import subprocess
import tempfile
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_auto17 import Auto,unpack,WINDOW
from central_registry import CLIENT
from central_roll16 import service
from central_operator16 import TOOLS
from central_network import trust,require,one
from central_rotation import registry,fresh,BASE,PUBLIC
import central_provider as provider
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from d9 import digest


def process(job,*,allow=False):
    require(job['role']=='client' and job['address'] is None)
    name,proof,kh=trust.request('client',job['csr'].encode())
    require(job['id']==name and proof==job['proof'])
    if not job['prior']:
        with tempfile.TemporaryDirectory() as tmp:
            result=provider.process(job,TOOLS,BASE/'authority',Path(tmp),proof,operator_issue=allow)
            if result!='EXPORTED':
                return None
            return trust.read(Path(tmp)/(proof+'-new.crt'),16384)
    api=service(CLIENT)
    with registry(CLIENT) as db:
        live=api.current(db,name)
        replay=kh==live['key_hash']
        prev=one(db,'SELECT * FROM life WHERE id=? AND generation=?',name,live['generation']-int(replay))
        old=dict(id=name,kh=prev['key_hash'],cert=prev['cert'],fp=job['prior'],role='client')
        csr,expected,_=unpack(old,job['body'].encode())
        require(csr==job['csr'].encode() and expected==proof)
        if replay:
            require(prev['revoked'] is not None)
            return live['cert']
        bundle=fresh('client')
        serial,pin,end=trust.certificate(PUBLIC,old,prev['cert'],bundle)
        require(pin==job['prior'] and int(serial,16)==int(prev['serial'],16)
                and end<=trust.now()+WINDOW)
        ch=digest(x509.load_pem_x509_csr(csr).public_bytes(serialization.Encoding.DER))
        approval=api.digest(name,live,{},ch,kh)
        pending=db.execute('SELECT * FROM renew WHERE id=?',(name,)).fetchone()
        if pending:
            require(pending['approval']==approval and pending['key_hash']==kh and pending['csr_hash']==ch)
    if not allow:
        return None
    if not pending:
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'next.csr'
            path.write_bytes(csr)
            require(api.submit(name,path)==approval)
    if not pending or pending['state']=='PENDING':
        api.approve(name,approval)
    return api.issue(name)


class Publisher:
    """Only request the pre-existing publisher. Never sign in the web service."""
    def __init__(self):
        self.next_attempt=0

    def __call__(self):
        if time.monotonic()>=self.next_attempt:
            self.next_attempt=time.monotonic()+60
            subprocess.run(['/usr/bin/systemctl','--no-ask-password','start',
                            'fronchguard-trust-publish.service'],check=True,timeout=45,
                           stdin=subprocess.DEVNULL)


def cycle(c,signer,publish):
    def call(job):
        result=signer(job)
        if result and job['prior']:
            with c.tx() as db:
                row=one(db,"SELECT serial FROM identity WHERE id=? AND fp=?",job['id'],job['prior'])
            bundle=fresh('client')
            crl=trust.envelope(c.public,'client',bundle)[4]
            if crl.get_revoked_certificate_by_serial_number(int(row[0],16)) is None:
                publish()
                bundle=fresh('client')
            c.sync('client',bundle)
        return result
    return c.cycle(call)


def run(state):
    require(state.is_absolute() and state.is_dir() and not state.is_symlink())
    require((state/'central.db').is_file())
    lock=(state/'issuer17.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    c=Auto(state,PUBLIC)
    publish=Publisher()
    next_sync=0
    while True:
        try:
            if time.monotonic()>=next_sync:
                for role in trust.ROLES:
                    c.sync(role,fresh(role))
                next_sync=time.monotonic()+180
            count=cycle(c,lambda j:process(j,allow=True),publish)
            if count:
                print('D17 completed',count,flush=True)
        except Exception as exc:
            print('D17 unavailable',type(exc).__name__,flush=True)
        time.sleep(5)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==3 and sys.argv[1]=='--operator-enable-client-only' and os.getuid()!=0)
    run(Path(sys.argv[2]))
