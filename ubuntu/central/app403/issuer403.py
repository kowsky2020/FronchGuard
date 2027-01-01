"""One local client request per systemd socket connection. No general signing API."""
from pathlib import Path
import sys, os, socket, pwd, struct, tempfile, re, json, sqlite3
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),'/usr/local/lib/fg-central']
from central import one,require,trust
from central_registry import CLIENT
from central_rotation import BASE,PUBLIC,fresh,registry
import central_rotation as rot
import central_provider as provider
from d9 import digest
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
TOOLS=Path.home()/'fronchguard-experiments/v031f2e3b/pki-lab'
WINDOW=7*86400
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

def service(root):
    for name,h in rot.PINS.items():
        require(rot.digest(trust.read(rot.TOOLS/(name+'.py')))==h)
    sys.path.insert(0,str(rot.TOOLS))
    import lifecycle
    return lifecycle.Lifecycle(root,'client')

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

def validate(job):
    require(set(job)=={'role','address','id','proof','csr','prior'}|({'body'} if job.get('prior') else set()))
    require(job['role']=='client' and job['address'] is None)
    require(job['prior'] is None or re.fullmatch('[a-f0-9]{64}',job['prior']))
    require(re.fullmatch('client-[a-f0-9]{32}',job['id']))
    ident,proof,kh=trust.request('client',job['csr'].encode('ascii'))
    require(ident==job['id'] and proof==job['proof'])
    return proof
def quota(proof):
    with sqlite3.connect('/var/lib/fg403-rate/issued.db') as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS issued(proof TEXT PRIMARY KEY,at INTEGER)')
        db.execute('DELETE FROM issued WHERE at<=?',(trust.now()-86400,))
        if db.execute('SELECT 1 FROM issued WHERE proof=?',(proof,)).fetchone():return
        require(one(db,'SELECT count(*) FROM issued')[0]<120)
        require(one(db,'SELECT count(*) FROM issued WHERE at>?',trust.now()-3600)[0]<24)
        db.execute('INSERT INTO issued VALUES(?,?)',(proof,trust.now()))

def authorize_job(job):
    payload = json.dumps(
        job, separators=(',', ':')
    ).encode()

    require(0 < len(payload) <= 12288)

    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(15)
        conn.connect('/run/fg403/authorize.sock')
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)

        with conn.makefile('rb') as stream:
            response = stream.read(128)

    require(response == b'D403 AUTHORIZED\n')

def handle(s):
    require(os.getuid()==pwd.getpwnam('fronch').pw_uid and s.family==socket.AF_UNIX)
    require(struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==pwd.getpwnam('fgcentral').pw_uid)
    s.settimeout(10)
    with s.makefile('rb') as stream:raw=stream.read(12289)
    require(0<len(raw)<=12288)
    if raw==b'health':
        fresh('client')
        require(digest(trust.read(CLIENT/'client-ca.crt'))==trust.PINS['client-ca.crt'])
        with registry(CLIENT) as db:one(db,'SELECT count(*) FROM life')
        s.sendall(b'D403-OK')
        return
    require(1798504295<=trust.now()<1799712000)
    job=json.loads(raw)
    proof=validate(job)
    fresh('client')
    authorize_job(job)
    quota(proof)
    result=process(job,allow=True)
    require(result and result.startswith(b'-----BEGIN CERTIFICATE-----') and len(result)<=16384)
    s.sendall(result)
if __name__=='__main__':
    os.umask(0o077)
    with socket.socket(fileno=0) as conn:handle(conn)
