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
    quota(proof)
    result=process(job,allow=True)
    require(result and result.startswith(b'-----BEGIN CERTIFICATE-----') and len(result)<=16384)
    s.sendall(result)
if __name__=='__main__':
    os.umask(0o077)
    with socket.socket(fileno=0) as conn:handle(conn)
