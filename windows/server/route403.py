"""Public-only route preflight and refresh of signed bundles."""
import sys,os,ssl,socket,hashlib,tempfile
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as fmt
ROOT=Path(__file__).resolve().parent
STAGE=ROOT.parent/'fg-d402.kvqqdw3y/dual402'
sys.path.insert(0,str(STAGE))
import central_route25 as route
t=route.v17.t
require=t.require
IP='198.51.100.10'
LAN='192.0.2.10'
BASE=Path('/usr/local/lib/fg-central/public')
OUT=ROOT/'public'
def peer(port,ca):
    ctx=ssl.create_default_context(cadata=t.pinned(BASE,ca).decode('ascii'))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    with socket.create_connection((LAN,port),timeout=4) as s,ctx.wrap_socket(s,server_hostname=IP) as x:
        require(x.getpeercert()['subjectAltName']==(('IP Address',LAN),('IP Address',IP)))
        return ssl.DER_cert_to_PEM_cert(x.getpeercert(True)).encode()
def write(name,data,refresh=False):
    path=OUT/name
    if path.exists() and not refresh:
        require(path.read_bytes()==data)
        return
    with tempfile.NamedTemporaryFile(dir=OUT,delete=False) as f:f.write(data)
    os.replace(f.name,path)
def prepare():
    OUT.mkdir(mode=0o700,exist_ok=True)
    for n in ('client-ca.crt','server-ca.crt','transport-ca.crt','updates.pub'):
        write(n,t.pinned(BASE,n))
    write('delivery.addr',(IP+':27032').encode())
    write('server.csr',t.read(ROOT/'auth/server.csr'))
    write('server.crt',peer(27031,'server-ca.crt'))
    write('transport.crt',peer(27032,'transport-ca.crt'))
    old=x509.load_pem_x509_certificate(t.read(ROOT/'auth/retired/server.crt'))
    for role in t.ROLES:
        data=t.fetch(BASE,role)
        n,a,b,ca,crl=t.envelope(BASE,role,data)
        require(a<=t.now()<b)
        if role=='server':require(crl.get_revoked_certificate_by_serial_number(old.serial_number) is not None)
        print(role,n,flush=True)
        write(role+'.bundle',data,True)
    require(route.address(OUT)==IP)
    if not (OUT/'route25.txt').exists():write('route25.txt',route.message(IP,*route.window()))
    print('D403 ROUTE',hashlib.sha256(t.read(OUT/'route25.txt')).hexdigest())
if __name__=='__main__':
    prepare()
    if sys.argv[1:]==['check']:
        data=t.read(OUT/'route25.sig',64)+t.read(OUT/'route25.txt',512)
        write('route25.bin',route.verify(data,IP))
        print('D403 ROUTE SIGNED')
