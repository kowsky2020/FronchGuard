"""Local operator recovery drill. Public CSRs only. No live issuance here."""
import contextlib, os, sys, sqlite3, tempfile, subprocess as sp, hashlib, importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parent
D12=ROOT.parent/'fg-d3.5ZrMJyaK/d12.3xidpLHE'
DUAL=ROOT.parent/'fg-d402.kvqqdw3y/dual402'
def check(p,h):
    if hashlib.sha256(p.read_bytes()).hexdigest()!=h:raise ValueError(p.name)
check(D12/'central_rotation.py','5b2aaafa373ea975d248fbd5cf4f3883809df4082b6a32d47d884f525ebd78c3')
sys.path.insert(0,str(D12))
import central_rotation as r
from central_rotation import require, NAME, CA, LIVE, trust, registry, ADDR
from cryptography import x509
from cryptography.hazmat.primitives import hashes
def load(name):
    spec=importlib.util.spec_from_file_location('dual_'+name,DUAL/(name+'.py'))
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m
for name in ('server_enroll','client_enroll'):check(r.TOOLS/(name+'.py'),r.PINS[name])
sys.path.insert(0,str(r.TOOLS))
check(DUAL/'lifecycle.py','7f7de47fc915db52ebe7635e11c19c5c476ec1ef68cd5b0de4358c6c4ba633c3')
check(DUAL/'central_trust.py','41bf2a091f7d9ad0a8f9f653bb0b6988628c401a91fb8afd407b0f3774508431')
api=load('lifecycle')
dual=load('central_trust')
r.lifecycle=lambda root:api.Lifecycle(root,'server')
OLD='2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37'
def request(label):
    path=ROOT/label/'server.csr'
    check(path,{'auth':'f5a182585319aaadda94627ddd3d9cf581726470d842caedbda3534f1e06b4e6',
                'reserve':'29faaa0f20a8dfaf8a0a6b69bcf4d2a248bc7fffa5138498dab40eb8a928d795'}[label])
    require(trust.request('server',path.read_bytes(),ADDR)[0]==NAME)
    return path
def preflight():
    require(os.getuid()!=0)
    active=trust.read(LIVE/'server.crt')
    proof,g,fpkey,fp,end=r.plan(CA,request('auth'),active)
    require(g==2 and fp==OLD)
    require(r.plan(CA,request('reserve'),active)[2]!=fpkey)
    r.empty()
    return proof
def drill():
    require(sys.stdin.isatty() and sys.stdout.isatty())
    proof=preflight()
    require(input('Solo CA desechable. Escribi ENSAYAR: ')=='ENSAYAR')
    with tempfile.TemporaryDirectory(dir=ROOT) as td:
        tmp=Path(td)
        with registry(CA) as db,contextlib.closing(sqlite3.connect(tmp/'registry.db')) as copy:
            db.backup(copy)
        sp.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                '-nodes','-subj','/CN=FG403 Disposable','-addext','basicConstraints=critical,CA:true',
                '-addext','keyUsage=critical,keyCertSign,cRLSign','-days','2','-keyout','server-ca.key',
                '-out','server-ca.crt'],cwd=tmp,check=True)
        for index,label in enumerate(('auth','reserve'),3):
            csr=request(label)
            a=r.lifecycle(tmp)
            value=a.submit(NAME,csr)
            if index==3:require(value==proof)
            try:a.approve(NAME,'0'*64)
            except ValueError:pass
            else:raise ValueError('invalid approval accepted')
            a.approve(NAME,value)
            cert=a.issue(NAME)
            x=x509.load_pem_x509_certificate(cert)
            require(list(x.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==
                    [x509.IPAddress(dual.ipaddress.IPv4Address(ip)) for ip in (ADDR[0],'198.51.100.10')])
            require(trust.key_hash(x.public_key())==trust.request('server',csr.read_bytes(),ADDR)[2])
            with registry(tmp) as db:
                require(a.current(db,NAME)['generation']==index)
                require(db.execute("SELECT count(*) FROM life WHERE id=? AND revoked IS NULL",(NAME,)).fetchone()[0]==1)
            try:a.issue(NAME)
            except ValueError:pass
            else:raise ValueError('replay')
            print('D403 rehearsal generation',index,flush=True)
    require(preflight()==proof)
    print('D403 RECOVERY OK',proof)
if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['check']:print(preflight())
    elif sys.argv[1:]==['drill']:drill()
    else:raise SystemExit('check or drill')
