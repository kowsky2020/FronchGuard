"""Interactive CA operator only. Run in the D403 operator workspace."""
import sys,os,subprocess as sp, json, ssl, socket, time, hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from rotation403 import r,api,dual,trust,require,check,preflight,request,registry,NAME,CA,LIVE,OLD,ADDR,DUAL,drill
BASE=Path('/usr/local/lib/fg-central/d403')
UNIT='fronchguard-d6.service'
def sudo(*args,data=None):
    sp.run(['sudo',*map(str,args)],input=data,timeout=120,check=True)
def install():
    sudo('-v')
    sudo('install','-d','-o','root','-g','fgcentral','-m750',BASE)
    for src,name,h in [
        (ROOT/'bind403.py','bind403.py','3c35e64100bbaf0c9c34ccddf1cf4a9b2b8648594ad9f1daec4a069cc4f46161'),
        (ROOT.parent/'fg-d401.TLzrdr9h/binding401.py','binding401.py','90e3d99a882d37b24e5ef23a3c7e8d106d7481ab32b9106da9a4e4602bf52ef5'),
        (DUAL/'central_trust.py','dualtrust.py','41bf2a091f7d9ad0a8f9f653bb0b6988628c401a91fb8afd407b0f3774508431')]:
        check(src,h)
        sudo('install','-o','root','-g','fgcentral','-m640',src,BASE/name)
        sudo('sha256sum','-c','-',data=f'{h}  {BASE/name}\n'.encode())
def central(mode,csr,cert=b'',old=OLD):
    sudo('-n','-u','fgcentral','/usr/bin/python3','-IB',BASE/'bind403.py',mode,
         data=json.dumps(dict(csr=csr.decode(),cert=cert.decode(),old=old)).encode())
def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()
def active_pin():
    ctx=ssl.create_default_context(cafile=str(r.PUBLIC/'server-ca.crt'))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    with socket.create_connection((ADDR[0],27031),timeout=3) as s,ctx.wrap_socket(s,server_hostname=ADDR[0]) as t:
        cert=t.getpeercert(True)
        try:t.recv(1)
        except ssl.SSLError as e:require(e.reason=='TLSV13_ALERT_CERTIFICATE_REQUIRED')
        else:raise ValueError('missing client cert accepted')
        return hashlib.sha256(cert).hexdigest()
def stop():
    sudo('-n','systemctl','stop',UNIT)
    require(sp.run(['pgrep','-x','hlds_linux'],stdout=sp.DEVNULL).returncode==1)
def start(fp):
    sudo('-n','systemctl','start',UNIT)
    for _ in range(45):
        try:
            require(active_pin()==fp)
            r.empty()
            return
        except (OSError,ValueError,sp.CalledProcessError):time.sleep(1)
    raise RuntimeError('check LAB04, Auth and HLDS')
def commit(label):
    csr=request(label)
    dest=csr.parent
    a=api.Lifecycle(CA,'server')
    with registry(CA) as db:
        row=a.current(db,NAME)
        generation=row['generation']
        prev=db.execute('SELECT * FROM life WHERE id=? AND generation=2',(NAME,)).fetchone()
        require(fingerprint(prev['cert'])==OLD)
    ident,_,kh=trust.request('server',csr.read_bytes(),ADDR)
    require(ident==NAME)
    if generation==2:
        require(label=='auth')
        proof=preflight()
        central('pre',csr.read_bytes())
        require(active_pin()==OLD)
        require(input('Para revocar generacion 2 y cambiar a 3 escribi ROTAR: ')=='ROTAR')
        sudo('-v')
        require(preflight()==proof)
        stop()
        try:
            a=r.prepare(CA,csr,proof)
            cert=a.issue(NAME)
        except BaseException:
            with registry(CA) as db:
                if a.current(db,NAME)['generation']==2:start(OLD)
            raise
    else:
        require(generation in (3,4))
        require(input('Para continuar la recuperacion escribi RECUPERAR: ')=='RECUPERAR')
        if sp.run(['pgrep','-x','hlds_linux'],stdout=sp.DEVNULL).returncode==0:r.empty()
        stop()
        if label=='reserve' and generation==3:
            proof=a.submit(NAME,csr)
            a.approve(NAME,proof)
            cert=a.issue(NAME)
        else:
            require(row['key_hash']==kh)
            cert=row['cert']
    bundle=r.fresh('server')
    _,fp,_=dual.certificate(r.PUBLIC,dict(role='server',ip=ADDR[0],id=NAME,kh=kh),cert,bundle)
    old=OLD
    if label=='reserve':
        with registry(CA) as db:
            old=fingerprint(db.execute('SELECT cert FROM life WHERE id=? AND generation=3',(NAME,)).fetchone()[0])
    central('check',csr.read_bytes(),cert,old)
    # Only rename the pair on its existing filesystem. Never export key bytes.
    if not (LIVE/'server.crt').exists() or fingerprint((LIVE/'server.crt').read_bytes())!=fp:
        retired=dest/'retired'
        retired.mkdir(mode=0o700,exist_ok=True)
        if not (dest/'server.crt').exists():
            with (dest/'server.crt').open('xb') as f:f.write(cert)
        require((dest/'server.crt').read_bytes()==cert)
        for name in ('server.crt','server.key'):
            if not (retired/name).exists():
                require(not (LIVE/name).is_symlink())
                os.rename(LIVE/name,retired/name)
        for name in ('server.key','server.crt'):
            if not (LIVE/name).exists():os.rename(dest/name,LIVE/name)
    central('apply',csr.read_bytes(),cert,old)
    start(fp)
    print('D403 AUTH READY',fp,flush=True)
if __name__=='__main__':
    os.umask(0o077)
    require(os.getuid()!=0 and sys.stdin.isatty())
    for d in (ROOT,LIVE,ROOT/'auth',ROOT/'reserve'):
        require(d.resolve()==d and d.stat().st_dev==LIVE.stat().st_dev and d.stat().st_uid==os.getuid() and not d.stat().st_mode&0o077)
    if sys.argv[1:]==['prepare']:
        install()
        proof=preflight()
        require(active_pin()==OLD)
        for label in ('auth','reserve'):central('pre',request(label).read_bytes())
        print('D403 CHECK OK',proof,flush=True)
    elif sys.argv[1:]==['run']:
        drill()
        install()
        commit('auth')
    elif sys.argv[1:] in (['resume'],['reserve']):
        install()
        commit('auth' if sys.argv[1]=='resume' else 'reserve')
    else:raise SystemExit('prepare | run | resume | reserve')
