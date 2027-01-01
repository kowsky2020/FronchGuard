"""Operator-only one-time Trust switch. systemd alone loads credentials."""
import os,stat,subprocess as sp,socket,ssl,time,hashlib,sqlite3
from pathlib import Path
BASE=Path('/home/fronchguard-example/account-09')
UNIT='fronchguard-trust-delivery.service'
CONF=Path('/etc/systemd/system')/(UNIT+'.d')/'43-endpoints.conf'
DEST=Path('/etc/fronchguard-trust-delivery/d403')
LAN='192.0.2.10'
WAN='198.51.100.10'
PIN='5feb88211bf667e4ce066bcfd4c4fb1d050876e379877fc6b6856f2152da17ff'
def require(v):
    if not v: raise ValueError('precondition failed')
def service():
    sp.run(['systemctl','daemon-reload'],check=True,timeout=30)
    sp.run(['systemctl','restart',UNIT],check=True,timeout=45)
def peer():
    ctx=ssl.create_default_context(cafile=str(BASE.parent/'fg-delivery-tls-lab/transport-ca.crt'))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    with socket.create_connection((LAN,27032),timeout=3) as s,ctx.wrap_socket(s,server_hostname=LAN) as t:
        return hashlib.sha256(t.getpeercert(True)).hexdigest(),t.getpeercert()['subjectAltName']
def wait():
    for _ in range(20):
        try:return peer()
        except OSError:time.sleep(.4)
    raise RuntimeError('Trust unavailable')
def audit():
    with sqlite3.connect('file:/var/lib/fg-central/central.db?mode=ro',uri=True) as db:
        row=db.execute("SELECT status,fp,expires FROM identity WHERE id='server-dynamic' AND role='server'").fetchone()
        require(row and row[0]=='active' and row[2]>time.time())
        print('Auth Central',row[1],flush=True)
        for label,sql in [('pending',"SELECT count(*) FROM renewal WHERE id='server-dynamic'"),
                ('public',"SELECT count(*) FROM fg_public WHERE server='server-dynamic'"),
                ('waiting',"SELECT count(*) FROM identity WHERE status='approved' AND role='client'")]:
            print(label,db.execute(sql).fetchone()[0],flush=True)
        require(not db.execute("SELECT 1 FROM renewal WHERE id='server-dynamic'").fetchone())
def install():
    require(os.getuid()==0 and os.isatty(0))
    audit()
    old=peer()
    require(old[1]==(('IP Address',LAN),))
    src=BASE/'transport'
    require(not DEST.exists() and not CONF.exists() and src.resolve()==src)
    require(DEST.parent.stat().st_dev==src.stat().st_dev)
    require(stat.S_IMODE(src.stat().st_mode)==0o700)
    cert=(src/'delivery.crt').read_bytes()
    require(hashlib.sha256(cert).hexdigest()==PIN)
    new=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.decode())).hexdigest()
    CONF.parent.mkdir(mode=0o755,exist_ok=True)
    os.rename(src,DEST)
    try:
        os.chown(DEST,0,0)
        for name in ['server.key','delivery.crt']:
            p=DEST/name
            require(stat.S_ISREG(p.lstat().st_mode) and p.lstat().st_nlink==1)
            os.chown(p,0,0,follow_symlinks=False)
            os.chmod(p,0o600)
        with CONF.open('x') as f:
            f.write(f'[Service]\nLoadCredential=\nLoadCredential=delivery.crt:{DEST}/delivery.crt\nLoadCredential=delivery.key:{DEST}/server.key\n')
        service()
        result=wait()
        require(result==(new,(('IP Address',LAN),('IP Address',WAN))))
    except BaseException:
        CONF.unlink(missing_ok=True)
        service()
        require(wait()==old)
        print('Trust restored')
        raise
    print('D403 TRUST LIVE')
if __name__=='__main__':install()
