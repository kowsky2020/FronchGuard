"""Local CA operator console only. Rename in place on one volume, never copy credentials."""
from pathlib import Path
import sys
import os
import subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_rotation import empty, export, require, LIVE, NEXT, ROOT, trust, NAME, ADDR

def run(*args):
    subprocess.run(args,check=True,timeout=90)

def cutover():
    require(sys.stdin.isatty() and sys.stdout.isatty() and os.getuid()!=0)
    os.umask(0o077)
    for d in (LIVE,NEXT):
        require(d.resolve()==d and d.stat().st_uid==os.getuid() and d.stat().st_mode&0o077==0)
    require(LIVE.stat().st_dev==NEXT.stat().st_dev)
    export()
    require(trust.read(LIVE/'server.crt')==trust.read(ROOT/'fixtures/server.crt'))
    require(trust.read(NEXT/'server.csr')==trust.read(ROOT/'fixtures/next.csr'))
    old=NEXT/'retired'
    require(not old.exists())
    run('sudo','-v')
    empty()
    old.mkdir(mode=0o700)
    run('sudo','systemctl','stop','fronchguard-d6.service')
    require(subprocess.run(['pgrep','-x','hlds_linux'],stdout=subprocess.DEVNULL).returncode==1)
    moves=[]
    try:
        for src,dst in ((LIVE,old),(NEXT,LIVE)):
            for name in ('server.crt','server.key'):
                # Namespace operations only. Both directories are private to the operator.
                a,b=src/name,dst/name
                require(not os.path.lexists(b))
                os.rename(a,b)
                moves.append((b,a))
    except Exception:
        for b,a in reversed(moves):
            os.rename(b,a)
        raise
    run('sudo','systemctl','start','fronchguard-d6.service')
    print('D12 STARTED. Verify the public peer certificate before publishing the CRL.')

if __name__=='__main__':
    cutover()
