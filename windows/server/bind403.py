"""Central-side transaction, never called with private material."""
import sys, json, os, pwd, importlib.util
from pathlib import Path
root=Path(__file__).resolve().parent
base=Path('/usr/local/lib/fg-central')
sys.path[:0]=[str(base/'d26'),str(base),str(root)]
from central_guard26 import Guard,SECOND
from central import trust,require,one,event
import binding401 as b
import dualtrust
require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
c=Guard('/var/lib/fg-central',base/'public')
OLD='2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37'
SERVER='server-dynamic'
def migrate(mode,data):
    with c.tx() as db:
        row=c.live(db,SERVER,'server')
        bundle=one(db,"SELECT data FROM trust WHERE role='server'")['data']
        verifier=trust if row['fp']==OLD else dualtrust
        serial,fp,_=verifier.certificate(c.public,row,row['cert'],bundle)
        require(fp==row['fp'] and serial==row['serial'])
        csr=data['csr'].encode('ascii')
        name,proof,kh=trust.request('server',csr,('192.0.2.10',27018,27031))
        require(name==SERVER and row['ip']=='192.0.2.10')
        if mode=='pre':
            require(fp==OLD and kh!=row['kh'])
            require(not db.execute("SELECT 1 FROM renewal WHERE id=?",(SERVER,)).fetchone())
            require(not db.execute("SELECT 1 FROM identity WHERE kh=? OR proof=?",(kh,proof)).fetchone())
            require(not db.execute('SELECT 1 FROM fg_public WHERE server=?',(SERVER,)).fetchone())
            c.admit_identity(db,SERVER,one(db,"SELECT * FROM identity WHERE fp=?",SECOND))
            return
        pem=data['cert'].encode('ascii')
        new=dict(row,kh=kh)
        s2,fp2,end=dualtrust.certificate(c.public,new,pem,bundle)
        if fp2==fp:
            require(kh==row['kh'])
            return
        require(data['old']==fp)
        b.replace(db,(fp,serial,row['kh'],row['cert']),(fp2,s2,kh,pem,csr,proof,end),trust.now())
        event(db,'operator','dual403',SERVER)
        require(c.live(db,SERVER,'server')['fp']==fp2)
        c.admit_identity(db,SERVER,one(db,"SELECT * FROM identity WHERE fp=?",SECOND))
        if mode=='check':db.rollback()
if __name__=='__main__':
    mode=sys.argv[1]
    require(mode in ('pre','check','apply'))
    migrate(mode,json.loads(sys.stdin.buffer.read(24577)))
    print('D403 CENTRAL',mode,'OK',flush=True)
