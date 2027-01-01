"""One short, explicitly labelled lab hold per client type. Only the isolated DB."""
from pathlib import Path
import sys
import time
import secrets
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_pipe16 as pc
from central_network import one,require,trust,event
from central_migrate import fp


def hold(c,label):
    require(label in ('steam','gold'))
    now=trust.now()
    with c.tx() as db:
        require(one(db,'SELECT count(*) FROM fg_device')[0]==1)
        gid,ident=one(db,'SELECT gid,id FROM fg_device')
        c.live(db,ident,'client')
        at,seen,allowed=one(db,'SELECT * FROM lab_status')
        require(allowed and 0<=now-at<=6 and 0<=now-seen<=22)
        c.clear(db,gid,pc.SERVER)
        ref='lab-'+label
        require(not db.execute('SELECT 1 FROM fg_case WHERE ref=?',(ref,)).fetchone())
        db.execute("""INSERT INTO fg_case(ref,gid,server,reason,evidence,issuer,created,until)
                      VALUES(?,?,?,?,?,?,?,?)""",
                   (ref,gid,None if label=='steam' else pc.SERVER,'lab-test','Controlled session only',
                    'operator-lab',now,now+30))
        event(db,'operator-lab','lab-hold',ref)
    print('D16 LAB HOLD',label,now,now+30,flush=True)


if __name__=='__main__':
    require(len(sys.argv)==2)
    hold(pc.init(),sys.argv[1])
