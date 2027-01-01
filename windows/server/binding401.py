"""Apply only already verified public identities in one Central transaction."""
from contextlib import closing
import sqlite3
import sys
from pathlib import Path

SERVER='server-dynamic'
LAN='192.0.2.10'
def require(condition):
    if not condition: raise ValueError('D401 identity precondition')

def replace(db,old,new,now):
    # Caller holds BEGIN IMMEDIATE and has verified both CA certificates and CSR.
    row=db.execute("""SELECT i.* FROM identity i JOIN account a USING(login)
        JOIN trust t USING(role) WHERE i.id=? AND i.role='server' AND i.ip=?
        AND i.game=27018 AND i.auth=27031 AND i.status='active' AND a.blocked=0
        AND i.expires>? AND t.start<=? AND t.end> ?""",(SERVER,LAN,now,now,now)).fetchone()
    require(row is not None)
    require((row['fp'],row['serial'],row['kh'],row['cert'])==old)
    fp,serial,kh,cert,csr,proof,expires=new
    require(fp!=old[0] and serial!=old[1] and kh!=old[2] and expires>row['expires'])
    require(not db.execute("SELECT 1 FROM denied WHERE role='server' AND serial IN (?,?)",
                           (old[1],serial)).fetchone())
    require(not db.execute("SELECT 1 FROM renewal WHERE id=?",(SERVER,)).fetchone())
    db.execute("INSERT INTO denied VALUES('server',?)",(old[1],))
    require(db.execute("""UPDATE identity SET fp=?,serial=?,kh=?,cert=?,csr=?,proof=?,expires=?
        WHERE id=? AND fp=?""",(*new,SERVER,old[0])).rowcount==1)
    require(db.execute("SELECT fp FROM identity WHERE id=?",(SERVER,)).fetchone()[0]==fp)

def verified(c,dual,old_fp,csr,pem,rehearse=True):
    """dual is the reviewed WAN-specific verifier. No implicit signing or network IO."""
    from central import one,event,trust
    class DryRun(Exception):pass
    try:
        with c.tx() as db:
            row=c.live(db,SERVER,'server')
            require(row['fp']==old_fp)
            bundle=one(db,"SELECT data FROM trust WHERE role='server'")['data']
            serial,fp,_=trust.certificate(c.public,row,row['cert'],bundle)
            require(fp==old_fp and serial==row['serial'])
            ident,proof,kh=trust.request('server',csr,(LAN,27018,27031))
            require(ident==SERVER)
            new=dict(row)
            new['kh']=kh
            serial2,fp2,end=dual.certificate(c.public,new,pem,bundle)
            replace(db,(fp,serial,row['kh'],row['cert']),
                    (fp2,serial2,kh,pem,csr,proof,end),trust.now())
            event(db,'provider','d401-rotate',SERVER)
            require(c.live(db,SERVER,'server')['fp']==fp2)
            if rehearse: raise DryRun
    except DryRun:
        return 'D401 rehearsal rolled back'
    return 'D401 bound'

def test():
    sys.path.insert(0,'/usr/local/lib/fg-central')
    import central
    old=('prior','1','oldkey',b'old')
    new=('next','2','newkey',b'new',b'csr','proof2',300)
    with closing(sqlite3.connect(':memory:')) as db:
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.executescript(central.SCHEMA)
        with db:
            db.execute("INSERT INTO account(login,kind,blocked) VALUES('owner@example.invalid','owner',0)")
            db.execute("INSERT INTO trust VALUES('server',1,50,400,X'00')")
            db.execute("""INSERT INTO identity(id,role,login,csr,status,ip,game,auth,fp,serial,kh,cert,expires)
                VALUES(?,'server','owner@example.invalid',X'01','active',?,27018,27031,?,?,?,?,200)""",
                (SERVER,LAN,*old))
            db.execute("INSERT INTO permit VALUES(?,'owner@example.invalid')",(SERVER,))
        for change in ['denied','blocked','expired','drift','renewal','samekey','interrupted']:
            try:
                with db:
                    db.execute('BEGIN IMMEDIATE')
                    if change=='blocked':db.execute('UPDATE account SET blocked=1')
                    if change=='denied':db.execute("INSERT INTO denied VALUES('server','2')")
                    if change=='renewal':db.execute("INSERT INTO renewal VALUES(?,'prior',90)",(SERVER,))
                    if change=='drift':db.execute("UPDATE identity SET fp='other'")
                    trial=(*new[:2],old[2],*new[3:]) if change=='samekey' else new
                    replace(db,old,trial,500 if change=='expired' else 100)
                    if change=='interrupted':raise RuntimeError('cancel')
            except (ValueError,RuntimeError): pass
            else:raise AssertionError(change)
            require(db.execute('SELECT fp FROM identity').fetchone()[0]==old[0])
            require(not db.execute('SELECT 1 FROM denied').fetchone())
        with db:replace(db,old,new,100)
        require(db.execute("SELECT serial FROM denied").fetchone()[0]=='1')
        require(db.execute('SELECT server FROM permit').fetchone()[0]==SERVER)
        print('D401 synthetic Central rotation + seven rollback cases OK')

if __name__=='__main__':test()
