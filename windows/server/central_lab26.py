"""Exercise the one-time D16 migration with synthetic public certificates."""
from unittest.mock import patch
import central_guard26 as g
from central_lab18 import rejected,require,trust


def via_socket(c,player,callback):
    import json
    import socket
    import threading
    import os
    from central_dispatch26 import PublicSigner,service
    name,_,csr,receipt=player
    path=c.state/(name+'.sock')
    uid=os.getuid()
    with c.tx() as db:
        job=c.job(db,name)
    job.pop('prior')
    def deny(data,expected,peer):
        left,right=socket.socketpair()
        with left,right:
            left.sendall(json.dumps(data).encode()+b'\n')
            left.shutdown(socket.SHUT_WR)
            def never(_):
                raise AssertionError('An unauthorised request reached the signer')
            rejected(lambda:service(right,peer,expected,never))
    deny(job,name,uid+1)
    deny(job,'another-device',uid)
    deny(dict(job,role='server'),name,uid)
    deny(dict(job,proof='0'*64),name,uid)
    deny(dict(job,prior='0'*64),name,uid)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(5)
        def operator():
            with listener.accept()[0] as conn:
                service(conn,uid,name,callback)
        t=threading.Thread(target=operator)
        t.start()
        try:
            run_dispatch(c,{player[1]},PublicSigner(path,uid,'client'),None,
                         lambda:c.certificate(csr,receipt) is not None)
        finally:
            t.join(6)
            require(not t.is_alive())
    path.unlink()


def run_dispatch(c,scope,client,host,complete):
    import threading
    import time
    from central_fleet26 import dispatch
    stop=threading.Event()
    worker=threading.Thread(target=dispatch,args=(c,scope,client,host,stop,.1))
    worker.start()
    try:
        deadline=time.monotonic()+10
        while not complete():
            require(worker.is_alive() and time.monotonic()<deadline)
            time.sleep(.05)
    finally:
        stop.set()
        worker.join(timeout=5)
        require(not worker.is_alive())


def migration(c,hosts,players,final,matrix):
    login='player0@example.invalid'
    ident,gid,*_=players[0]
    with c.tx() as db:
        db.execute("INSERT INTO account(login,kind) VALUES(?,'player')",(g.ALIAS,))
        db.execute('DELETE FROM fg_receipt WHERE id=?',(ident,))
        db.execute('DELETE FROM fg_device WHERE id=?',(ident,))
        db.execute('DELETE FROM fg_assignment WHERE gid=?',(gid,))
        db.execute("UPDATE identity SET login=?,expires=? WHERE id=?",(g.ALIAS,trust.now()+15,ident))
        g.event(db,'d16-lab','rotated-2',ident)
        g.event(db,'d16-lab','temporary-resume',ident)
    c.schedule()
    with c.tx() as db:
        db.execute('UPDATE identity SET expires=? WHERE id=?',(trust.now()-1,ident))
        g.event(db,'d16-lab','temporary-unlink',ident)
    matrix([0,1,0,1])
    with patch.multiple(g,SERVER='server-alpha',HOST=hosts[0],SECOND=final[0]):
        with c.tx() as db:
            require(g.stale_timer(db,ident,trust.now()+8*86400)[0]==final[0])
            rejected(lambda:g.stale_timer(db,ident,trust.now()+6*86400))
            db.execute("UPDATE renewal SET prior=? WHERE id=?",('0'*64,ident))
        rejected(lambda:g.bind(c,login))
        with c.tx() as db:
            require(db.execute("UPDATE renewal SET prior=? WHERE id=?",(final[0],ident)).rowcount==1)
        rejected(lambda:g.bind(c,'player1@example.invalid'))
        with c.tx() as db:
            db.execute("INSERT INTO permit VALUES('server-alpha',?)",(g.ALIAS,))
        rejected(lambda:g.bind(c,login))
        with c.tx() as db:
            db.execute("UPDATE identity SET expires=? WHERE id=?",(trust.now()-90,ident))
            db.execute("INSERT INTO audit(at,actor,action,subject) VALUES(?,'d16-lab','temporary-resume',?)",
                       (trust.now()-105,ident))
        g.bind(c,login)
        with c.tx() as db:
            require(not db.execute("SELECT 1 FROM permit WHERE player=?",(g.ALIAS,)).fetchone())
            require(not db.execute("SELECT 1 FROM renewal WHERE id=?",(ident,)).fetchone())
        rejected(lambda:g.bind(c,login))
        matrix([1,1,1,1])
        with c.tx() as db:
            db.execute("INSERT INTO panel_pause VALUES('server-alpha',?,?,?)",(login,trust.now()+30,'test'))
        matrix([0,1,1,1])
        with c.tx() as db:
            db.execute('DELETE FROM panel_pause WHERE player=?',(login,))
            db.execute("DELETE FROM permit WHERE server='server-alpha' AND player=?",(login,))
        matrix([0,1,1,1])
        with c.tx() as db:
            db.execute("INSERT INTO permit VALUES('server-alpha',?)",(login,))
    print('D26 account, issuance, transfer, pause, withdrawal OK')
