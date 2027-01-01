"""D26 Guard. Consume only verified identity records, never CA credentials."""
from pathlib import Path
import os
import secrets
import sys

ROOT=Path(__file__).resolve().parent
BASE=Path('/usr/local/lib/fg-central')
sys.path[:0]=[str(ROOT),str(BASE),str(BASE/'deps/usr/lib/python3/dist-packages')]
from central_network import Network, current, event, one, require, trust

SERVER='server-dynamic'
HOST='2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37'
SECOND='396c8b92cdafd464d87d54929d14b63018f7f1fcc2b8bceacfb169a3bc9c66a0'
ALIAS='pc16-ab6c022b23393ecbeafaee54@device.invalid'
FIRST='ab6c022b23393ecbeafaee5439fc04d7141eb711eb94cb6c118b866263c22a21'


def stale_timer(db,ident,end):
    # D16 used identity.expires for its 15-second lease. The generic clock
    # may have queued a same-key renewal even with weeks left on the cert.
    job=db.execute('SELECT prior,requested FROM renewal WHERE id=?',(ident,)).fetchone()
    if not job:
        return None
    prior,at=job
    require(prior in (FIRST,SECOND) and end>trust.now()+604800)
    tick=one(db,"""SELECT seq FROM audit WHERE actor='clock' AND action='renewal-due'
                AND subject=? AND at BETWEEN ? AND ? ORDER BY seq DESC LIMIT 1""",ident,at,at+1)[0]
    last=one(db,"""SELECT action FROM audit WHERE subject=? AND actor='d16-lab'
        AND action IN ('temporary-link','temporary-resume','temporary-unlink')
        AND seq<? ORDER BY seq DESC LIMIT 1""",ident,tick)[0]
    require(last in ('temporary-link','temporary-resume'))
    rotation=one(db,"SELECT seq FROM audit WHERE subject=? AND actor='d16-lab' AND action='rotated-2'",ident)[0]
    require((prior==FIRST and tick<rotation) or (prior==SECOND and tick>rotation))
    require(not db.execute("SELECT 1 FROM identity WHERE previous=? AND status IN ('pending','approved')",(ident,)).fetchone())
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='roll17'").fetchone():
        require(not db.execute('SELECT 1 FROM roll17 WHERE id=?',(ident,)).fetchone())
    return prior,at


class Guard(Network):
    def admit_identity(self,db,server,client):
        login=client['login']
        # Legacy D12 accounts keep their individual permits. A web account must
        # additionally own the exact client certificate seen by Auth.
        r=db.execute('SELECT gid FROM fg_player WHERE login=?',(login,)).fetchone()
        if r:
            one(db,"""SELECT 1 FROM fg_device d JOIN identity i USING(id)
                JOIN fg_assignment a ON a.gid=d.gid AND a.name=i.id
                JOIN account u ON u.login=i.login
                WHERE d.gid=? AND i.id=? AND u.kind='player' AND i.login=? AND i.role='client'
                AND i.status='active' AND NOT EXISTS
                (SELECT 1 FROM panel_admin WHERE login=i.login)""",r[0],client['id'],login)
            require(not db.execute('SELECT 1 FROM fg_deny WHERE server=? AND login=?',
                                   (server,login)).fetchone())
        super().admit(db,server,login)


def candidate(c,db,login):
    current(db)
    require(c.live(db,SERVER,'server')['fp']==HOST)
    row=one(db,"""SELECT i.* FROM identity i JOIN account a USING(login)
        WHERE i.login=? AND i.fp=? AND i.status='active' AND i.role='client'
        AND i.expires<=? AND a.kind='player' AND a.blocked=0""",ALIAS,SECOND,trust.now())
    require(trust.request('client',row['csr'])==(row['id'],row['proof'],row['kh']))
    bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
    serial,fp,end=trust.certificate(c.public,row,row['cert'],bundle)
    require(fp==SECOND and serial==row['serial'])
    gid=one(db,"""SELECT p.gid FROM fg_player p JOIN player24 USING(login)
        JOIN account a USING(login) JOIN view24 v USING(login)
        WHERE p.login=? AND a.kind='player' AND a.blocked=0 AND v.verifier=p.verifier
        AND v.expires>? AND NOT EXISTS(SELECT 1 FROM panel_admin WHERE login=p.login)
        AND NOT EXISTS(SELECT 1 FROM identity WHERE login=p.login)
        AND NOT EXISTS(SELECT 1 FROM fg_assignment WHERE gid=p.gid)
        AND NOT EXISTS(SELECT 1 FROM fg_device WHERE gid=p.gid)""",login,trust.now()+600)[0]
    orphan=db.execute('SELECT 1 FROM permit WHERE player=? AND server=?',(ALIAS,SERVER)).fetchone()
    if orphan:
        last=one(db,"""SELECT action,at FROM audit WHERE actor='d16-lab' AND subject=?
            ORDER BY seq DESC LIMIT 1""",row['id'])
        require(last['action']=='temporary-resume' and last['at']<=row['expires']<=trust.now()-60)
    for sql,args in [
        ('SELECT 1 FROM permit WHERE player=? OR (player=? AND server<>?)',(login,ALIAS,SERVER)),
        ('SELECT 1 FROM panel_pause WHERE player IN (?,?) AND until>?',(ALIAS,login,trust.now())),
        ('SELECT 1 FROM fg_deny WHERE login IN (?,?)',(ALIAS,login)),
        ('SELECT 1 FROM denied WHERE role=? AND serial=?',('client',serial))]:
        require(not db.execute(sql,args).fetchone())
    c.clear(db,gid,SERVER)
    return row['id'],gid,end,stale_timer(db,row['id'],end),bool(orphan)


def bind(c,login):
    with c.tx() as db:
        ident,gid,end,timer,orphan=candidate(c,db,login)
        if orphan:
            require(db.execute('DELETE FROM permit WHERE server=? AND player=?',(SERVER,ALIAS)).rowcount==1)
            event(db,'operator26','d16-expired-grant-removed',ident)
        if timer:
            require(db.execute('DELETE FROM renewal WHERE id=? AND prior=? AND requested=?',
                               (ident,*timer)).rowcount==1)
            event(db,'operator26','d16-obsolete-timer',ident)
        db.execute('INSERT INTO fg_assignment VALUES(?,?)',(gid,ident))
        db.execute('INSERT INTO fg_device VALUES(?,?,?)',(ident,gid,secrets.token_hex(16)))
        require(db.execute('UPDATE identity SET login=?,expires=? WHERE id=? AND fp=? AND login=?',
                           (login,end,ident,SECOND,ALIAS)).rowcount==1)
        db.execute('INSERT INTO permit VALUES(?,?)',(SERVER,login))
        c.admit_identity(db,SERVER,c.live(db,ident,'client'))
        event(db,'operator26','link-tpm',ident)


def main(action):
    import pwd
    require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
    c=Guard('/var/lib/fg-central',BASE/'public')
    if action=='serve':
        from central_web import run
        return run(c,Path('/run/fg-panel/guard.sock'),27444)
    if action=='bind':
        require(sys.stdin.isatty())
        login=input('Correo exacto del jugador D24 que acaba de ingresar: ').strip().lower()
        with c.tx() as db:
            candidate(c,db,login)
        require(input('Para asociar tu TPM al jugador de esta sesion escribi VINCULAR: ')=='VINCULAR')
        bind(c,login)
    require(action in ('bind','check') and c.policy(HOST,SECOND))
    print('D26 GUARD OK',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1])
    except Exception as e:
        import traceback
        print('D26 STOP',type(e).__name__,traceback.extract_tb(e.__traceback__)[-2].lineno)
        raise SystemExit(1)
