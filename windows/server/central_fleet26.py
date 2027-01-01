"""Central's scheduler passes validated CSRs to separate operator services."""
import fcntl
import os
import stat
from central_network import current,one,trust,require


def player_cycle(c,signer,allowed):
    def sign(job):
        with c.tx() as db:
            row=c.player_row(db,job['id'])
            require(job==c.job(db,row['id']) and row['gid'] in allowed)
            one(db,"""SELECT 1 FROM player24 p JOIN account a USING(login)
                WHERE p.login=? AND a.kind='player' AND a.blocked=0
                AND NOT EXISTS(SELECT 1 FROM panel_admin WHERE login=p.login)""",row['login'])
        return signer(job)
    return c.cycle(sign)


def host_cycle(c,signer):
    def sign(job):
        with c.tx() as db:
            current(db)
            row=one(db,"""SELECT i.* FROM identity i JOIN link20 l USING(id)
                JOIN account a ON a.login=l.owner
                WHERE i.role='server' AND i.id=? AND i.status='approved' AND i.previous IS NULL
                AND a.kind='owner' AND a.blocked=0 AND l.owner=i.login AND l.proof=i.proof
                AND l.delivered IS NULL AND l.until>?""",job['id'],trust.now())
            addr=[row['ip'],row['game'],row['auth']]
            require(job['address']==addr and job['csr'].encode()==row['csr'] and
                    job['proof']==row['proof'] and trust.request('server',row['csr'],addr)
                    ==(row['id'],row['proof'],row['kh']))
        return signer(job)
    return c.issue_hosts(sign)


def dispatch(c,players,sign_client,sign_host,stop,interval=4):
    """Run in Central with isolated signer callbacks. None disables that role."""
    scope=frozenset(players)
    require(interval>0 and (sign_client is None or scope))
    fd=os.open(c.state/'dispatch26.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode))
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        while not stop.is_set():
            for role,service in (('client',sign_client),('server',sign_host)):
                if service is None or stop.is_set():
                    continue
                try:
                    if role=='client':
                        player_cycle(c,service,scope)
                    else:
                        host_cycle(c,service)
                except Exception as error:
                    print('D26 deferred',role,type(error).__name__,flush=True)
            stop.wait(interval)
    finally:
        os.close(fd)
