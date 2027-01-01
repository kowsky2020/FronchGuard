"""Resume a short-lived grant for the existing laboratory certificate."""
import fcntl
import base64
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_pipe16 as pc
from central_network import require,trust,one
from central_migrate import fp
from central_bridge16 import LAB_FIRST


def run():
    require(sys.stdin.isatty())
    c=pc.init()
    lock=(pc.STATE/'resume.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    args={}
    finish=pc.STATE/'finish-resume'
    pin=LAB_FIRST
    if sys.argv[1:]==['rotated']:
        from central_roll16 import verify
        row=verify(c)
        pin=row['fp']
        args={k:base64.b64encode(row[k]).decode() for k in ('csr','cert')}
        finish=pc.STATE/'finish-rotated'
    require(not finish.exists())
    with c.tx() as db:
        row=one(db,"SELECT * FROM fg_device JOIN identity USING(id) WHERE fp=?",pin)
        c.live(db,row['id'],'client')
        require(one(db,'SELECT at FROM lab_status')[0]<trust.now()-20)
    require(c.policy(fp('server'),pin))
    subprocess.run(['sudo','-v'],check=True)
    code=trust.read(ROOT/'central_bridge16.py').decode()
    child=subprocess.Popen(['sudo','-n','-u','fgcentral','--','/usr/bin/python3','-IB','-u','-c',code],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    def send(**args):
        child.stdin.write(json.dumps(dict(login=row['login'],**args)).encode()+b'\n')
        child.stdin.flush()
        return child.stdout.readline().decode().strip()
    try:
        require(child.stdout.readline()==b'READY\n')
        require(send(op='resume',fp=pin,**args)=='LINKED')
        print('D16 RESUMED',flush=True)
        end=time.monotonic()+1680
        sync_at=time.monotonic()+300
        while time.monotonic()<end and not finish.exists():
            if time.monotonic()>=sync_at:
                for role in trust.ROLES:
                    c.sync(role,trust.fetch(c.public,role))
                sync_at=time.monotonic()+300
            try:
                allowed=c.policy(fp('server'),pin)
            except ValueError:
                allowed=False
            reply=send(op='tick',allow=allowed)
            require(reply.startswith('SEEN '))
            with c.tx() as db:
                db.execute('UPDATE lab_status SET at=?,seen=?,allowed=?',
                    (trust.now(),int(reply.split()[1]),int(allowed)))
            time.sleep(2)
    finally:
        child.stdin.close()
        require(child.wait(timeout=10)==0)
        print('D16 UNLINKED')


if __name__=='__main__':
    run()
