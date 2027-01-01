"""Crash only disposable children. Use the installed Python modules and public fixtures."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

BASE=Path('/usr/local/lib/fg-central')
sys.path.insert(0,str(BASE))
from central_portal import Portal, require, trust
from central_migrate import migrate, fp
from central_web import GuardServer, Policy

PUBLIC=BASE/'public'


def child(path):
    portal=Portal(path,PUBLIC)
    sock=path/'guard.sock'
    if sock.is_socket():
        sock.unlink()
    with GuardServer(str(sock),Policy) as guard:
        guard.portal=portal
        guard.serve_forever()


def exercise(state):
    c=Portal(state,PUBLIC)
    floors={}
    for role in trust.ROLES:
        c.sync(role,trust.fetch(PUBLIC,role))
        with c.tx() as db:
            floors[role]=db.execute('SELECT number FROM trust WHERE role=?',(role,)).fetchone()[0]
        seed=trust.envelope(PUBLIC,role,trust.read(PUBLIC/(role+'.bundle'),4194437))[0]
        print(role,'seed',seed,'current',floors[role],flush=True)
    c.update(PUBLIC/'rc3')
    admin='recover@example.invalid'
    session=c.login(admin,c.bootstrap(admin))
    migrate(c)
    args=dict(server='server-dynamic',player='lab-d8@device.invalid')
    sock=state/'guard.sock'
    def check(name,expected):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(.35)
            conn.connect(str(sock))
            conn.sendall((fp('server')+' '+fp(name)+'\n').encode())
            with conn.makefile('rb') as f:
                require(f.readline()==expected)
    for i in range(3):
        with subprocess.Popen([sys.executable,'-IB',str(BASE/'central_api.py'),
                '--state',str(state),'--public',str(PUBLIC),'serve']) as core:
            with subprocess.Popen([sys.executable,'-IB',__file__,'guard',str(state)]) as guard:
                try:
                    for _ in range(120):
                        require(core.poll() is None and guard.poll() is None)
                        try:
                            with socket.socket(socket.AF_UNIX) as ping:
                                ping.settimeout(.35)
                                ping.connect(str(state/'central.sock'))
                                ping.sendall(b'{}\n')
                                require(ping.recv(64))
                            check('1',b'OK\n')
                            break
                        except (ConnectionRefusedError,FileNotFoundError):
                            time.sleep(.1)
                    else:
                        raise RuntimeError('startup timeout')
                    check('player',b'NO\n' if i==1 else b'OK\n')
                    if i==0:
                        c.action(admin,session,'pause',dict(**args,minutes=5,reason='requested'))
                        check('player',b'NO\n')
                    if i==1:
                        c.action(admin,session,'resume',args)
                        check('player',b'OK\n')
                    print('D13 isolated start',i+1,'OK',flush=True)
                finally:
                    guard.kill()
                    core.kill()
        with c.tx() as db:
            for role in trust.ROLES:
                n,data=db.execute('SELECT number,data FROM trust WHERE role=?',(role,)).fetchone()
                require(n>=floors[role] and data==trust.fetch(PUBLIC,role))
                floors[role]=n
                print(role,'verified after crash',n,flush=True)
            require(db.execute('pragma quick_check').fetchall()[0][0]=='ok')
            require(not db.execute('pragma foreign_key_check').fetchall())


if __name__=='__main__':
    if len(sys.argv)==1:
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp))
    elif sys.argv[1]=='guard':
        path=Path(sys.argv[2]).resolve()
        require(path.parent==Path(tempfile.gettempdir()).resolve() and path.name.startswith('tmp'))
        child(path)
