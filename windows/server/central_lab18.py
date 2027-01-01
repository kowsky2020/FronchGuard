"""Disposable end-to-end issuer and forced-exit tests. No access to existing accounts or PKI."""
from pathlib import Path
import contextlib
import tempfile
import os
import sys
import subprocess
import json
import io
import secrets
from cryptography.exceptions import InvalidSignature
import signal
import resource
import socket
import threading
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_auto17 import Auto,Gateway,require,trust,digest
from central_issuer17 import cycle
from central_service17 import release
import central_mail18 as mail
from central_delivery16 import message


@contextlib.contextmanager
def agent(role):
    script='central_sim20.py' if role.startswith('d20-') else 'central_ephemeral18.py'
    with subprocess.Popen([sys.executable,'-IB',str(ROOT/script),role.removeprefix('d20-')],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,close_fds=True,cwd='/') as child:
        def call(op,data=None):
            child.stdin.write(json.dumps([op,data]).encode()+b'\n')
            child.stdin.flush()
            ok,result=json.loads(child.stdout.readline(32768))
            if not ok:
                raise ValueError(result)
            return result
        try:
            yield call
        finally:
            child.stdin.close()
            require(child.wait(timeout=10)==0)


def rejected(fn,expected=ValueError):
    try: fn()
    except expected: return
    raise AssertionError('unexpected acceptance')


def interrupt(fn):
    pid=os.fork()
    if pid==0:
        try:
            fn()
        except Exception:
            os._exit(71)
        os._exit(72)
    _,status=os.waitpid(pid,0)
    require(os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL)


def die():
    os.kill(os.getpid(),signal.SIGKILL)


def run(tmp,ca,device):
    public=tmp/'public'
    public.mkdir()
    state=tmp/'state'
    # Private interpreter, only temporary public pins. No mutation of installed trust files.
    for name,encoded in ca('roots').items():
        require(name in ('updates.pub','server-ca.crt','client-ca.crt'))
        data=bytes.fromhex(encoded)
        require(digest(data)!=trust.PINS[name])
        (public/name).write_bytes(data)
        trust.PINS[name]=digest(data)
    def reopen():
        return Auto(state,public)
    c=reopen()
    for role in trust.ROLES:
        c.sync(role,bytes.fromhex(ca('bundle',role)))
    c.update(ROOT/'public/rc3')
    inbox=[]
    app=Gateway(c,'central.example.invalid',release(),lambda login,code,mode:inbox.append(code))
    login='test18@example.invalid'
    ticket=app.native('begin',(login+'\nnew\n'+secrets.token_hex(24)+'\n').encode(),'0'*64)
    session,gid,_=app.native('finish',inbox.pop().encode(),ticket.decode()).decode().split('\n')
    name=app.native('assign',b'-',session).decode()
    csr=device('first',dict(name=name)).encode()
    receipt=app.native('device',csr,session).decode()
    require(c.certificate(csr,receipt) is None)
    def issue(job):
        return ca('issue',job).encode()
    # Death between first signature and commit, with a separately running issuer.
    def lost(job):
        issue(job)
        die()
    interrupt(lambda:reopen().cycle(lost))
    require(ca('counts')==[1,0])
    c=reopen()
    require(c.cycle(issue)==1 and c.cycle(issue)==0)
    old=c.certificate(csr,receipt)
    require(old and c.due(receipt,csr)==b'rotate')
    require(ca('counts')==[1,0])
    print('D18 NEW signed, first reply lost, recovered without reissuing',flush=True)
    raw=device('rotate',dict(name=name,cert=old.decode())).encode()
    newcsr=raw.split(b'\n',1)[1]
    require(c.rotate(receipt,raw) is None)
    rejected(lambda:c.rotate('0'*64,raw))
    rejected(lambda:c.rotate(receipt,raw+b' '))
    with c.tx() as db:
        job=c.job(db,name)
    rejected(lambda:issue(dict(job,prior='0'*64)))
    rejected(lambda:issue(dict(job,role='server')))
    interrupt(lambda:reopen().cycle(lost))
    require(ca('counts')==[2,1])
    c=reopen()
    cert=issue(job)
    require(cert!=old)
    rejected(lambda:c.complete(job,cert))
    require(c.rotate(receipt,raw) is None)
    print('D18 ROTATED signed, interrupted before CRL, delivery held',flush=True)
    with c.tx() as db:
        stale=db.execute("SELECT data FROM trust WHERE role='client'").fetchone()[0]
    fresh=bytes.fromhex(ca('bundle','client'))
    rejected(lambda:c.sync('client',fresh[:-1]+bytes([fresh[-1]^1])),InvalidSignature)
    def after_crl():
        central=reopen()
        def publish():
            central.sync('client',fresh)
            die()
        with patch('central_issuer17.fresh',return_value=stale):
            cycle(central,issue,publish)
    interrupt(after_crl)
    c=reopen()
    rejected(lambda:c.sync('client',stale))
    rejected(lambda:c.certificate(csr,receipt))
    require(c.rotate(receipt,raw) is None)
    # Kill within the transaction after writes but before the commit.
    def before_commit():
        with patch('central_auto17.event',side_effect=lambda *_:die()):
            reopen().complete(job,cert)
    interrupt(before_commit)
    c=reopen()
    require(c.rotate(receipt,raw) is None)
    def lost_ack():
        with patch('central_issuer17.fresh',return_value=fresh):
            require(cycle(reopen(),issue,lambda:require(False))==1)
        die()
    interrupt(lost_ack)
    c=reopen()
    require(c.rotate(receipt,raw)==cert and c.certificate(newcsr,receipt)==cert)
    require(c.due(receipt,newcsr)==b'current' and c.cycle(issue)==0)
    rejected(lambda:c.certificate(csr,receipt))
    rejected(lambda:c.rotate(receipt,raw+b'\n'))
    with c.tx() as db:
        require(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok')
        require(not db.execute('PRAGMA foreign_key_check').fetchall())
        require(db.execute('SELECT gid,id FROM fg_device').fetchall()[0][:]==(gid,name))
        for table in ['fg_device','fg_player','done17']:
            require(db.execute('SELECT count(*) FROM '+table).fetchone()[0]==1)
        require(db.execute('SELECT count(*) FROM roll17').fetchone()[0]==0)
        require(db.execute("SELECT count(*) FROM denied WHERE role='client'").fetchone()[0]==1)
    require(ca('counts')==[2,1])
    print('D18 CRASH OK 5 forced exits, 2 issued, 1 revoked, 1 device, queue empty',flush=True)


def mailtest(tmp):
    # No Internet. Exercise the real JSON socket and MIME formatter with synthetic values.
    dest='player@example.invalid'
    sender='fg-example-2@example.invalid'
    endpoints=[]
    with patch.object(mail,'ADMIN',mail.pin(dest)),patch.object(mail,'SOCK',str(tmp/'mail.sock')):
        # Run the actual systemd handler with a synthetic SMTP credential.
        folder=tmp/'fake'
        folder.mkdir()
        (folder/'player-smtp').write_text(json.dumps(dict(sender=sender,recipient=dest,password='vraknyd')))
        def dispatch(to,code,mode):
            packet=json.dumps(dict(login=to,code=code,mode=mode)).encode()
            with patch.object(sys,'stdin',io.TextIOWrapper(io.BytesIO(packet))),contextlib.redirect_stdout(io.StringIO()) as out:
                mail.send()
                require(out.getvalue()=='OK\n')
        with patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(folder)),patch('central_mail.gmail') as smtp:
            rejected(lambda:dispatch('blocked@example.invalid','00000000','login'))
            rejected(lambda:dispatch(dest,'wrong','new'))
            smtp.assert_not_called()
            dispatch(dest,'00000000','recover')
            smtp.assert_called_once()
            require(str(smtp.call_args.args[1]['To'])==dest)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(mail.SOCK)
            sock.listen(1)
            sock.settimeout(5)
            def accept():
                for _ in range(3):
                    conn,_=sock.accept()
                    with conn:
                        data=json.loads(conn.makefile('rb').read(2049))
                        mail.validate(sender,data['login'])
                        msg=message(sender,data)
                        require(str(msg['To'])==dest and str(msg['From'])==sender)
                        endpoints.append(data['mode'])
                        conn.sendall(b'OK\n')
            thread=threading.Thread(target=accept,daemon=True)
            thread.start()
            rejected(lambda:mail.request('other@example.invalid','00000000','new'))
            for mode in ('new','recover','login'):
                mail.request(dest,'00000000',mode)
            thread.join(6)
            require(endpoints==['new','recover','login'])
    print('D18 MAIL LOCAL OK three modes, foreign recipient denied')


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    require(os.getuid()!=0)
    with tempfile.TemporaryDirectory() as folder:
        tmp=Path(folder)
        with agent('ca') as ca,agent('device') as device:
            run(tmp,ca,device)
        mailtest(tmp)
