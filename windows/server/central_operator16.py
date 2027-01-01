"""Attended activation of a single D16 lab issuance. No PKI data exported."""
import sys
import os
import socket
import threading
import subprocess
import tempfile
import json
import base64
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_pipe16 as pc
from central_network import require,trust,one,token,tag,event
from central_rotation import BASE
import central_provider as provider
from central_migrate import fp

TOOLS=Path.home()/'fronchguard-experiments/v031f2e3b/pki-lab'


def job_allowed(c,job,recipient):
    provider.check(job,job['proof'],TOOLS)
    require(job['role']=='client' and job['prior'] is None and recipient)
    with c.tx() as db:
        row=one(db,"""SELECT p.gid FROM fg_player p JOIN fg_device d USING(gid)
           JOIN identity i ON i.id=d.id JOIN fg_assignment a ON a.gid=p.gid
           JOIN account u ON u.login=p.login
           WHERE p.login=? AND i.login=p.login AND u.blocked=0 AND a.name=i.id
           AND i.id=? AND i.status='approved' AND i.proof=? AND i.csr=?""",
           recipient,job['id'],job['proof'],job['csr'].encode())
        c.clear(db,row[0],None)


def process(c,job,recipient):
    job_allowed(c,job,recipient)
    with tempfile.TemporaryDirectory() as tmp:
        out=Path(tmp)
        result=provider.process(job,TOOLS,BASE/'authority',out,job['proof'],operator_issue=True)
        require(result=='EXPORTED')
        return trust.read(out/(job['proof']+'-new.crt'),16384)


def run():
    require(sys.stdin.isatty() and sys.stdout.isatty())
    c=pc.init()
    pc.bootstrap(c)
    if input('Escribi AUTORIZAR para alta unica, correo al administrador y permiso temporal de laboratorio: ')!='AUTORIZAR':
        return
    subprocess.run(['sudo','-v'],check=True)
    code=trust.read(ROOT/'central_bridge16.py').decode()
    bridge=subprocess.Popen(['sudo','-n','-u','fgcentral','--','/usr/bin/python3','-IB','-u','-c',code],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    require(bridge.stdout.readline()==b'READY\n')
    lock=threading.Lock()
    def send(**args):
        with lock:
            bridge.stdin.write(json.dumps(args).encode()+b'\n')
            bridge.stdin.flush()
            reply=bridge.stdout.readline().decode().strip()
            require(reply)
            return reply
    path=pc.STATE/'players.sock'
    box=socket.socket(socket.AF_UNIX)
    box.bind(str(path))
    box.listen(1)
    recipient=[]
    def receive():
        while True:
            try:
                conn,_=box.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(4)
                    req=json.loads(conn.makefile('rb').readline(1024))
                    require(not recipient or recipient[0]==req['login'])
                    require(send(op='mail',login=req['login'],code=req['code'])=='SENT')
                    recipient[:]=[req['login']]
                    conn.sendall(b'OK\n')
                    print('D16 MAIL OK',flush=True)
                except Exception as e:
                    print('D16 mail rejected',type(e).__name__,flush=True)
    threading.Thread(target=receive,daemon=True).start()
    print('D16 OPERATOR READY',flush=True)
    deadline=time.monotonic()+1700
    client=None
    issued=False
    last=0
    try:
        while time.monotonic()<deadline and not (pc.STATE/'stop').exists():
            if recipient and not client:
                def issue(job):
                    nonlocal issued
                    require(not issued)
                    cert=process(c,job,recipient[0])
                    issued=True
                    return cert
                c.cycle(issue)
                with c.tx() as db:
                    row=db.execute("""SELECT i.*,d.gid FROM identity i JOIN fg_device d USING(id)
                        WHERE i.login=? AND i.status='active'""",(recipient[0],)).fetchone()
                if row:
                    require(c.policy(fp('server'),row['fp']))
                    require(send(op='link',id=row['id'],login=row['login'],proof=row['proof'],fp=row['fp'],
                        csr=base64.b64encode(row['csr']).decode(),cert=base64.b64encode(row['cert']).decode())=='LINKED')
                    client=row
                    print('D16 ACTIVE',flush=True)
            if client:
                try:
                    allowed=c.policy(fp('server'),client['fp'])
                except ValueError:
                    allowed=False
                result=send(op='tick',allow=allowed,login=client['login'])
                require(result.startswith('SEEN '))
                seen=int(result.split()[1])
                if seen!=last:
                    last=seen
                    print('D16 LIVE',last,flush=True)
                with c.tx() as db:
                    db.execute('CREATE TABLE IF NOT EXISTS lab_status(at INTEGER, seen INTEGER, allowed INTEGER)')
                    db.execute('DELETE FROM lab_status')
                    db.execute('INSERT INTO lab_status VALUES(?,?,?)',(trust.now(),seen,int(allowed)))
            time.sleep(2)
    finally:
        box.close()
        path.unlink(missing_ok=True)
        bridge.stdin.close()
        require(bridge.wait(timeout=10)==0)
        print('D16 UNLINKED')


if __name__=='__main__':
    run()
