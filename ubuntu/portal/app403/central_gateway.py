import domain407 as domain
"""D16 Linux candidate. Separate state and Unix sockets, no production fallback."""
import json
import fcntl
import hashlib
import signal
import os
from pathlib import Path
import socket
import sys
import threading
import time
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_public as web
from central_network import Network, require, one, tag
from central_web import GuardServer, Policy

PREFIX='/central/d16/'
STATE=ROOT/'state16'
INSTALLER='FronchGuard-D16.exe'
PIN='432b961f865b93f304fbcedb8053cd981bcee5dbff8f63fcaca93cbf78041643'


def call(name,body):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(str(STATE/name))
        s.sendall(json.dumps(body).encode()+b'\n')
        s.shutdown(socket.SHUT_WR)
        with s.makefile('rb') as stream:
            result=stream.read(16385)
        require(0<len(result)<=16384)
        return result


def mail(login,code,mode):
    require(call('players.sock',dict(login=login,code=code,mode=mode))==b'OK\n')


def issue(job):
    reply=call('issuer.sock',job)
    return None if reply==b'PENDING\n' else reply


class Gateway(web.Web):
    prefix=PREFIX
    ops=('begin','finish','assign','device','certificate','cases','appeal','logout')
    site=web.SITE
    def __init__(self,c,deliver=mail):
        super().__init__(c)
        self.deliver=deliver

    def native(self,op,raw,session):
        if op=='begin':
            login,mode,password,backup=raw.decode().split('\n')
            return self.c.begin(login,mode,password,backup,self.deliver).encode()
        if op=='finish':
            result=self.c.finish(session,raw.decode())
            require(result)
            return '\n'.join(result[k] for k in ('session','gid','backup')).encode()
        if op=='device':
            return self.c.device(session,raw).encode()
        if op=='assign':
            return self.c.assignment(session).encode()
        if op=='logout':
            with self.c.tx() as db:
                login=self.c.player(db,session)['login']
            self.c.logout(login,session)
            return b'OK'
        if op=='certificate':
            return self.c.certificate(raw,session)
        if op=='cases':
            return '\n'.join(f"{r['ref']} | {r['server'] or 'Global'} | {r['reason']} | "
                f"{r['decision'] or ('Apelación pendiente' if r['appeal'] else 'Sin revisión')} | "
                f"{'Retirada' if r['lifted'] else r['until'] or 'Permanente'}"
                for r in self.c.dashboard(session)).encode() or b'Sin sanciones'
        require(op=='appeal')
        ref,message=raw.decode().split('\n')
        return self.c.moderate(session,op,dict(ref=ref,message=message)).encode()

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        if not path.startswith(self.prefix):
            return super().__call__(env,start)
        try:
            if path==PREFIX+INSTALLER:
                require(env['REMOTE_ADDR']=='127.0.0.1' and env['HTTP_HOST']==web.SITE
                        and env['REQUEST_METHOD']=='GET')
                self.limits.check('d16','installer')
                with self.c.tx() as db:
                    web.external.current(db)
                data=web.trust.read(ROOT/INSTALLER,32*1024*1024)
                require(hashlib.sha256(data).hexdigest()==PIN)
                start('200 OK',web.HEADERS+[('Content-Type','application/octet-stream'),
                       ('Content-Disposition','attachment; filename="'+INSTALLER+'"'),
                       ('Content-Length',str(len(data)))])
                return [data]
            require(domain.native_transport(env) and env['HTTP_HOST']==self.site and
                    env['REQUEST_METHOD']=='POST' and env['CONTENT_TYPE']=='application/octet-stream'
                    and 'HTTP_ORIGIN' not in env and 'HTTP_COOKIE' not in env)
            op=path[len(self.prefix):]
            require(op in self.ops)
            self.limits.check('d16',op)
            size=int(env['CONTENT_LENGTH'])
            require(0<size<=4096)
            raw=env['wsgi.input'].read(size)
            require(len(raw)==size)
            result=self.native(op,raw,env.get('HTTP_X_FG_INVITE',''))
            status='200 OK' if result else '202 Accepted'
            result=result or b'pending'
        except Exception:
            status,result='403 Forbidden',b'denied'
        start(status,web.HEADERS+[('Content-Type','application/octet-stream'),('Content-Length',str(len(result)))])
        return [result]


def schedule(c):
    next_sync=0
    while True:
        try:
            if time.monotonic()>=next_sync:
                for role in web.trust.ROLES:
                    c.sync(role,web.trust.fetch(c.public,role))
                next_sync=time.monotonic()+300
            c.cycle(issue)
        except Exception as exc:
            print('D16 cycle deferred',type(exc).__name__,flush=True)
        time.sleep(30)


if __name__=='__main__':
    from waitress import serve
    os.umask(0o077)
    c=Network(STATE,ROOT/'public')
    for role in web.trust.ROLES:
        c.sync(role,web.trust.fetch(c.public,role))
    c.update(c.public/'rc3')
    require(web.trust.release(c.public/'rc4')[0]==web.trust.RC4)
    app=Gateway(c)
    lock=(STATE/'gateway.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if (STATE/'guard.sock').is_socket():
        (STATE/'guard.sock').unlink()
    def stop(*_):
        raise SystemExit()
    signal.signal(signal.SIGTERM,stop)
    guard=GuardServer(str(STATE/'guard.sock'),Policy)
    guard.portal=c
    threading.Thread(target=guard.serve_forever,daemon=True).start()
    threading.Thread(target=schedule,args=(c,),daemon=True).start()
    try:
        serve(app,host='127.0.0.1',port=27446,threads=4,connection_limit=24,
              channel_timeout=15,max_request_body_size=16384,expose_tracebacks=False)
    finally:
        guard.shutdown()
        guard.server_close()
        (STATE/'guard.sock').unlink(missing_ok=True)
