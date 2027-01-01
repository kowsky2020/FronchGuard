"""Private D10 API. Local JSON lines, one operation per Unix connection."""
import argparse
import base64
import binascii
import json
import logging
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import stat
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cryptography.exceptions import InvalidSignature
from central import Central, trust, require, event
from d9 import digest

API = ('register','login','enroll','status','grant','decision','version')
OPERATOR = ('invite','approve','revoke','block','health','jobs')
MAX = 16384


def refresh(c, online=True):
    for role in trust.ROLES:
        try:
            data = trust.fetch(c.public,role) if online else trust.read(c.public/(role+'.bundle'),4194437)
            c.sync(role,data,bootstrap=not online)
        except Exception as exc:
            logging.warning("sync %s %s",role,type(exc).__name__)
            if not online:
                with c.tx() as db:
                    if not db.execute('SELECT 1 FROM trust WHERE role=?',(role,)).fetchone():
                        raise
    c.schedule()


def reconcile(c):
    # The CA boundary is a public job and a signed certificate, never a key.
    out = c.state/'out'
    incoming = c.state/'in'
    for folder in (out,incoming):
        folder.mkdir(mode=0o700,exist_ok=True)
        require(not folder.is_symlink())
    expected = set()
    for job in c.jobs():
        stem = job['proof']+'-'+(job['prior'] or 'new')
        request = out/(stem+'.json')
        result = incoming/(stem+'.crt')
        if result.exists():
            try:
                c.publish(job['id'], trust.read(result,16384))
                result.unlink()
                continue
            except (ValueError, InvalidSignature, OSError, sqlite3.Error):
                logging.warning("provider response rejected for %s",job['id'])
        expected.add(request)
        data = json.dumps(job,sort_keys=True).encode()
        if not request.exists() or trust.read(request)!=data:
            tmp = request.with_suffix('.tmp')
            tmp.write_bytes(data)
            os.replace(tmp,request)
    for stale in out.glob('*.json'):
        if stale not in expected:
            stale.unlink()


def maintenance(c,stop):
    next_sync=0
    while not stop.is_set():
        try:
            if time.monotonic()>=next_sync:
                refresh(c)
                next_sync=time.monotonic()+180
            reconcile(c)
        except Exception as exc:
            logging.error("maintenance failed %s",type(exc).__name__)
        stop.wait(10)


def dispatch(c, message):
    require(isinstance(message,dict) and set(message)=={'v','action','args'} and message['v']==1)
    action, args = message['action'],message['args']
    require(isinstance(args,dict))
    if action in API:
        return getattr(c,action)(**args)
    if action=='chunk':
        version=c.version(args['session'],args['manifest'])
        require(not version['required'])
        name,offset=args['file'],args['offset']
        require(name in (*trust.FILES,'fg-release.tsv','fg-release.sig')
                and type(offset) is int and offset>=0)
        # Published folder is read-only to the server. Clients independently verify the result.
        require(version['manifest'] in (trust.RC3,trust.RC4))
        path=c.public/('rc4' if version['manifest']==trust.RC4 else 'rc3')/name
        require(not path.is_symlink() and offset<path.stat().st_size)
        with path.open('rb') as stream:
            stream.seek(offset)
            data=stream.read(65536)
            return dict(data=base64.b64encode(data).decode(),end=not stream.read(1))
    raise ValueError('unsupported operation')


def strict(pairs):
    result=dict(pairs)
    require(len(result)==len(pairs))
    return result


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            data=self.rfile.readline(MAX+1)
            require(len(data)<=MAX and data.endswith(b'\n'))
            args=json.loads(data,object_pairs_hook=strict)
            result=dispatch(self.server.central,args)
            reply={'ok':True,'result':result}
        except Exception:
            # Avoid returning parsing details, subject identifiers or secrets.
            reply={'ok':False,'error':'denied'}
        self.wfile.write(json.dumps(reply,separators=(',',':')).encode()+b'\n')


class Local(socketserver.UnixStreamServer):
    request_queue_size=32

    def handle_error(self, request, client_address):
        logging.warning('local connection interrupted')


def call(path,action,**args):
    data=json.dumps(dict(v=1,action=action,args=args)).encode()+b'\n'
    require(len(data)<=MAX)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(path))
        sock.sendall(data)
        with sock.makefile('rb') as stream:
            reply=json.loads(stream.readline(100000))
        require(reply['ok'])
        return reply['result']


def stage(path,session,target,installed=''):
    """Download a verified candidate next to the old version. Never launch a binary."""
    import tempfile
    ver=call(path,'version',session=session,installed=installed)
    if not ver['required']:
        return None
    manifest=ver['manifest']
    require(manifest in trust.RELEASES)
    dest=Path(target)/('release-'+manifest)
    if dest.exists():
        require(not dest.is_symlink() and trust.release(dest)[0]==manifest)
        return dest
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        candidate=Path(tmp)/'candidate'
        candidate.mkdir(mode=0o700)
        for name in ('fg-release.tsv','fg-release.sig',*trust.FILES):
            with (candidate/name).open('xb') as f:
                while True:
                    part=call(path,'chunk',session=session,manifest=manifest,file=name,offset=f.tell())
                    data=base64.b64decode(part['data'],validate=True)
                    require(data and f.tell()+len(data)<=256*1024*1024)
                    f.write(data)
                    if part['end']:
                        break
        require(trust.release(candidate)[0]==manifest)
        candidate.rename(dest)
    return dest


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path('/nonexistent/d407-disabled'))
    parser.add_argument('--public',type=Path,default=Path('/nonexistent/d407-disabled/public'))
    parser.add_argument('action',choices=['serve','request','stage',*OPERATOR])
    opt=parser.parse_args()
    path=opt.state/'central.sock'
    if opt.action in ('request','stage'):
        args=json.load(sys.stdin,object_pairs_hook=strict)
        if opt.action=='request':
            print(json.dumps(call(path,**args)))
        else:
            print(stage(path,**args))
        return
    c=Central(opt.state,opt.public)
    if opt.action!='serve':
        args={} if opt.action in ('health','jobs') else json.load(sys.stdin,object_pairs_hook=strict)
        print(json.dumps(getattr(c,opt.action)(**args)))
        return
    import fcntl
    lock=(c.state/'service.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    c.update(c.public/'rc3')
    refresh(c,False)
    refresh(c)
    reconcile(c)
    if path.exists():
        require(stat.S_ISSOCK(path.lstat().st_mode))
        path.unlink()
    stop=threading.Event()
    with Local(str(path),Handler) as server:
        server.central=c
        os.chmod(path,0o600)
        thread=threading.Thread(target=maintenance,args=(c,stop),daemon=True)
        thread.start()
        try:
            server.serve_forever()
        finally:
            stop.set()
            thread.join(12)
            path.unlink(missing_ok=True)


if __name__=='__main__':
    main()
