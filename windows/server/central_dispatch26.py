"""D26 local issuer bridge. Only public requests and public certificates cross it."""
from pathlib import Path
import json
import os
import signal
import socket
import struct
import stat
import re
import sys
import threading

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_fleet26 import dispatch,one,require,trust,current
from central_auto17 import Auto


class PublicSigner:
    def __init__(self,path,uid,role):
        require(role in ('client','server') and path.is_absolute() and path.resolve()==path)
        self.path,self.uid,self.role=path,uid,role

    def __call__(self,job):
        require(job['role']==self.role and job['prior'] is None)
        name,proof,_=trust.request(self.role,job['csr'].encode(),job['address'])
        require(name==job['id'] and proof==job['proof'])
        payload=json.dumps(dict(role=self.role,id=name,proof=proof,address=job['address'],
                                csr=job['csr']),separators=(',',':')).encode()+b'\n'
        require(len(payload)<=8192)
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(20)
            conn.connect(str(self.path))
            _,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(uid==self.uid)
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
            with conn.makefile('rb') as reply:
                cert=reply.read(16385)
        if cert==b'PENDING\n':
            return None
        require(len(cert)<=16384 and cert.startswith(b'-----BEGIN CERTIFICATE-----'))
        # Central verifies chain, identity, SPKI, scope and CRL before commit.
        return cert


def scope():
    path=Path('/etc/fronchguard/player26.json')
    info=path.lstat()
    require(path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_uid==0
            and not info.st_mode&0o022 and path.parent.stat().st_uid==0
            and not path.parent.stat().st_mode&0o022)
    values=json.loads(trust.read(path,512))
    require(set(values)=={'gid','id'} and re.fullmatch('FG-[0-9a-f]{32}',values['gid'])
            and re.fullmatch('client-[0-9a-f]{32}',values['id']))
    return values


def service(conn,uid,authorized,issue):
    conn.settimeout(20)
    _,peer,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    require(peer==uid)
    with conn.makefile('rb') as stream:
        raw=stream.read(8193)
    require(0<len(raw)<=8192 and raw.endswith(b'\n'))
    job=json.loads(raw)
    require(set(job)=={'role','id','proof','address','csr'} and job['role']=='client'
            and job['address'] is None and job['id']==authorized)
    name,proof,_=trust.request('client',job['csr'].encode('ascii'))
    require(name==authorized and proof==job['proof'])
    cert=issue(dict(job,prior=None))
    if cert is not None:
        require(cert.startswith(b'-----BEGIN CERTIFICATE-----') and len(cert)<=16384)
    conn.sendall(cert or b'PENDING\n')


def operator():
    import pwd
    from central_issuer17 import process
    require(os.getuid()==pwd.getpwnam('fronch').pw_uid and len(sys.argv)==2)
    with socket.socket(fileno=0) as conn:
        require(conn.family==socket.AF_UNIX)
        service(conn,pwd.getpwnam('fgcentral').pw_uid,scope()['id'],lambda job:process(job,allow=True))


def run():
    import pwd
    require(os.getuid()!=0 and len(sys.argv)==1)
    c=Auto('/var/lib/fg-central','/usr/local/lib/fg-central/public')
    approved=scope()
    with c.tx() as db:
        current(db)
        gid=one(db,"""SELECT p.gid FROM fg_player p JOIN player24 USING(login)
            JOIN fg_assignment a ON a.gid=p.gid
            WHERE p.gid=? AND a.name=?""",approved['gid'],approved['id'])[0]
    # No wildcard, host signing, renewal or fallback to a key in the web process.
    signer=PublicSigner(Path('/run/fg-client26/issue.sock'),pwd.getpwnam('fronch').pw_uid,'client')
    done=threading.Event()
    signal.signal(signal.SIGTERM,lambda *_:done.set())
    dispatch(c,{gid},signer,None,done)


if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['--operator']:
        operator()
    else:
        run()
