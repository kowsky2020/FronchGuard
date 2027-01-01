"""D19, restricted LAN. Three separate service accounts. No operational CA."""
import sys
import os
import socket
import socketserver
import json
import time
import struct
import pwd
import ssl
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
IP='192.0.2.10'
HOST=IP+':27448'
PEER='192.168.100.37'
LAB='fg22' if ROOT==Path('/opt/fg22') else 'fg19'
CA=f'/run/{LAB}ca/issuer.sock'
CORE=f'/run/{LAB}core/accounts.sock'
STATE=Path(os.getenv('STATE_DIRECTORY','/nonexistent'))
LIMIT=32768
OPS=('begin','finish','assign','device','certificate','version','due','rotate','logout','cases','appeal')


def require(ok):
    if not ok:
        raise ValueError()


def rpc(path,op,arg):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(36)
        s.connect(path)
        s.sendall(json.dumps([op,arg]).encode()+b'\n')
        s.shutdown(socket.SHUT_WR)
        ok,result=json.loads(s.makefile('rb').readline(LIMIT))
        require(ok)
        return result


def serve(path,peer,process):
    uid=pwd.getpwnam(peer).pw_uid
    class Handler(socketserver.StreamRequestHandler):
        timeout=40
        def handle(self):
            try:
                require(struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==uid)
                op,arg=json.loads(self.rfile.readline(LIMIT))
                out=[True,process(op,arg)]
            except Exception as exc:
                print('Request declined',type(exc).__name__,flush=True)
                out=[False,None]
            self.wfile.write(json.dumps(out).encode()+b'\n')
    class Local(socketserver.UnixStreamServer):
        def handle_error(self,*_): pass
    Path(path).unlink(missing_ok=True)
    with Local(path,Handler) as server:
        os.chmod(path,0o660)
        server.serve_forever()


def issuer():
    import sqlite3
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as enc
    from central_ephemeral18 import Authority,PEM
    from central_auto17 import trust
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    class Persistent(Authority):
        def __init__(self):
            self.keys={}
            self.roots={}
            for role in ('client','server'):
                self.keys[role]=enc.load_pem_private_key((creds/role).read_bytes(),None)
                self.roots[role]=x509.load_pem_x509_certificate((ROOT/(role+'-ca.crt')).read_bytes())
                require(self.keys[role].public_key()==self.roots[role].public_key())
            self.signer=enc.load_pem_private_key((creds/'updates').read_bytes(),None)
            self.db=sqlite3.connect(STATE/'history.sqlite')
            self.db.executescript("""PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY,proof TEXT UNIQUE,job TEXT,crt BLOB);
             CREATE TABLE IF NOT EXISTS sequence(id INTEGER PRIMARY KEY CHECK(id=1),n INTEGER);
             INSERT OR IGNORE INTO sequence VALUES(1,0);""")
            self.restore()

        def restore(self):
            self.number=self.db.execute('SELECT n FROM sequence').fetchone()[0]
            self.issued={}
            self.heads={}
            self.revoked=[]
            for proof,job,crt in self.db.execute('SELECT proof,job,crt FROM history ORDER BY seq'):
                cert=x509.load_pem_x509_certificate(crt)
                cert.verify_directly_issued_by(self.roots['client'])
                self.restore_client(proof,json.loads(job),cert)

        def dispatch(self,op,arg):
            require(op in ('issue','roots','counts','bundle'))
            try:
                with self.db:
                    self.db.execute('BEGIN IMMEDIATE')
                    previous=len(self.issued)
                    out=super().handle(op,arg)
                    if len(self.issued)!=previous:
                        self.db.execute('INSERT INTO history(proof,job,crt) VALUES(?,?,?)',
                                        (arg['proof'],json.dumps(arg),out.encode()))
                    if op=='bundle':
                        self.db.execute('UPDATE sequence SET n=?',(self.number,))
                if op=='issue':print('Issuer totals',len(self.issued),len(self.revoked),flush=True)
                return out
            except Exception:
                self.restore()
                raise
    serve(CA,LAB+'core',Persistent().dispatch)


def accounts():
    from central_auto17 import Auto,Gateway,trust,digest
    from central_mail18 import request,pin,ADMIN
    from central_service17 import release
    pub=STATE/'public'
    pub.mkdir(exist_ok=True)
    roots=rpc(CA,'roots',None)
    for name in ('client-ca.crt','server-ca.crt','updates.pub'):
        data=bytes.fromhex(roots[name])
        require(data==(ROOT/name).read_bytes())
        (pub/name).write_bytes(data)
        trust.PINS[name]=digest(data)
    if LAB=='fg22':
        from central_open21 import OpenCentral
        c=OpenCentral(STATE,pub)
    else:
        c=Auto(STATE,pub)
    def sync(role):
        c.sync(role,bytes.fromhex(rpc(CA,'bundle',role)))
    for role in trust.ROLES:
        sync(role)
    c.update(ROOT/'public/rc3')
    app=Gateway(c,HOST,release(),request)
    def sign(job):
        cert=rpc(CA,'issue',job).encode()
        if job['prior']:
            sync('client')
        return cert
    def schedule():
        next_sync=time.monotonic()+3600
        while True:
            try:
                if time.monotonic()>=next_sync:
                    for role in trust.ROLES:sync(role)
                    next_sync=time.monotonic()+3600
                if c.cycle(sign): print('Certificate committed',flush=True)
            except Exception as exc:
                print('Cycle deferred',type(exc).__name__,flush=True)
            time.sleep(2)
    def dispatch(op,arg):
        ticket,body=arg
        require(op in OPS and len(ticket)==64 and 0<len(body.encode())<=4096)
        app.limits.check('lab',op)
        if op=='begin':
            fields=body.split('\n')
            require(pin(fields[0])==ADMIN and fields[1] in ('new','login','recover'))
        data=app.native(op,body.encode(),ticket)
        if op in ('finish','certificate','due','rotate') and data:
            print(LAB,'success',op,flush=True)
        return data.decode() if data else None
    threading.Thread(target=schedule,daemon=True).start()
    serve(CORE,LAB+'web',dispatch)


def frontend():
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(ROOT/'https.crt',creds/'https')
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            status,data=403,b'denied'
            try:
                op=self.path.removeprefix('/central/d19/')
                require(self.path=='/central/d19/'+op and op in OPS and self.headers['Host']==HOST)
                require(self.headers['Content-Type']=='application/octet-stream')
                require(all(k not in self.headers for k in ('Cookie','Origin','Transfer-Encoding')))
                n=int(self.headers['Content-Length'])
                require(0<n<=4096)
                raw=self.rfile.read(n)
                require(len(raw)==n)
                result=rpc(CORE,op,[self.headers['X-FG-Invite'],raw.decode()])
                status,data=(200,result.encode()) if result else (202,b'pending')
            except Exception:pass
            self.send_response(status)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    class Server(ThreadingHTTPServer):
        def verify_request(self,request,address):
            return address[0]==PEER
        def finish_request(self,request,address):
            request.settimeout(40)
            with ctx.wrap_socket(request,server_side=True) as tls:
                super().finish_request(tls,address)
        def handle_error(self,*_): pass
    Server((IP,27448),Handler).serve_forever()


if __name__=='__main__':
    os.umask(0o077)
    require(pwd.getpwuid(os.getuid()).pw_name==LAB+sys.argv[1])
    {'ca':issuer,'core':accounts,'web':frontend}[sys.argv[1]]()
