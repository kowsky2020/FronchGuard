"""D11 private Tailscale Serve backend. No direct TLS termination or PKI access."""
from pathlib import Path
import collections
import json
import logging
import os
import re
import socketserver
import sqlite3
import sys
import threading
import time

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_portal import Portal, ORIGIN, HOST, LOGIN, trust, require, member, digest, one
INSTALLER='FronchGuard-D12-Beta.zip'
ZIP_SHA='ae531fff850334086460bb53cc6f10a04750dc0ae3920d492501803ba33460fc'
from central_api import strict
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

COOKIE='__Secure-fg11'
HEADERS=[
    ('Cache-Control','private, no-store'),
    ('Referrer-Policy','no-referrer'),
    ('X-Content-Type-Options','nosniff'),
    ('X-Frame-Options','DENY'),
    ('Permissions-Policy','microphone=(), camera=(), geolocation=()'),
    ('Content-Security-Policy',"default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
]
STATIC={'/':('central.html','text/html'),'/panel.css':('central.css','text/css'),
        '/panel.js':('central.js','text/javascript')}


class Limits:
    def __init__(self):
        self.hits=collections.OrderedDict()
        self.lock=threading.Lock()

    def check(self,login,operation):
        key=(login,operation)
        minute=int(time.monotonic()//60)
        with self.lock:
            old,count=self.hits.get(key,(minute,0))
            count=count+1 if old==minute else 1
            self.hits[key]=(minute,count)
            self.hits.move_to_end(key)
            if len(self.hits)>4096:
                self.hits.popitem(last=False)
            require(count<=({'login':10,'register':6,'device':15,'installer':4}.get(operation,80)))


class Panel:
    def __init__(self,central):
        self.c=central
        self.limits=Limits()

    def __call__(self,env,start):
        def send(data,status='200 OK',mime='application/json',cookie=None):
            content=data if isinstance(data,bytes) else json.dumps(data,separators=(',',':')).encode()
            headers=HEADERS+[('Content-Type',mime),('Content-Length',str(len(content)))]
            if cookie is not None:
                headers.append(('Set-Cookie',f'{COOKIE}={cookie}; Path=/central/; Secure; HttpOnly; SameSite=Strict; Max-Age={900 if cookie else 0}'))
            start(status,headers)
            return [content]
        try:
            require(env['REMOTE_ADDR']=='127.0.0.1' and env['HTTP_HOST'] in (HOST,HOST+':443'))
            login=env.get('HTTP_TAILSCALE_USER_LOGIN','').lower()
            require(len(login)<=254 and re.fullmatch(LOGIN,login))
            path=env['PATH_INFO']
            if path=='/central':
                start('303 See Other',HEADERS+[('Location','/central/'),('Content-Length','0')])
                return [b'']
            if path.startswith('/central/'):
                path=path[len('/central'):]
            if env['REQUEST_METHOD']=='GET':
                if path in STATIC:
                    file,mime=STATIC[path]
                    return send((ROOT/file).read_bytes(),mime=mime+'; charset=utf-8')
                if path in ('/version','/v12/version'):
                    self.limits.check(login,'version')
                    versions=self.c.health()['version']
                    require(len(versions)==1 and versions[0]['expires']>trust.now()
                            and versions[0]['manifest']==trust.RC3 and versions[0]['protocol']==9)
                    if path=='/v12/version':
                        require(trust.release(self.c.public/'rc4')[0]==trust.RC4)
                        return send(trust.RC4.encode(),mime='text/plain')
                    return send(versions[0]['manifest'].encode(),mime='text/plain')
                if path.startswith(('/release/','/v12/release/')):
                    preview=path.startswith('/v12/')
                    name=path[len('/v12/release/' if preview else '/release/'):]
                    require(name in ('fg-release.tsv','fg-release.sig',*trust.FILES))
                    self.limits.check(login,'release')
                    folder=self.c.public/('rc4' if preview else 'rc3')
                    require(trust.release(folder)[0]==(trust.RC4 if preview else trust.RC3))
                    return send(trust.read(folder/name,256*1024*1024),mime='application/octet-stream')
                return send({},'404 Not Found')
            require(env['REQUEST_METHOD']=='POST')
            n=int(env['CONTENT_LENGTH'])
            require(0<n<=12288)
            raw=env['wsgi.input'].read(n)
            require(len(raw)==n)
            if path=='/device':
                self.limits.check(login,'device')
                require(env['CONTENT_TYPE']=='application/pkcs10' and 'HTTP_ORIGIN' not in env)
                cert=self.c.bind(login,env['HTTP_X_FG_INVITE'],raw)
                return send(cert or b'pending','200 OK' if cert else '202 Accepted','application/octet-stream')
            require(path=='/api' and env.get('HTTP_ORIGIN')==ORIGIN and
                    env.get('HTTP_X_FG_PANEL')=='1' and env.get('CONTENT_TYPE')=='application/json')
            message=json.loads(raw,object_pairs_hook=strict)
            op=message['op']
            args=message.get('args',{})
            require(isinstance(op,str) and len(op)<30 and isinstance(args,dict))
            self.limits.check(login,op if op in ('login','register','snapshot') else 'action')
            if op=='register':
                return send({'once':self.c.register(login,args['code'])})
            if op=='login':
                session=self.c.login(login,args['code'])
                return send({'ok':True},cookie=session)
            values=[v.strip()[len(COOKIE)+1:] for v in env.get('HTTP_COOKIE','').split(';')
                    if v.strip().startswith(COOKIE+'=')]
            require(len(values)==1)
            session=values[0]
            if op=='installer':
                self.limits.check(login,'installer')
                with self.c.tx() as db:
                    require(member(db,login,session)=='player')
                    one(db,'SELECT 1 FROM policy WHERE expires>? AND protocol=9 AND manifest IN (?,?)',
                        trust.now(),trust.RC3,trust.RC4)
                require(trust.release(self.c.public/'rc4')[0]==trust.RC4)
                package=trust.read(ROOT/INSTALLER,8*1024*1024)
                require(digest(package)==ZIP_SHA)
                return send(package,mime='application/zip')
            if op=='logout':
                self.c.logout(login,session)
                return send({'ok':True},cookie='')
            if op=='snapshot':
                return send(self.c.snapshot(login,session))
            return send(self.c.action(login,session,op,args))
        except (KeyError,TypeError,ValueError,IndexError,InvalidSignature,UnsupportedAlgorithm,sqlite3.IntegrityError):
            return send({'error':'denied'},'403 Forbidden')
        except Exception as exc:
            logging.error('operation failed (%s)',type(exc).__name__)
            return send({'error':'unavailable'},'503 Service Unavailable')


class Policy(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        try:
            raw=self.rfile.readline(133)
            require(len(raw)==130 and raw.endswith(b'\n'))
            server,client=raw.decode('ascii').strip().split(' ')
            ok=self.server.portal.policy(server,client)
        except Exception:
            ok=False
        self.wfile.write(b'OK\n' if ok else b'NO\n')


class GuardServer(socketserver.UnixStreamServer):
    # Auth allows up to 16 concurrent workers. Reserve room for a second burst.
    request_queue_size=32


def run(portal,path,port):
    from waitress import serve
    path.unlink(missing_ok=True)
    with GuardServer(str(path),Policy) as policy:
        policy.portal=portal
        os.chmod(path,0o660)
        threading.Thread(target=policy.serve_forever,daemon=True).start()
        serve(Panel(portal),host='127.0.0.1',port=port,threads=4,
              max_request_body_size=12288,max_request_header_size=16384,
              channel_timeout=15,connection_limit=40,expose_tracebacks=False,
              clear_untrusted_proxy_headers=True)


if __name__=='__main__':
    os.umask(0o077)
    central=Portal('/var/lib/fg-central','/usr/local/lib/fg-central/public')
    if sys.argv[1:]==['bootstrap']:
        import getpass
        require(sys.stdin.isatty() and sys.stdout.isatty())
        account=input('Login exacto de Tailscale del administrador: ').strip().lower()
        require(input('Confirmar la cuenta escribiendola de nuevo: ').strip().lower()==account)
        print('Guarde en un gestor de contrasenas. No enviar por chat.')
        print(central.bootstrap(account))
    elif sys.argv[1:]==['serve']:
        run(central,Path('/run/fg-panel/guard.sock'),27444)
    else:
        raise SystemExit('serve | bootstrap')
