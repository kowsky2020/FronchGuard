"""Player origin. Run from a verified, isolated D407 tree only."""
import os, sys, sqlite3, json, socket
from pathlib import Path
from contextlib import contextmanager, closing
BASE = Path(__file__).resolve().parent
sys.path[:0] = [str(BASE/'app403'),str(BASE/'web14'),str(BASE)]
if __name__=='__main__':
    sys.path.append('/usr/local/lib/fg-central/web14/lib/usr/lib/python3/dist-packages')
from waitress import serve
import native403 as n
import domain407 as d

def deliver(login,code,mode):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(20)
        sock.connect('/run/fg-player21.sock')
        sock.sendall(json.dumps(dict(login=login,code=code,mode=mode)).encode()+b'\n')
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile('rb') as f:
            n.require(f.read(16)==b'OK\n')

class Existing(n.Accounts):
    def __init__(self,state,public):
        self.state,self.public=state,public
        self.file=state/'central.db'
        n.require(self.file.resolve()==self.file and self.file.is_file()
                  and state.stat().st_mode & 0o077==0)
        with self.tx() as db:
            for table in ('fg_player','fg_device','fg_case','account','player24',
                          'view24','pending24','rate24','roll17','identity','session'):
                db.execute('SELECT 1 FROM '+table+' LIMIT 0')
            self.ready(db)

    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.file.as_uri()+'?mode=rw',uri=True,timeout=5)) as db,db:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            yield db

def origin(app,mode):
    def handle(env,start):
        if not d.public_host(env) or env['HTTP_HOST']!=d.OFFICIAL_SITE:
            return d.reject(env,start)
        path=env.get('PATH_INFO','')
        if env.get('HTTP_X_FORWARDED_PROTO')!='https':
            return d.reject(env,start)
        for key in list(env):
            if key.startswith('HTTP_X_FORWARDED_') or key in ('HTTP_FORWARDED','HTTP_X_REAL_IP'):
                del env[key]
        if path=='/health407' and env.get('REQUEST_METHOD')=='GET':
            data=('D407 '+mode+'\n').encode()
            start('200 OK',[('Content-Type','text/plain'),('Cache-Control','no-store'),
                            ('Content-Length',str(len(data)))])
            return [data]
        # The connector terminates TLS. Never trust forwarded host or client IP.
        if mode=='preview' and (path not in ('/','/central','/central/','/central/panel.css',
                '/central/descargar/release21.txt','/central/descargar/release21.sig',
                '/central/descargar/FronchGuard.exe') or 'HTTP_ORIGIN' in env):
            return d.reject(env,start)
        return app(env,start)
    return handle

def preview():
    package=n.channel.Download(d.reject,n.WEB,n.ROOT/'beta')
    package.html=('<!doctype html><html lang="es"><meta charset="utf-8">'
                  '<meta name="viewport" content="width=device-width,initial-scale=1">'
                  '<title>FronchGuard</title><main><h1>FronchGuard</h1>'
                  '<p>Estamos verificando el nuevo dominio. Usá el portal actual para jugar.</p>'
                  '<a href="https://'+d.LEGACY_SITE+'/central/">Ir al portal actual</a></main></html>').encode()
    return origin(package,'preview')

if __name__=='__main__':
    n.require(os.geteuid()!=0 and sys.flags.isolated and sys.dont_write_bytecode)
    mode,=sys.argv[1:]
    if mode=='preview':
        app=preview()
    else:
        import pwd
        n.require(mode=='players' and BASE==Path('/opt/fg-play407') and
                  os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
        db=Existing(Path('/var/lib/fg-central'),Path('/usr/local/lib/fg-central/public'))
        n.route()
        import visual409rc8 as visual
        backend=n.compose(db,d.OFFICIAL_SITE,deliver)
        app=origin(visual.compose(backend,BASE/'visual',d.OFFICIAL_SITE),mode)
    serve(app,host='127.0.0.1',port=27447,threads=4,channel_timeout=15,
          connection_limit=32,max_request_body_size=16384,max_request_header_size=16384,
          clear_untrusted_proxy_headers=False,expose_tracebacks=False)
