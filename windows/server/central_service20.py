"""D20 composition for a dedicated host. Only public certificates enter this process."""
import fcntl
import os
import sys
import threading
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_cluster20 import Cluster,HostGateway
from central_service17 import valid_host,release
from central_public import Web,SITE
from central_web import GuardServer,Policy
from central_auto17 import trust,require,current


def applications(c,host,deliver,installer=None):
    if installer is None:
        panel=Web(c)
    else:
        from central_open21 import OpenWeb
        panel=OpenWeb(c,installer)
    if installer is not None and host==SITE.split(':')[0]:
        from central_auto17 import Gateway
        # Only the exact player endpoints share the existing HTTPS entry.
        # Server provisioning stays off this listener.
        if b'FG-BUILD-22|CENTRAL|' in panel.binary:
            from central_route25 import RouteGateway
            api=RouteGateway(c,deliver,panel)
        else:
            api=Gateway(c,SITE,release(),deliver)
        return panel,api
    return panel,HostGateway(c,valid_host(host),release(),deliver)


def shared(panel,api):
    require(api.site==SITE and 'host' not in api.ops)
    def route(env,start):
        if env.get('PATH_INFO','').startswith(api.prefix):
            return api(env,start)
        return panel(env,start)
    return route


def import_approved(c,folder):
    """Consume only the public, operator-approved output from the separate issuer."""
    require(folder.is_dir() and folder.resolve()==folder)
    def consume(job):
        file=folder/(job['proof']+'-new.crt')
        if file.exists():
            return trust.read(file,16384)
    return c.issue_hosts(consume)


def refresh(c,folder):
    # The operator delivers signed bundles. Keep the old one only until expiry.
    for role in trust.ROLES:
        data=trust.read(folder/(role+'.bundle'),4194437)
        with c.tx() as db:
            previous=db.execute('SELECT data FROM trust WHERE role=?',(role,)).fetchone()
        if not previous or previous[0]!=data:
            c.sync(role,data)
    with c.tx() as db:
        current(db)
    return import_approved(c,folder)


def serve(state,host,public,incoming,sock,installer=None):
    from waitress import serve as listen
    require(os.getuid()!=0 and state.is_dir() and (state/'central.db').is_file())
    require(all(p.is_absolute() and p.resolve()==p for p in (state,public,incoming,sock)))
    require(not sock.exists() and not sock.is_symlink())
    lock=(state/'daemon20.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    cls=Cluster
    if installer is not None:
        from central_open21 import OpenCentral,MAIL_SOCKET,player_mail
        require(installer.is_absolute() and installer.resolve()==installer)
        require(MAIL_SOCKET.is_socket() and not MAIL_SOCKET.is_symlink())
        request=player_mail
        cls=OpenCentral
    else:
        from central_mail18 import request
    c=cls(state,public)
    refresh(c,incoming)
    panel,native=applications(c,host,request,installer)
    if installer is not None:
        from central_publish22 import review
        if 'route25' not in native.ops:
            require(panel.end<=review(panel.binary,host,public))
        from central_players24 import Players
        panel=Players(panel,c,request)
        panel.form=panel.form.replace('La descarga disponible comprueba Windows. El acceso al juego por Internet sigue en preparación.'.encode(),
                                      'Abrí el instalador, elegí Ingresar y usá tu usuario o correo y tu contraseña.'.encode())
    stop=threading.Event()
    def tick():
        while not stop.wait(10):
            try:
                refresh(c,incoming)
            except Exception as e:
                print('D20 refresh deferred',type(e).__name__,flush=True)
    with GuardServer(str(sock),Policy) as guard:
        guard.portal=c
        os.chmod(sock,0o660)
        threading.Thread(target=guard.serve_forever,daemon=True).start()
        threading.Thread(target=tick,daemon=True).start()
        try:
            if installer is not None and native.site==SITE:
                listen(shared(panel,native),host='127.0.0.1',port=27446,threads=4,
                       max_request_body_size=16384,connection_limit=24,channel_timeout=15,
                       expose_tracebacks=False)
                return
            # Separate listeners prevent the native API proxy from routing to the panel.
            threading.Thread(target=listen,args=(panel,),kwargs=dict(host='127.0.0.1',
                port=27446,threads=4,max_request_body_size=16384,expose_tracebacks=False),daemon=True).start()
            listen(native,host='127.0.0.1',port=27447,threads=4,max_request_body_size=4096,
                   connection_limit=24,channel_timeout=15,expose_tracebacks=False)
        finally:
            stop.set()
            guard.shutdown()
            sock.unlink(missing_ok=True)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv) in (6,7))
    serve(Path(sys.argv[1]),sys.argv[2],*map(Path,sys.argv[3:]))
