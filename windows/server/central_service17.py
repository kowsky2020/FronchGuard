"""Local-only D17. Reverse proxy terminates HTTPS. No CA imports or game listener."""
from pathlib import Path
import os
import sys
import re
import fcntl
import threading
import time
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_auto17 import Auto,Gateway,trust,require,gateway
RC5='a25c56ca4d6b839c3a50fcdca118b855719e7e7d0c757b11f53beac9bcd4cdc6'


def release():
    trust.RELEASES[RC5]=(5,9,trust.RELEASES[trust.RC4][2])
    require(trust.release(ROOT/'rc5')[0]==RC5)
    return RC5


def valid_host(host):
    require(isinstance(host,str) and len(host)<=253 and '.' in host)
    require(all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in host.split('.')))
    require(host.split('.')[-1].isalpha() and len(host.split('.')[-1])>=2)
    return host


def refresh(c):
    for role in trust.ROLES:
        c.sync(role,trust.fetch(c.public,role))


def background(c):
    while True:
        time.sleep(180)
        try:
            refresh(c)
        except Exception as exc:
            print('D17 trust deferred',type(exc).__name__,flush=True)


def serve(state,host):
    from waitress import serve as listen
    require(state.is_absolute() and not state.is_symlink() and os.getuid()!=0)
    gateway.STATE=state
    c=Auto(state,ROOT/'public')
    lock=(state/'web17.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    refresh(c)
    c.update(c.public/'rc3')
    if os.environ.get('FG_PLAYER_MAIL')=='d18-lab':
        from central_mail18 import request
        app=Gateway(c,valid_host(host),release(),request)
    else:
        app=Gateway(c,valid_host(host),release())
    threading.Thread(target=background,args=(c,),daemon=True).start()
    listen(app,host='127.0.0.1',port=27447,threads=4,connection_limit=24,
           channel_timeout=15,max_request_body_size=4096,expose_tracebacks=False)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==3)
    serve(Path(sys.argv[1]),sys.argv[2])
