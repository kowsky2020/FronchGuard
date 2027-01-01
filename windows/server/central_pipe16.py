"""One PC D16 lab. Native protocol inside an authenticated SSH session only."""
from pathlib import Path
import os
import sys
import struct
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_gateway as gw
from central_network import Network,trust,require,one
from central_migrate import migrate

RC5='a25c56ca4d6b839c3a50fcdca118b855719e7e7d0c757b11f53beac9bcd4cdc6'
SERVER='server-dynamic'
STATE=ROOT/'pc16'
ADMIN='operator@lab.invalid'


def init():
    os.umask(0o077)
    gw.STATE=STATE
    trust.RELEASES[RC5]=(5,9,trust.RELEASES[trust.RC4][2])
    require(trust.release(ROOT/'rc5')[0]==RC5)
    c=Network(STATE,ROOT/'public')
    for role in trust.ROLES:
        c.sync(role,trust.fetch(c.public,role))
    c.update(c.public/'rc3')
    return c


def bootstrap(c):
    with c.tx() as db:
        if db.execute('SELECT 1 FROM panel_admin').fetchone():
            one(db,'SELECT 1 FROM fg_public WHERE server=?',SERVER)
            return
    session=c.login(ADMIN,c.bootstrap(ADMIN))
    migrate(c)
    c.moderate(session,'visibility',dict(server=SERVER,confirm=SERVER,public=True))
    c.logout(ADMIN,session)


def pipe():
    require(os.environ.get('SSH_CONNECTION') and not sys.stdin.isatty())
    c=init()
    app=gw.Gateway(c)
    stream=sys.stdin.buffer
    while header:=stream.readline(128):
        op,ticket,length=header.decode('ascii').strip().split(' ')
        length=int(length)
        require(0<length<=4096)
        raw=stream.read(length)
        require(len(raw)==length)
        try:
            require(op in ('begin','finish','assign','device','certificate','logout','cases','appeal','version','rotate'))
            if op=='begin':
                with c.tx() as db:
                    require(one(db,'SELECT count(*) FROM fg_player')[0]==0 or raw.decode().split('\n')[1]!='new')
            if op=='rotate':
                from central_roll16 import exchange
                data=exchange(c,ticket,raw)
            elif op=='version':
                with c.tx() as db:
                    gw.web.external.current(db)
                require(trust.release(ROOT/'rc5')[0]==RC5)
                data=RC5.encode()
            else:
                data=app.native(op,raw,ticket)
            status=1 if data else 2
        except Exception as exc:
            with (STATE/'errors.log').open('a') as log:
                print(trust.now(),op,type(exc).__name__,file=log)
            data,status=b'',0
        data=data or b''
        sys.stdout.buffer.write(struct.pack('>BI',status,len(data))+data)
        sys.stdout.buffer.flush()


if __name__=='__main__':
    pipe()
