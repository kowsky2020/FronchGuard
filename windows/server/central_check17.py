"""Restricted D17 lab status channel. Never registers, signs or renews."""
import os
import sys
import struct
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_service17 import release
from central_auto17 import Auto,require
from central_external import current


def run():
    require(os.environ.get('SSH_CONNECTION') and not sys.stdin.isatty())
    profile=ROOT/'lab-profile'
    require(profile.is_symlink() and profile.resolve().name=='pc16')
    # Use a read-only transaction against the existing account, with no schema changes.
    import sqlite3
    from contextlib import contextmanager,closing
    class ReadOnly(Auto):
        def __init__(self):
            self.public=ROOT/'public'
        @contextmanager
        def tx(self):
            uri=(profile/'central.db').resolve().as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True)) as db:
                db.row_factory=sqlite3.Row
                db.execute('BEGIN')
                yield db
    c=ReadOnly()
    stream=sys.stdin.buffer
    while header:=stream.readline(128):
        op,ticket,length=header.decode('ascii').strip().split(' ')
        length=int(length)
        require(0<length<=4096)
        raw=stream.read(length)
        require(len(raw)==length)
        try:
            if op=='version':
                with c.tx() as db:
                    current(db)
                data=release().encode()
            elif op=='certificate':
                data=c.certificate(raw,ticket)
            else:
                require(op=='due')
                data=c.due(ticket,raw)
                require(data==b'current')
            status=1
        except Exception:
            data,status=b'',0
        sys.stdout.buffer.write(struct.pack('>BI',status,len(data))+data)
        sys.stdout.buffer.flush()


if __name__=='__main__':
    run()
