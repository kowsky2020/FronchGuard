"""One Guard socket per authenticated transport. The listener binds its server,
never accepts a server chosen by the peer, and never caches positive answers.
Only suitable behind a per-host authenticated tunnel on a dedicated Unix socket.
"""
import os
from pathlib import Path
import socket
import socketserver
import stat
import sys

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from central import tag, require


def query(upstream,server,client):
    tag(server)
    tag(client)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(.25)
        sock.connect(str(upstream))
        sock.sendall(f'{server} {client}\n'.encode('ascii'))
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile('rb') as reply:
            return reply.read(4)==b'OK\n'


class Handler(socketserver.StreamRequestHandler):
    timeout=.3
    def handle(self):
        allowed=False
        try:
            raw=self.rfile.readline(131)
            require(len(raw)==130 and raw[-1:]==b'\n')
            server,client=raw[:-1].decode('ascii').split(' ')
            require(server==self.server.pin)
            allowed=query(self.server.upstream,server,client)
        except (OSError,UnicodeError,ValueError):
            pass
        self.wfile.write(b'OK\n' if allowed else b'NO\n')


class Relay(socketserver.UnixStreamServer):
    request_queue_size=32
    def __init__(self,path,upstream,pin):
        tag(pin)
        require(path.is_absolute() and path.resolve()==path and path!=upstream)
        require(path.parent.stat().st_uid==os.getuid() and not path.parent.stat().st_mode&0o077)
        require(not path.exists() and not path.is_symlink())
        require(upstream.is_absolute() and upstream.resolve()==upstream and upstream.is_socket())
        self.upstream,self.pin=upstream,pin
        super().__init__(str(path),Handler)
        os.chmod(path,0o600)
        self.created=path.stat()

    def __exit__(self,*args):
        super().__exit__(*args)
        path=Path(self.server_address)
        if path.exists():
            now=path.lstat()
            if stat.S_ISSOCK(now.st_mode) and os.path.samestat(now,self.created):
                path.unlink()


if __name__=='__main__':
    os.umask(0o077)
    require(os.getuid()!=0 and len(sys.argv)==3)
    with Relay(Path(sys.argv[1]),Path('/run/fg-panel/guard.sock'),sys.argv[2]) as r:
        r.serve_forever()
