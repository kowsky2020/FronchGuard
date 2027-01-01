"""Post-start probe. Only the isolated D16 loopback and public files."""
import hashlib
import http.client
from pathlib import Path
import socket
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import central_gateway as g


def probe(path,expected,data=None):
    c=http.client.HTTPConnection('127.0.0.1',27446,timeout=10)
    try:
        c.request('GET' if data is None else 'POST',path,data,
                  {'Host':g.web.SITE,'Content-Type':'application/octet-stream'})
        res=c.getresponse()
        g.require(res.status==expected and res.getheader('Cache-Control')=='private, no-store')
        body=res.read(32*1024*1024+1)
        g.require(len(body)==int(res.getheader('Content-Length')))
        return body
    finally:
        c.close()


def run():
    g.require(g.INSTALLER.encode() in probe('/central/',200))
    g.require(probe('/central/d15/version',200)==g.web.trust.RC4.encode())
    probe(g.PREFIX+'cases',403,b'-')
    probe(g.PREFIX+'finish',403,b'00000000')
    probe(g.PREFIX+'device',403,b'invalid')
    probe(g.PREFIX+'certificate',403,b'invalid')
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect(str(g.STATE/'guard.sock'))
        s.sendall(b'0'*64+b' '+b'1'*64+b'\n')
        g.require(s.recv(16)==b'NO\n')
    print('D16 policy + guest denials OK')
    data=probe(g.PREFIX+g.INSTALLER,200)
    g.require(data.startswith(b'MZ') and hashlib.sha256(data).hexdigest()==g.PIN)
    print('D16 installer download OK',len(data))


if __name__=='__main__':
    run()
