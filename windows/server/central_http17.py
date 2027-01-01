"""Disposable VM integration with loopback HTTP, synthetic player and public CA history."""
from pathlib import Path
import sys
import os
import http.client
import time
import tempfile
import threading
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from waitress import create_server
from central_service17 import Gateway,Auto,refresh,release,require
from central_issuer17 import process,registry,CLIENT,trust
from central_bridge16 import LAB_SECOND
from cryptography import x509
from cryptography.hazmat.primitives import hashes
HOST='central.example.invalid'
ZERO='0'*64


def run(request):
    csr=trust.read(request,4096).split(b'\n',1)[1]
    name,proof,kh=trust.request('client',csr)
    with registry(CLIENT) as db:
        cert=db.execute('SELECT cert FROM life WHERE id=? AND generation=2',(name,)).fetchone()[0]
    require(x509.load_pem_x509_certificate(cert).fingerprint(hashes.SHA256()).hex()==LAB_SECOND)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        state=Path(tmp)
        c=Auto(state,ROOT/'public')
        refresh(c)
        c.update(c.public/'rc3')
        mailbox=[]
        app=Gateway(c,HOST,release(),lambda login,code,mode:mailbox.append(code))
        worker=create_server(app,host='127.0.0.1',port=0,threads=3,max_request_body_size=4096)
        thread=threading.Thread(target=worker.run,daemon=True)
        thread.start()

        def post(op,body,ticket=ZERO,status=200,host=HOST):
            conn=http.client.HTTPConnection('127.0.0.1',int(worker.effective_port),timeout=8)
            try:
                conn.request('POST','/central/d17/'+op,body,{'Host':host,
                    'Content-Type':'application/octet-stream','X-FG-Invite':ticket})
                response=conn.getresponse()
                require(response.status==status)
                return response.read()
            finally:
                conn.close()

        try:
            require(post('version',b'-')==release().encode())
            post('version',b'-',host='other.invalid',status=403)
            login=b'test@example.invalid\n'
            ticket=post('begin',login+b'new\nsynthetic password 17\n').decode()
            session,gid,backup=post('finish',mailbox.pop().encode(),ticket).decode().split('\n')
            with patch('central_network.assign_name',return_value=name):
                require(post('assign',b'-',session)==name.encode())
            receipt=post('device',csr,session).decode()
            post('certificate',csr,receipt,status=202)
            # The operator-side provider may only return an existing public certificate.
            issuer=Auto(state,ROOT/'public')
            require(issuer.cycle(process)==1 and issuer.cycle(process)==0)
            require(post('certificate',csr,receipt)==cert)
            require(post('due',csr,receipt)==b'current')
            ticket=post('begin',login+b'recover\nnew synthetic password 17\n'+backup.encode()).decode()
            new,other,changed=post('finish',mailbox.pop().encode(),ticket).decode().split('\n')
            require(other==gid and changed!=backup)
            post('cases',b'-',session,status=403)
            second=post('device',csr,new).decode()
            post('certificate',csr,receipt,status=403)
            require(post('certificate',csr,second)==cert)
            print('D17 HTTP OK version / host / enrollment / issuer replay / recovery / same device / stale receipt')
        finally:
            worker.close()
            thread.join(2)


if __name__=='__main__':
    os.umask(0o077)
    run(Path(sys.argv[1]))
