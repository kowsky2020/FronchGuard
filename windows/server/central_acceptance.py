"""Public D12 acceptance with an isolated database and no live permissions."""
from concurrent.futures import ThreadPoolExecutor
import socket
import statistics
import sys
import threading
import time
import unittest
from central_panel_tests import TestPanel,ADMIN
from central_tests import PUBLIC, trust, api, FIX
from central_migrate import migrate,fp,Portal
from central_web import GuardServer,Policy
from central_registry import CLIENT
from central_provider import active_certificate


class Acceptance(TestPanel):
    def test_dual_channel(self):
        self.init()
        for name,channel,manifest in [('rc3','',trust.RC3),('rc4','v12/',trust.RC4)]:
            base='/central/'+channel
            self.assertEqual(self.request(ADMIN,path=base+'version'),manifest.encode())
            for f in (*trust.FILES,'fg-release.tsv','fg-release.sig'):
                self.assertEqual(self.request(ADMIN,path=base+'release/'+f),(PUBLIC/name/f).read_bytes())
            self.request(ADMIN,path=base+'release/../server.crt',status=403)
        self.assertEqual((PUBLIC/'rc3'/trust.FILES[1]).read_bytes(),(PUBLIC/'rc4'/trust.FILES[1]).read_bytes())
        account='test@example.invalid'
        session=self.c.login(account,self.c.register(account,self.c.invite(account,'player')))
        self.c.update(PUBLIC/'rc4')
        target=api.stage(self.socket,session,self.root,trust.RC3)
        self.assertEqual(trust.release(target)[0],trust.RC4)
        self.assertIsNone(api.stage(self.socket,session,self.root,trust.RC4))
        with self.assertRaises(ValueError):
            self.c.update(PUBLIC/'rc3')

    def test_retired_server(self):
        self.init()
        data=(FIX/'retired.csr').read_text()
        dest=['192.0.2.10',27018,27031]
        name,proof,kh=trust.request('server',data.encode(),dest)
        with self.assertRaises(ValueError):
            trust.certificate(PUBLIC,dict(id=name,role='server',kh=kh,ip=dest[0]),
                              (FIX/'retired.crt').read_bytes(),(PUBLIC/'server.bundle').read_bytes())
        job=dict(id=name,proof=proof,csr=data,address=dest,role='server')
        with self.assertRaises(ValueError):
            active_certificate(CLIENT.parent/'server/registry.db',job)

    def test_parallel_guard(self):
        self.init()
        migrate(self.c)
        path=str(self.root/'load.sock')
        service=GuardServer(path,Policy)
        service.portal=self.c
        threading.Thread(target=service.serve_forever,args=(.01,),daemon=True).start()
        self.addCleanup(service.server_close)
        self.addCleanup(service.shutdown)
        server=fp('server')
        clients=[fp('1'),fp('player'),'0'*64]
        def request(i):
            start=time.monotonic()
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(.35)
                conn.connect(path)
                conn.sendall((server+' '+clients[i%3]+'\n').encode())
                with conn.makefile('rb') as stream:
                    self.assertEqual(stream.read(4),b'NO\n' if i%3==2 else b'OK\n')
            return (time.monotonic()-start)*1000
        with ThreadPoolExecutor(max_workers=10) as pool:
            samples=sorted(pool.map(request,range(240)))
        print('240 policy queries, ms p50/p95/max',*[round(x,2) for x in (statistics.median(samples),samples[227],samples[-1])])
        self.assertLess(samples[-1],350)


if __name__=='__main__':
    unittest.main(module=None,argv=['test','central_acceptance.Acceptance','-v'])
