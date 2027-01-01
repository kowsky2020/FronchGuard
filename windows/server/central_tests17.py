"""D17 isolated regression using only signed public records of the prior lab run."""
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
from central_auto17 import Auto,Gateway,trust
from central_network_tests import NetworkTests as _Base,CSR,CERT
from central_issuer17 import process,CLIENT,registry,cycle,Publisher
from central_bridge16 import LAB_FIRST,LAB_SECOND
from cryptography import x509
from cryptography.hazmat.primitives import hashes

HISTORY=None
SITE='central.example.invalid'


class Tests(_Base):
    def enroll(self):
        # D17 defers invalid provider output. D16 raises synchronously.
        self.queue(CSR)
        wrong=(Path('fixtures')/'1.crt').read_bytes()
        self.assertEqual(self.c.cycle(lambda _:wrong),0)
        self.post('certificate',CSR,self.receipt,202)
        self.assertEqual(self.c.cycle(lambda _:CERT),1)
        self.assertEqual(self.post('certificate',CSR,self.receipt),CERT)

    def test_renewal(self):
        self.enroll()
        name=trust.request('client',CSR)[0]
        with self.c.tx() as db:
            db.execute('UPDATE identity SET expires=? WHERE id=?',(trust.now()+300,name))
        self.assertEqual(self.post('due',CSR,self.receipt),b'rotate')
        self.post('rotate',b'00\n'+CSR,self.receipt,403)
        jobs=[]
        self.assertEqual(self.c.cycle(jobs.append),0)
        self.assertEqual(jobs,[])
        self.assertEqual(self.post('certificate',CSR,self.receipt),CERT)
        with self.c.tx() as db:
            db.execute('UPDATE trust SET end=?',(trust.now(),))
        self.post('certificate',CSR,self.receipt,403)

    def setUp(self):
        super().setUp()
        self.c=Auto(self.c.state,self.c.public)
        self.app=Gateway(self.c,SITE,'a'*64,lambda login,code,mode:self.out.append(code))
        p=patch('central_gateway.PREFIX','/central/d17/')
        p.start()
        self.addCleanup(p.stop)

    def post(self,op,data,session='',want=200,**extra):
        with patch('central_gateway.web.SITE',SITE):
            return super().post(op,data,session,want,**extra)

    def queue(self,csr):
        self.register()
        name=trust.request('client',csr)[0]
        with patch('central_network.assign_name',return_value=name):
            self.post('assign',b'-',self.session)
        self.receipt=self.post('device',csr,self.session).decode()
        self.post('certificate',csr,self.receipt,202)
        return name

    def test_issue(self):
        name=self.queue(CSR)
        self.assertEqual(self.c.cycle(lambda job:None),0)
        self.assertEqual(self.c.cycle(lambda job:b'invalid'),0)
        self.c=Auto(self.c.state,self.c.public)
        self.app.c=self.c
        def provider(job,tools,root,out,proof,operator_issue):
            self.assertTrue(operator_issue)
            self.assertEqual(job['id'],name)
            self.assertEqual(job['csr'].encode(),CSR)
            (out/(proof+'-new.crt')).write_bytes(CERT)
            return 'EXPORTED'
        with patch('central_issuer17.provider.process',side_effect=provider) as signer:
            self.assertEqual(self.c.cycle(lambda job:process(job,allow=True)),1)
            signer.assert_called_once()
        self.assertEqual(self.c.cycle(lambda job:CERT),0)
        self.assertEqual(self.post('certificate',CSR,self.receipt),CERT)
        self.post('due',CSR,'0'*64,403)
        self.post('rotate',b'00\n'+CSR,self.receipt,403)
        self.assertEqual(self.post('version',b'-'),'a'.encode()*64)
        self.post('version',b'-',want=403,HTTP_ORIGIN='https://other.invalid')

    def test_recovery(self):
        self.register()
        old=self.backup
        ticket=self.begin('recover','new password for lab',old)
        session,gid,backup=self.post('finish',self.out[-1].encode(),ticket).decode().split('\n')
        self.assertEqual(gid,self.gid)
        self.assertNotEqual(backup,old)
        self.post('cases',b'-',self.session,403)
        total=len(self.out)
        self.begin('recover','another password for lab',old)
        self.assertEqual(len(self.out),total)

    def test_rotation(self):
        if not HISTORY:
            self.skipTest('requires signed historical request')
        body=trust.read(HISTORY,4096)
        csr=body.split(b'\n',1)[1]
        name=trust.request('client',csr)[0]
        with registry(CLIENT) as db:
            initial=db.execute('SELECT csr FROM requests WHERE id=?',(name,)).fetchone()[0]
            first=db.execute('SELECT * FROM life WHERE id=? AND generation=1',(name,)).fetchone()
            certs=[r[0] for r in db.execute('SELECT cert FROM life WHERE id=? ORDER BY generation',(name,))]
        self.assertEqual([x509.load_pem_x509_certificate(x).fingerprint(hashes.SHA256()).hex()
                           for x in certs],[LAB_FIRST,LAB_SECOND])
        self.queue(initial)
        self.assertEqual(self.c.cycle(lambda j:certs[0]),1)
        self.assertEqual(self.post('due',initial,self.receipt),b'current')
        self.post('rotate',body,self.receipt,403)
        # Simulate the window without changing the OS clock, trust data or X.509 verification.
        with patch('central_auto17.WINDOW',31*86400):
            self.assertEqual(self.post('due',initial,self.receipt),b'rotate')
            self.post('rotate',b'00\n'+csr,self.receipt,403)
            self.post('rotate',body,self.receipt,202)
            self.post('rotate',body,self.receipt,202)
            self.post('rotate',body+b' ',self.receipt,403)
            # Exercise operator dispatch against an inert signer, never change the CA.
            data=(self.c.public/'client.bundle').read_bytes()
            with self.c.tx() as db:
                job=self.c.job(db,name)
            with patch('central_issuer17.service') as factory,patch('central_issuer17.fresh',return_value=data),patch('central_issuer17.WINDOW',31*86400):
                api=factory.return_value
                api.current.return_value=first
                api.digest.return_value=api.submit.return_value='a'*64
                api.issue.return_value=certs[1]
                self.assertEqual(process(job,allow=True),certs[1])
                api.submit.assert_called_once()
                api.approve.assert_called_once_with(name,'a'*64)
                api.issue.assert_called_once_with(name)
            self.assertEqual(self.c.cycle(lambda j:certs[1]),0)
            self.c=Auto(self.c.state,self.c.public)
            self.app.c=self.c
            old=(self.c.public/'client.bundle').read_bytes()
            new=trust.fetch(self.c.public,'client')
            with patch('central_issuer17.fresh',side_effect=[old,new]),patch('subprocess.run') as start:
                publisher=Publisher()
                self.assertEqual(cycle(self.c,process,publisher),1)
                publisher()
                start.assert_called_once()
            self.post('certificate',initial,self.receipt,403)
        self.assertEqual(self.post('rotate',body,self.receipt),certs[1])
        self.assertEqual(self.post('certificate',csr,self.receipt),certs[1])
        self.post('certificate',initial,self.receipt,403)
        self.assertEqual(self.c.cycle(process),0)
        with self.c.tx() as db:
            for t in ('fg_player','fg_device','done17'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+t).fetchone()[0],1)


if __name__=='__main__':
    HISTORY=Path(sys.argv[1]) if len(sys.argv)==2 else None
    suite=unittest.TestSuite(Tests(n) for n in ('test_issue','test_recovery','test_rotation'))
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
