"""Disposable D21 HTTP, account and migration tests. Synthetic mail and release only."""
import io
import json
from pathlib import Path
import tempfile
import unittest
import socket
import threading
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from central_open21 import OpenCentral,PATH,EXE,SITE,artifact,trust,tag,digest
from central_public import ORIGIN,COOKIE,factors
from central_service20 import applications
from central_lab18 import agent
from central_open21 import player_mail

EMAIL='player21@example.invalid'
PASSWORD='s mufxwohvr knyd qigcepjb'


class Tests(unittest.TestCase):
    payload=b'MZ'+bytes(512)
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp=folder=Path(tmp.name)
        self.ca=ca=self.enterContext(agent('d20-ca'))
        self.enterContext(patch.dict(trust.PINS))
        public=folder/'public'
        public.mkdir()
        for name,encoded in ca('roots').items():
            self.assertIn(name,('client-ca.crt','server-ca.crt','updates.pub'))
            data=bytes.fromhex(encoded)
            trust.PINS[name]=digest(data)
            (public/name).write_bytes(data)
        self.c=c=OpenCentral(folder/'db',public)
        for role in trust.ROLES:
            c.sync(role,bytes.fromhex(ca('bundle',role)))
        c.update(Path('public/rc3'))
        self.out=[]
        self.sig=folder/'release21.sig'
        signing=Ed25519PrivateKey.generate()
        patcher=patch('central_open21.PACKAGE_KEY',signing.public_key().public_bytes_raw())
        patcher.start()
        self.addCleanup(patcher.stop)
        data=self.payload
        now=trust.now()
        text=f'FG-PUBLIC-21\n{SITE}\n{EXE}\n{now-10}\n{now+900}\n{digest(data)}\n'.encode()
        (folder/EXE).write_bytes(data)
        (folder/'release21.txt').write_bytes(text)
        self.sig.write_bytes(signing.sign(text))
        self.web,self.api=applications(c,'central.example.invalid',lambda l,k,m:self.out.append(k),folder)

    def request(self,path,status=200,method='GET',session=None,op=None):
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=SITE,REQUEST_METHOD=method,PATH_INFO=path)
        if op:
            body=json.dumps(dict(op=op,args={})).encode()
            env.update(HTTP_ORIGIN=ORIGIN,HTTP_X_FG_PANEL='1',CONTENT_TYPE='application/json',
                       CONTENT_LENGTH=str(len(body)),HTTP_COOKIE=COOKIE+'='+session)
            env['wsgi.input']=io.BytesIO(body)
        result=[]
        data=b''.join(self.web(env,lambda s,h:result.extend([int(s[:3]),dict(h)])))
        self.assertEqual(status,result[0])
        return data,result[1]

    def test_public(self):
        html=self.request('/central/')[0]
        self.assertIn(PATH.encode(),html)
        self.assertNotIn(b'D15',html)
        data,headers=self.request(PATH)
        self.assertEqual(data,(self.tmp/EXE).read_bytes())
        self.assertIn('attachment',headers['Content-Disposition'])
        self.assertNotIn('Set-Cookie',headers)
        self.assertEqual(self.request(PATH,method='HEAD')[0],b'')
        self.request(PATH,403,'POST')
        self.request('/central/d15/version',404)
        with self.c.tx() as db:
            for table in ('account','session','identity','permit'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
        with patch.object(trust,'now',return_value=self.web.end):
            self.request(PATH,403)

    def test_package(self):
        with self.assertRaises(ValueError):
            artifact(self.tmp,'other.invalid')
        (self.tmp/EXE).write_bytes(b'MZchanged')
        with self.assertRaises(ValueError):
            artifact(self.tmp,SITE)
        self.sig.write_bytes(bytes(64))
        with self.assertRaises(InvalidSignature):
            artifact(self.tmp,SITE)

    def begin(self,mode,code=''):
        return self.api.native('begin',f'{EMAIL}\n{mode}\n{PASSWORD}\n{code}'.encode(),'0'*64).decode()

    def test_new(self):
        t=self.begin('new')
        session,gid,backup=self.api.native('finish',self.out.pop().encode(),t).decode().split('\n')
        self.assertTrue(gid.startswith('FG-') and len(backup)==64)
        self.assertTrue(self.api.native('assign',b'-',session).startswith(b'client-'))
        self.begin('new')
        self.assertFalse(self.out)
        with self.c.tx() as db:
            for table in ('panel_offer','permit','identity'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)

    def test_home23(self):
        from central_service20 import shared
        from central_publish22 import profile
        host=SITE.split(':')[0]
        panel,api=applications(self.c,host,lambda l,k,m:self.out.append(k),self.tmp)
        app=shared(panel,api)
        def post(op,body=b'-',secret='0'*64,status=200,**changes):
            env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=SITE,REQUEST_METHOD='POST',
                     PATH_INFO='/central/d17/'+op,CONTENT_TYPE='application/octet-stream',
                     HTTP_X_FG_INVITE=secret,CONTENT_LENGTH=str(len(body)))
            env.update(changes)
            env['wsgi.input']=io.BytesIO(body)
            result=[]
            data=b''.join(app(env,lambda s,h:result.append(int(s[:3]))))
            self.assertEqual([status],result)
            return data
        for bad in [dict(HTTP_HOST=host),dict(HTTP_ORIGIN=ORIGIN),dict(HTTP_COOKIE='x=y'),
                    dict(REMOTE_ADDR='192.0.2.10'),dict(REQUEST_METHOD='GET')]:
            post('version',status=403,**bad)
        post('host',status=403)
        self.assertEqual(post('version'),api.release.encode())
        ticket=post('begin',f'{EMAIL}\nnew\n{PASSWORD}\n'.encode()).decode()
        session=post('finish',self.out.pop().encode(),ticket).decode().split('\n')[0]
        name=post('assign',secret=session).decode()
        device=self.enterContext(agent('d20-device'))
        csr=device('first',dict(name=name)).encode()
        receipt=post('device',csr,session).decode()
        post('certificate',csr,receipt,202)
        self.assertEqual(self.c.cycle(lambda job:self.ca('issue',job).encode()),1)
        self.assertIn(b'BEGIN CERTIFICATE',post('certificate',csr,receipt))
        delivery=b'203.0.113.11:27032'
        profile(f'MZFG-BUILD-22|PUBLIC|{host}|203.0.113.11|{digest(delivery)}|END connect 203.0.113.11:27018'.encode(),host,delivery)
        private=b'192.0.2.10:27032'
        with self.assertRaises(ValueError):
            profile(f'MZFG-BUILD-22|PUBLIC|{host}|192.0.2.10|{digest(private)}|END'.encode(),host,private)

    def test_automatic(self):
        ticket=self.begin('new')
        session=self.api.native('finish',self.out.pop().encode(),ticket).decode().split('\n')[0]
        name=self.api.native('assign',b'-',session).decode()
        device=self.enterContext(agent('d20-device'))
        csr=device('first',dict(name=name)).encode()
        receipt=self.api.native('device',csr,session).decode()
        self.assertIsNone(self.api.native('certificate',csr,receipt))
        def sign(job):
            cert=self.ca('issue',job).encode()
            if job['prior']:
                self.c.sync('client',bytes.fromhex(self.ca('bundle','client')))
            return cert
        self.assertEqual(self.c.cycle(sign),1)
        cert=self.api.native('certificate',csr,receipt)
        self.assertEqual(self.api.native('due',csr,receipt),b'rotate')
        raw=device('rotate',dict(name=name,cert=cert.decode())).encode()
        self.assertIsNone(self.api.native('rotate',raw,receipt))
        self.assertEqual(self.c.cycle(sign),1)
        self.assertNotEqual(self.api.native('rotate',raw,receipt),cert)
        with self.assertRaises(ValueError):
            self.api.native('certificate',csr,receipt)
        self.assertEqual(self.ca('counts'),[2,1])
        with self.c.tx() as db:
            for table in ('permit','panel_offer'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)

    def existing(self,method='passkey'):
        credential=self.c.register(EMAIL,self.c.invite(EMAIL,'player'))
        with self.c.tx() as db:
            return factors.session_for(db,EMAIL,tag(credential),method,b'synthetic')

    def setup_code(self,session):
        return json.loads(self.request('/central/api',200,'POST',session,'setup21')[0])['once']

    def test_migrate(self):
        session=self.existing()
        self.assertTrue(self.c.snapshot(EMAIL,session)['setup21'])
        code=self.setup_code(session)
        self.begin('new')
        self.assertFalse(self.out)
        t=self.begin('web',code)
        self.begin('web',code)
        self.assertEqual(len(self.out),1)
        s,gid,_=self.api.native('finish',self.out.pop().encode(),t).decode().split('\n')
        self.assertTrue(self.c.assignment(s))
        self.request('/central/api',403,'POST',session,'setup21')
        login=self.begin('login')
        self.assertEqual(self.c.finish(login,self.out.pop())['gid'],gid)
        with self.c.tx() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM account').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM fg_player').fetchone()[0],1)

    def test_expiry(self):
        session=self.existing()
        code=self.setup_code(session)
        with patch.object(trust,'now',return_value=trust.now()+601):
            self.begin('web',code)
            self.assertFalse(self.out)
            self.request('/central/api',403,'POST',session,'setup21')

    def test_logout(self):
        session=self.existing()
        ticket=self.begin('web',self.setup_code(session))
        self.c.logout(EMAIL,session)
        with self.assertRaises(ValueError):
            self.c.finish(ticket,self.out.pop())

    def test_no_passkey(self):
        self.request('/central/api',403,'POST',self.existing('email'),'setup21')

    def test_mail(self):
        path=self.tmp/'mail.sock'
        seen=[]
        with patch('central_open21.MAIL_SOCKET',path),socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen(1)
            listener.settimeout(4)
            def worker():
                for response in (b'OK\n',b'NO\n'):
                    with listener.accept()[0] as conn:
                        with conn.makefile('rb') as stream:
                            seen.append(json.loads(stream.read(2048)))
                        conn.sendall(response)
            thread=threading.Thread(target=worker,daemon=True)
            thread.start()
            player_mail(EMAIL,'00000000','new')
            with self.assertRaises(ValueError):
                player_mail(EMAIL,'00000000','login')
            thread.join(5)
            self.assertEqual([r['mode'] for r in seen],['new','login'])
            with self.assertRaises(ValueError):
                player_mail(EMAIL+'\nother','00000000','new')


if __name__=='__main__':
    unittest.main(verbosity=2)
