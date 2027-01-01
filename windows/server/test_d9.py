import concurrent.futures
import http.client
from pathlib import Path
import sqlite3
from contextlib import closing
import tempfile
import threading
import unittest
import d9


class QueueTest(unittest.TestCase):
    login = 'test@example.invalid'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old = d9.DB
        self.addCleanup(setattr, d9, 'DB', old)
        d9.DB = Path(tmp.name) / 'db'
        d9.init()
        self.token = d9.invite(self.login)

    def test_rejections(self):
        for who, code in [('other@example.invalid',self.token),(self.login,'0'*64),(self.login,self.token)]:
            with self.assertRaises(ValueError):
                d9.submit(who,code,b'bad')
        with self.assertRaises(ValueError):
            d9.invite(self.login)
        with closing(sqlite3.connect(d9.DB)) as db, db:
            db.execute('UPDATE invites SET expires=0')
        with self.assertRaises(ValueError):
            d9.submit(self.login,self.token,b'expired')

    def test_public(self):
        if not Path('1.csr').exists():
            self.skipTest('requires public fixtures')
        a,b = [Path(f'{i}.csr').read_bytes() for i in (1,2)]
        def attempt(body):
            try:
                d9.submit(self.login,self.token,body)
                return body
            except ValueError:
                return None
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(attempt,[a,b]))
        self.assertEqual(results.count(None),1)
        body = next(x for x in results if x)
        self.assertEqual(attempt(body),body)
        with self.assertRaises(ValueError):
            d9.submit('guest@example.invalid',self.token,body)
        with self.assertRaises(ValueError):
            d9.submit(self.login,'0'*64,body)

    def test_delivery(self):
        if not Path('1.csr').exists():
            self.skipTest('requires public fixtures')
        a=Path('1.csr').read_bytes()
        name,proof=d9.parse(a)
        self.assertEqual(proof,'b6eade0d0ffbd89a0b0eb94bc1b484acefd3efcad5db7f23fb54e69a2f9eb32a')
        service=d9.Server(('127.0.0.1',0),d9.Handler)
        self.addCleanup(service.server_close)
        thread=threading.Thread(target=service.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(service.shutdown)
        def post(login):
            c=http.client.HTTPConnection(*service.server_address,timeout=3)
            c.request('POST','/v1/enroll',a,{'Tailscale-User-Login':login,'X-FG-Invite':self.token})
            r=c.getresponse()
            return r.status,r.read()
        self.assertEqual(post('bad')[0],403)
        self.assertEqual(post(self.login)[0],202)
        ca=Path('client-ca.crt').read_bytes()
        with self.assertRaises(ValueError):
            d9.publish(name,Path('0.crt').read_bytes(),ca)
        d9.publish(name,Path('1.crt').read_bytes(),ca)
        status,cert=post(self.login)
        self.assertEqual(status,200)
        self.assertIn(b'BEGIN CERTIFICATE',cert)
        with self.assertRaises(ValueError):
            d9.invite(self.login)
        with self.assertRaises(ValueError):
            d9.invite(self.login,'client-'+'0'*32)
        self.assertNotEqual(d9.invite(self.login,name),self.token)


if __name__ == '__main__':
    unittest.main()
