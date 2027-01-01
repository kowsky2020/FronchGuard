"""Offline verification with a disposable synthetic signing key."""
import unittest
from unittest.mock import patch
import central_route25 as r
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Tests(unittest.TestCase):
    def test_scope(self):
        key = Ed25519PrivateKey.generate()
        ip = '203.0.113.11'
        now = r.LIMIT-300
        def sign(msg):
            return key.sign(msg)+msg
        raw = sign(r.message(ip, now, r.LIMIT))
        with self.assertRaises(InvalidSignature):
            r.verify(raw, ip)
        with patch.object(r.trust, 'RELEASE_KEY', key.public_key().public_bytes_raw()), \
             patch.object(r.trust, 'now', return_value=now):
            self.assertEqual(r.verify(raw, ip), raw)
            with self.assertRaises(InvalidSignature):
                r.verify(raw[:-1]+b'!', ip)
            with self.assertRaises(ValueError):
                r.verify(raw, '8.8.8.8')
            for start, end in [(now-1,now),(now+1,r.LIMIT),(now,r.LIMIT+1),(now-31*86400,r.LIMIT)]:
                with self.assertRaises(ValueError):
                    r.verify(sign(r.message(ip,start,end)), ip)
            for addr in ('127.0.0.1','192.0.2.10','100.64.0.1','169.254.169.254','224.1.1.1'):
                with self.assertRaises(ValueError):
                    r.verify(sign(r.message(addr,now,r.LIMIT)),addr)
            for s in [r.RC6,r.SITE,'FG-DELIVERY-25']:
                with self.assertRaises(ValueError):
                    r.verify(sign(raw[64:].replace(s.encode(),b'wrong')),ip)

    def test_scope_of_gateway(self):
        self.assertNotIn('host', r.RouteGateway.ops)
        self.assertIn('route25', r.RouteGateway.ops)
        self.assertNotIn('route25', r.Gateway.ops)

    def test_anonymous_endpoint(self):
        import io
        import central_tests21
        from types import SimpleNamespace
        fixture=central_tests21.Tests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        key=Ed25519PrivateKey.generate()
        ip='203.0.113.11'
        start=r.trust.now()
        msg=r.message(ip,start,start+60)
        route=key.sign(msg)+msg
        (fixture.c.public/'route25.bin').write_bytes(route)
        with patch.object(r.trust,'RELEASE_KEY',key.public_key().public_bytes_raw()), \
             patch.object(r,'profile'), patch.object(r,'address',return_value=ip):
            api=r.RouteGateway(fixture.c,None,SimpleNamespace(binary=b'',end=start+90))
            def call(status='200 OK',**override):
                env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=r.SITE,REQUEST_METHOD='POST',
                         CONTENT_TYPE='application/octet-stream',CONTENT_LENGTH='1',
                         HTTP_X_FG_INVITE='0'*64,PATH_INFO='/central/d17/route25')
                env['wsgi.input']=io.BytesIO(b'-')
                env.update(override)
                result=[]
                data=b''.join(api(env,lambda s,h:result.append(s)))
                self.assertEqual(result,[status])
                return data
            self.assertEqual(call(),route)
            self.assertEqual(call(PATH_INFO='/central/d17/version'),r.RC6.encode())
            for change in (dict(HTTP_COOKIE='test'),dict(HTTP_HOST='other.invalid'),
                           dict(HTTP_X_FG_INVITE='1'*64),dict(REQUEST_METHOD='GET')):
                call('403 Forbidden',**change)
            with patch.object(r.trust,'now',return_value=start+60):
                call('403 Forbidden')


if __name__ == '__main__':
    unittest.main()
