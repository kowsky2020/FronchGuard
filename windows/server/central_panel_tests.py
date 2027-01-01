"""Public artifacts only. Disposable Central database and local policy socket."""
import io
import os
import subprocess
import json
import socket
import socketserver
import threading
import unittest
from central_tests import TestCentral, PUBLIC, FIX, ADDRESS, trust
from central_web import Panel, Portal, Policy, HOST, ORIGIN

ADMIN='admin@example.invalid'
PLAYER='player@example.invalid'
OWNER='owner@example.invalid'


class TestPanel(unittest.TestCase):
    setUp=TestCentral.setUp

    def init(self):
        self.c=Portal(self.c.state,PUBLIC)
        self.app=Panel(self.c)
        self.sessions={}
        self.access(ADMIN,self.c.bootstrap(ADMIN))

    def request(self,user,op=None,args=None,path='/central/api',status=200,**headers):
        data=json.dumps(dict(op=op,args=args or {})).encode()
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=HOST,HTTP_TAILSCALE_USER_LOGIN=user,
                 PATH_INFO=path,REQUEST_METHOD='POST' if op else 'GET',
                 HTTP_ORIGIN=ORIGIN,HTTP_X_FG_PANEL='1',CONTENT_TYPE='application/json',
                 HTTP_COOKIE=self.sessions.get(user,''),CONTENT_LENGTH=str(len(data)))
        env.update(headers)
        env['wsgi.input']=io.BytesIO(data)
        result=[]
        body=b''.join(self.app(env,lambda s,h:result.extend([int(s[:3]),dict(h)])))
        self.assertEqual(result[0],status,(op,path))
        if 'Set-Cookie' in result[1]:
            cookie=result[1]['Set-Cookie']
            self.assertIn('Secure; HttpOnly; SameSite=Strict',cookie)
            self.sessions[user]=cookie.split(';')[0]
        if result[1].get('Content-Type')=='application/zip':
            return body
        return json.loads(body) if op else body

    def access(self,user,secret):
        self.request(user,'login',dict(code=secret))

    def add(self,user,kind):
        code=self.request(ADMIN,'invite',dict(login=user,kind=kind))['once']
        secret=self.request(user,'register',dict(code=code))['once']
        self.request(user,'register',dict(code=code),status=403)
        self.access(user,secret)

    def test_headers(self):
        self.init()
        for h in [dict(HTTP_HOST='invalid'),dict(HTTP_ORIGIN='null'),dict(HTTP_X_FG_PANEL=''),
                  dict(REMOTE_ADDR='192.0.2.1'),dict(HTTP_TAILSCALE_USER_LOGIN=PLAYER),
                  dict(HTTP_TAILSCALE_USER_LOGIN='')]:
            self.request(ADMIN,'snapshot',status=403,**h)
        with self.assertRaises(ValueError):
            self.c.bootstrap(PLAYER)
        self.request(ADMIN,'logout')
        self.request(ADMIN,'snapshot',status=403)

    def test_release(self):
        self.init()
        self.assertEqual(self.request(ADMIN,path='/central/version').decode(),trust.RC3)
        for name in ('fg-release.tsv','fg-release.sig',*trust.FILES):
            self.assertEqual(self.request(ADMIN,path='/central/release/'+name),(PUBLIC/'rc3'/name).read_bytes())
        self.request(ADMIN,path='/central/release/../central.py',status=403)
        for path in ('','panel.css','panel.js'):
            self.assertTrue(self.request(ADMIN,path='/central/'+path))

    def test_device_api_and_rotation(self):
        self.init()
        self.add(PLAYER,'player')
        def post(code,name,status):
            csr=(FIX/(name+'.csr')).read_bytes()
            env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=HOST,HTTP_TAILSCALE_USER_LOGIN=PLAYER,
                     REQUEST_METHOD='POST',PATH_INFO='/central/device',CONTENT_TYPE='application/pkcs10',
                     CONTENT_LENGTH=str(len(csr)),HTTP_X_FG_INVITE=code)
            env['wsgi.input']=io.BytesIO(csr)
            result=[]
            body=b''.join(self.app(env,lambda s,h:result.append(int(s[:3]))))
            self.assertEqual(result,[status])
            if status==200:
                self.assertEqual(body,(FIX/(name+'.crt')).read_bytes())
        expired=self.request(PLAYER,'device')['once'].split('d11-')[1]
        with self.c.tx() as db:
            db.execute('UPDATE panel_device SET deadline=0')
        post(expired,'1',403)
        previous=None
        for name in ('1','player'):
            code=self.request(PLAYER,'device',dict(previous=previous))['once'].split('d11-')[1]
            post(code,name,202)
            post(code,name,202)
            row=self.request(PLAYER,'snapshot')['identities'][0]
            self.request(ADMIN,'approve',row)
            post(code,name,202)
            if previous:
                post(old,'1',200)
            self.c.publish(row['id'],(FIX/(name+'.crt')).read_bytes())
            post(code,name,200)
            if previous:
                post(old,'1',403)
            previous,old=row['id'],code

    def test_access(self):
        self.init()
        other='other@example.invalid'
        for login,kind in [(PLAYER,'player'),(OWNER,'owner'),(other,'owner')]:
            self.add(login,kind)
            self.assertNotIn('accounts',self.request(login,'snapshot'))
            self.request(login,'invite',dict(login='evil@example.invalid',kind='owner'),status=403)
        code=self.request(PLAYER,'device')['once'].split('d11-')[1]
        csr=(FIX/'player.csr').read_bytes()
        with self.assertRaises(ValueError):
            self.c.bind(other,code,csr)
        self.assertIsNone(self.c.bind(PLAYER,code,csr))
        with self.assertRaises(ValueError):
            self.c.bind(PLAYER,code,(FIX/'1.csr').read_bytes())
        client=self.request(PLAYER,'snapshot')['identities'][0]
        server=self.request(OWNER,'server',dict(csr=(FIX/'server.csr').read_text(),
                            ip=ADDRESS[0],game=ADDRESS[1],auth=ADDRESS[2]))
        self.request(ADMIN,'approve',dict(**server,endpoint='invalid'),status=403)
        server['endpoint']='192.0.2.10:27018/27031'
        for row,name in [(client,'player'),(server,'server')]:
            self.request(OWNER,'approve',row,status=403)
            self.request(ADMIN,'approve',row)
            self.c.publish(row['id'],(FIX/(name+'.crt')).read_bytes())
        self.assertEqual(self.c.bind(PLAYER,code,csr),(FIX/'player.crt').read_bytes())
        self.request(other,'certificate',dict(id=server['id']),status=403)
        with self.c.tx() as db:
            fps=[db.execute('SELECT fp FROM identity WHERE id=?',(r['id'],)).fetchone()[0] for r in (server,client)]
        path=str(self.root/'guard.sock')
        svc=socketserver.UnixStreamServer(path,Policy)
        svc.portal=self.c
        threading.Thread(target=svc.serve_forever,args=(0.01,),daemon=True).start()
        self.addCleanup(svc.server_close)
        self.addCleanup(svc.shutdown)
        def verdict(expected):
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(2)
                sock.connect(path)
                sock.sendall((' '.join(fps)+'\n').encode())
                self.assertEqual(sock.recv(3),expected+b'\n')
            if 'FG_TEST_AUTH' in os.environ:
                subprocess.run([os.environ['FG_TEST_AUTH'],'central_guard::d11_policy','--ignored','--exact'],
                    check=True,timeout=5,env=dict(os.environ,FG_TEST_SOCKET=path,FG_TEST_EXPECT=expected.decode()))
        grant=dict(server=server['id'],player=PLAYER,allow=True)
        verdict(b'NO')
        self.request(other,'grant',grant,status=403)
        self.request(OWNER,'grant',grant)
        verdict(b'OK')
        self.assertEqual(len(self.request(PLAYER,'snapshot')['recent']),1)
        self.assertFalse(self.request(other,'snapshot')['recent'])
        pause=dict(grant,minutes=10,reason='review')
        self.request(other,'pause',pause,status=403)
        self.request(OWNER,'pause',dict(pause,minutes=1441),status=403)
        self.request(OWNER,'pause',pause)
        verdict(b'NO')
        self.request(OWNER,'resume',grant)
        verdict(b'OK')
        self.request(ADMIN,'revoke',dict(id=client['id'],confirm=client['id']))
        verdict(b'NO')


if __name__=='__main__':
    unittest.main(module=None,argv=['tests','central_panel_tests.TestPanel'])
