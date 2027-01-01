"""Disposable player signup on an isolated database with synthetic mail."""
import io
import json
import queue
import secrets
import time
import tempfile
import subprocess
import threading
import unittest
from wsgiref.simple_server import make_server
from central_players24 import Players,SITE,API,COOKIE,ROOT
from central_compat23 import Compat
from central_browser import call,poll
import central_tests21 as lab

EMAIL='test24@example.invalid'
USER='player_24'
PW='test-only account password'


class TestPlayer(unittest.TestCase):
    def setUp(self):
        self.lab=lab.Tests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.c=self.lab.c
        self.q=queue.Queue()
        self.app=Players(self.lab.web,self.c,lambda l,k,m:self.q.put(k))

    def post(self,op,status=200,cookie='',origin='https://'+SITE,**args):
        raw=json.dumps(dict(op=op,**args)).encode()
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=SITE,HTTP_ORIGIN=origin,
            PATH_INFO=API,REQUEST_METHOD='POST',CONTENT_TYPE='application/json',
            CONTENT_LENGTH=str(len(raw)),HTTP_X_FG_PLAYER='1',HTTP_COOKIE=cookie)
        env['wsgi.input']=io.BytesIO(raw)
        result=[]
        data=json.loads(b''.join(self.app(env,lambda s,h:result.extend([int(s[:3]),dict(h)]))))
        self.assertEqual(result[0],status)
        self.cookie=result[1].get('Set-Cookie','')
        return data

    def begin(self):
        t=self.post('new',user=USER,email=EMAIL,password=PW)['ticket']
        return t,self.q.get(timeout=2)

    def test_web_to_native(self):
        t,k=self.begin()
        with self.c.tx() as db:
            self.assertFalse(db.execute('SELECT 1 FROM account').fetchone())
        result=self.post('verify',ticket=t,code=k)
        self.assertEqual(len(result['backup']),64)
        cookie=self.cookie
        for attribute in ('HttpOnly','Secure','SameSite=Strict',COOKIE):
            self.assertIn(attribute,cookie)
        cookie=cookie.split(';')[0]
        self.assertNotIn('backup',self.post('me',cookie=cookie))
        self.post('verify',403,ticket=t,code=k)
        with self.c.tx() as db:
            for table in ('permit','identity','session','web_key'):
                self.assertFalse(db.execute('SELECT 1 FROM '+table).fetchone())
        self.post('logout',cookie=cookie)
        self.post('me',403,cookie=cookie)
        t=self.post('login',user=USER.upper(),email='',password=PW)['ticket']
        self.assertEqual(self.post('verify',ticket=t,code=self.q.get(timeout=2))['gid'],result['gid'])
        for login in (USER,EMAIL):
            t=self.lab.api.native('begin',f'{login}\nlogin\n{PW}\n'.encode(),'0'*64).decode()
            raw=self.lab.api.native('finish',self.lab.out.pop().encode(),t).decode()
            self.assertEqual(raw.split('\n')[1],result['gid'])
        self.post('new',user='different',email=EMAIL,password=PW)
        self.post('new',user=USER,email='other@example.invalid',password=PW)
        self.assertTrue(self.q.empty())
        with self.c.tx() as db:
            db.execute('UPDATE account SET blocked=1')
        self.post('login',user=USER,email='',password=PW)
        self.assertTrue(self.q.empty())

    def test_rejections(self):
        a=dict(user=USER,email=EMAIL,password=PW)
        self.post('new',403,origin='https://other.invalid',**a)
        for changes in [dict(user='admin'),dict(user='1'),dict(email='bad'),dict(password='igcep'),dict(role='admin')]:
            self.post('new',403,**(a|changes))
        t,k=self.begin()
        for _ in range(5):
            self.post('verify',403,ticket=t,code=f'{(int(k)+1)%100000000:08d}')
        self.post('verify',403,ticket=t,code=k)
        with self.c.tx() as db:
            db.execute('UPDATE pending24 SET tries=0,expires=0')
        self.post('verify',403,ticket=t,code=k)
        with self.c.tx() as db:
            self.assertFalse(db.execute('SELECT 1 FROM fg_player').fetchone())

    def test_browser(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            driver=subprocess.Popen(['geckodriver','--host','127.0.0.1','--port','4477','--profile-root',tmp],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.addCleanup(driver.wait,timeout=10)
            self.addCleanup(driver.terminate)
            time.sleep(2)
            self.assertIsNone(driver.poll())
            compat=Compat(self.lab.web,ROOT)
            self.app.other=compat
            def app(env,start):
                env['HTTP_HOST']=SITE
                if env.get('HTTP_ORIGIN')==origin:
                    env['HTTP_ORIGIN']='https://'+SITE
                return self.app(env,start)
            with make_server('127.0.0.1',0,app) as srv:
                origin='http://127.0.0.1:'+str(srv.server_port)
                threading.Thread(target=srv.serve_forever,daemon=True).start()
                opts={'browserName':'firefox','moz:firefoxOptions':{'args':['-headless']}}
                sid='/session/'+call('/session',{'capabilities':{'alwaysMatch':opts}})['sessionId']
                def js(script,*args):
                    return call(sid+'/execute/sync',dict(script=script,args=args))
                try:
                    call(sid+'/url',{'url':origin+'/central/'})
                    poll(lambda:js("return document.querySelector('#access a.compat23')!==null && !document.getElementById('playerNext').disabled"))
                    js("""document.getElementById('playerName').value=arguments[0];
                        document.getElementById('playerMail').value=arguments[1];
                        document.getElementById('playerPassword').value=arguments[2];
                        document.getElementById('playerNext').click();""",USER,EMAIL,PW)
                    code=self.q.get(timeout=6)
                    poll(lambda:js("return !document.getElementById('playerVerify').hidden"))
                    js("document.getElementById('playerCode').value=arguments[0];document.querySelector('#playerVerify button').click();",code)
                    poll(lambda:js("return document.getElementById('playerSecret').value.length===64"))
                    js("document.getElementById('playerSaved').click();location.reload()")
                    poll(lambda:js("return !document.getElementById('playerProfile').hidden && !document.getElementById('playerSecret').value"))
                    js("document.getElementById('playerLogout').click()")
                    poll(lambda:js("return !document.getElementById('playerForm').hidden"))
                finally:
                    call(sid,method='DELETE')
                    srv.shutdown()


if __name__=='__main__':
    unittest.main(verbosity=2)
