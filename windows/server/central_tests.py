"""D10.10 Linux integration tests using public, already signed artifacts."""
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import central_api as api
from central import Central, trust
from d9 import digest

PUBLIC=Path('public')
FIX=Path('fixtures')
ADDRESS=['192.0.2.10',27018,27031]


class TestCentral(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.c=Central(self.root/'state', PUBLIC)
        for role in trust.ROLES:
            self.c.sync(role,(PUBLIC/(role+'.bundle')).read_bytes())
        self.c.update(PUBLIC/'rc3')
        self.socket=self.c.state/'test.sock'
        self.server=api.Local(str(self.socket),api.Handler)
        self.server.central=self.c
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':0.01})
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self,action,**kwargs):
        return api.call(self.socket,action,**kwargs)

    def account(self,name,kind='player'):
        login=name+'@example.invalid'
        invitation=self.c.invite(login,kind)
        credential=self.call('register',login=login,invitation=invitation)
        session=self.call('login',login=login,credential=credential)
        return dict(login=login,session=session,credential=credential)

    def enroll(self,user,fixture,addr=None,previous=None):
        return self.call('enroll',session=user['session'],csr=(FIX/(fixture+'.csr')).read_text(),
                         address=addr,previous=previous)

    def issue(self,user,fixture,addr=None,previous=None):
        record=self.enroll(user,fixture,addr,previous)
        self.c.approve(record['id'],record['proof'],addr)
        api.reconcile(self.c)
        job=next((self.c.state/'out').glob(record['proof']+'*.json'))
        self.assertEqual(json.loads(job.read_text())['id'],record['id'])
        answer=self.c.state/'in'/(job.stem+'.crt')
        shutil.copyfile(FIX/(fixture+'.crt'),answer)
        api.reconcile(self.c)
        self.assertFalse(answer.exists())
        self.assertFalse(job.exists())
        with self.c.tx() as db:
            return dict(db.execute("SELECT * FROM identity WHERE id=?",(record['id'],)).fetchone())

    def test_api_no_admin_or_path_access(self):
        for action in ('approve','invite','revoke','health','jobs','__dict__'):
            with self.assertRaises(ValueError):
                self.call(action)
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(self.socket))
            s.sendall(b'{"v":1,"v":2,"action":"health","args":{}}\n')
            self.assertFalse(json.loads(s.recv(4096))['ok'])
        user=self.account('member')
        with self.assertRaises(ValueError):
            self.call('chunk',session=user['session'],manifest=trust.RC3,file='../central.db',offset=0)

    def test_concurrent_register_session_expiry(self):
        login='double@example.invalid'
        code=self.c.invite(login,'player')
        def register(i):
            try:
                return self.c.register(login,code)
            except ValueError:
                return None
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            replies=list(pool.map(register,range(4)))
        self.assertEqual(replies.count(None),3)
        credential=next(filter(None,replies))
        session=self.c.login(login,credential)
        with patch.object(trust,'now',return_value=trust.now()+901):
            with self.assertRaises(ValueError):
                self.c.status(session)
        self.c.block(login)
        with self.assertRaises(ValueError):
            self.c.login(login,credential)
        with self.c.tx() as db:
            dump='\n'.join(db.iterdump())
            for secret in [code,credential,session]:
                self.assertNotIn(secret,dump)

    def test_owner_endpoint_and_csr(self):
        user=self.account('a')
        owner=self.account('o','owner')
        with self.assertRaises(ValueError):
            self.enroll(user,'server',ADDRESS)
        with self.assertRaises(ValueError):
            self.enroll(owner,'1')
        with self.assertRaises(ValueError):
            self.enroll(owner,'server',['127.0.0.1',1234,1234])
        rec=self.enroll(owner,'server',ADDRESS)
        with self.assertRaises(ValueError):
            self.c.approve(rec['id'],rec['proof'],[ADDRESS[0],27019,27031])
        with self.assertRaises(ValueError):
            self.c.approve(rec['id'],'0'*64,ADDRESS)
        self.assertEqual(self.c.jobs(),[])
        self.c.approve(rec['id'],rec['proof'],ADDRESS)
        with self.assertRaises(ValueError):
            self.c.publish(rec['id'],(FIX/'1.crt').read_bytes())

    def test_certificate_mismatch_and_revoked(self):
        for name,fixture,answer in [('one','1','player'),('denied','0','0')]:
            user=self.account(name)
            rec=self.enroll(user,fixture)
            self.c.approve(rec['id'],rec['proof'])
            with self.assertRaises(ValueError):
                self.c.publish(rec['id'],(FIX/(answer+'.crt')).read_bytes())
            self.assertEqual(self.c.status(user['session'])[0]['status'],'approved')
            self.c.revoke(rec['id'])
        self.assertFalse(self.c.jobs())

    def test_renewal_signed_replacement(self):
        user=self.account('rotate')
        prior=self.issue(user,'1')
        with self.assertRaises(ValueError):
            self.enroll(self.account('other'),'player',previous=prior['id'])
        new=self.issue(user,'player',previous=prior['id'])
        self.assertGreater(new['expires'],prior['expires'])
        with self.c.tx() as db:
            with self.assertRaises(ValueError):
                self.c.live(db,prior['id'],'client')
            self.c.live(db,new['id'],'client')
        self.assertEqual(sum('certificate' in r for r in self.c.status(user['session'])),1)

    def test_scheduler_idempotent_no_early_cutover(self):
        user=self.account('renew')
        prior=self.issue(user,'1')
        # Only the isolated DB deadline is accelerated. The clock and cert stay untouched.
        with self.c.tx() as db:
            db.execute('UPDATE identity SET expires=?',(trust.now()+3600,))
        self.c.schedule()
        self.c.schedule()
        self.assertEqual(len(self.c.jobs()),1)
        self.assertEqual(self.c.jobs()[0]['prior'],prior['fp'])
        self.assertTrue(self.c.status(user['session'])[0]['renew'])
        self.c.revoke(prior['id'])
        self.assertFalse(self.c.jobs())

    def test_multiserver_admission_and_revocation(self):
        owner,other=[self.account(x,'owner') for x in ('first','second')]
        a,b=[self.account(x) for x in ('a','b')]
        x,y=self.issue(a,'1'),self.issue(b,'player')
        s=self.issue(owner,'server',ADDRESS)
        # No second server certificate exists. Isolate a synthetic policy-only row.
        with self.c.tx() as db:
            db.execute("""INSERT INTO identity(id,role,login,csr,status,ip,game,auth,expires,fp)
                 VALUES('sim-2','server',?,X'00','active','192.0.2.2',27018,27031,?,?)""",
                       (other['login'],s['expires'],'b'*64))
        def grant(o,name,u,allow=True):
            self.call('grant',session=o['session'],server=name,player=u['login'],allow=allow)
        def check(o,name,p,fp,version=trust.RC3):
            return self.call('decision',session=o['session'],server=name,server_fp=fp,player=p['id'],
                             client_fp=p['fp'],manifest=version,protocol=9)
        grant(owner,s['id'],a)
        grant(other,'sim-2',b)
        with self.assertRaises(ValueError):
            grant(other,s['id'],b)
        with self.assertRaises(ValueError):
            check(owner,s['id'],y,s['fp'])
        with self.assertRaises(ValueError):
            check(owner,s['id'],x,s['fp'],'0'*64)
        with self.assertRaises(ValueError):
            check(owner,s['id'],x,'b'*64)
        grant(owner,s['id'],b)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            values=list(pool.map(lambda i:check(owner,s['id'],x if i%2 else y,s['fp']),range(24)))
        self.assertTrue(all(v['policy']=='eligible' and not v['cache'] for v in values))
        grant(owner,s['id'],b,False)
        with self.assertRaises(ValueError):
            check(owner,s['id'],y,s['fp'])
        self.c.revoke(x['id'])
        with self.assertRaises(ValueError):
            check(owner,s['id'],x,s['fp'])
        self.assertEqual(check(other,'sim-2',y,'b'*64)['policy'],'eligible')
        self.c.block(other['login'])
        with self.assertRaises(ValueError):
            check(other,'sim-2',y,'b'*64)

    def test_signed_update(self):
        session=self.account('stage')['session']
        target=api.stage(self.socket,session,self.root)
        self.assertEqual(trust.release(target)[0],trust.RC3)
        self.assertIsNone(api.stage(self.socket,session,self.root,trust.RC3))
        (target/trust.FILES[0]).write_bytes(b'synthetic corruption')
        with self.assertRaises(ValueError):
            trust.release(target)
        with self.c.tx() as db:
            db.execute("UPDATE policy SET level=4,manifest='newer'")
        with self.assertRaises(ValueError):
            self.c.update(PUBLIC/'rc3')

    def test_crl_stale_corruption_restart(self):
        bundle=(PUBLIC/'client.bundle').read_bytes()
        with self.assertRaises(api.InvalidSignature):
            self.c.sync('client',bundle[:-1]+bytes([bundle[-1]^1]))
        with self.assertRaises(ValueError):
            self.c.sync('server',bundle)
        expiry=trust.envelope(PUBLIC,'client',bundle)[2]
        with patch.object(trust,'now',return_value=expiry):
            with self.assertRaises(ValueError):
                self.c.sync('client',bundle)
        with self.c.tx() as db:
            db.execute("UPDATE trust SET number=number+1,data=X'00' WHERE role='client'")
        restored=Central(self.c.state,PUBLIC)
        with self.assertRaises(ValueError):
            restored.sync('client',bundle)

    def test_expired_session_release_and_trust(self):
        user=self.account('clock')
        current=self.issue(user,'1')
        with self.c.tx() as db:
            db.execute('UPDATE trust SET end=? WHERE role=?',(trust.now(),'client'))
        state=self.c.status(user['session'])[0]
        self.assertEqual(state['status'],'unavailable')
        self.assertNotIn('certificate',state)
        with self.c.tx() as db:
            db.execute('UPDATE policy SET expires=?',(trust.now(),))
            with self.assertRaises(ValueError):
                self.c.live(db,current['id'],'client')
        with self.assertRaises(ValueError):
            self.call('version',session=user['session'],installed=trust.RC3)
        self.c.login(user['login'],user['credential'])
        with self.assertRaises(ValueError):
            self.c.status(user['session'])

    def test_server_renewal_does_not_accept_replay(self):
        owner=self.account('due','owner')
        server=self.issue(owner,'server',ADDRESS)
        deadline=trust.now()+60
        with self.c.tx() as db:
            db.execute('UPDATE identity SET expires=?',(deadline,))
        self.c.schedule()
        self.c.publish(server['id'],server['cert'])
        self.assertEqual(self.c.jobs()[0]['prior'],server['fp'])
        self.assertEqual(self.c.status(owner['session'])[0]['expires'],deadline,
                         'replay must not renew')
        self.c.revoke(server['id'])
        self.assertFalse(self.c.jobs())

    def test_denied_late_provider_and_old_request(self):
        user=self.account('late')
        rec=self.enroll(user,'player')
        self.c.approve(rec['id'],rec['proof'])
        api.reconcile(self.c)
        self.c.block(user['login'])
        with self.assertRaises(ValueError):
            self.c.publish(rec['id'],(FIX/'player.crt').read_bytes())
        api.reconcile(self.c)
        self.assertEqual(list((self.c.state/'out').glob('*.json')),[])
        self.assertFalse(self.c.jobs())


if __name__=='__main__':
    os.umask(0o077)
    unittest.main(verbosity=2)
