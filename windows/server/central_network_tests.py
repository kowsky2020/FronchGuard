"""D16 sandbox. Public signed samples, fake transport, temporary DB."""
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path
import central_gateway as gw
from central_migrate import migrate, fp
from central_panel_tests import ADMIN, OWNER, PLAYER, FIX
from central_network import Network, trust, token, tag
from central_web import GuardServer, Policy

SERVER='server-dynamic'
OTHER='server-second'
PASSWORD='lmufxwohv aknydzq gcepjbts'
CSR=(FIX/'player.csr').read_bytes()
CERT=(FIX/'player.crt').read_bytes()


class NetworkTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        c=self.c=Network(self.base/'state',Path('public'))
        for role in trust.ROLES:
            c.sync(role,(c.public/(role+'.bundle')).read_bytes())
        c.update(c.public/'rc3')
        self.admin=c.login(ADMIN,c.bootstrap(ADMIN))
        migrate(c)
        self.owner=c.login(OWNER,c.register(OWNER,c.invite(OWNER,'owner')))
        with c.tx() as db:
            db.execute("DELETE FROM permit WHERE player='lab-d8@device.invalid'")
            db.execute("DELETE FROM identity WHERE login='lab-d8@device.invalid'")
            # Second synthetic post-mTLS policy input. No imitation of a signed cert.
            db.execute("""INSERT INTO identity(id,role,login,csr,status,fp,expires,serial)
                VALUES(?,'server',?,X'00','active',?,?,?)""",(OTHER,OWNER,'b'*64,trust.now()+864000,'test'))
        self.out=[]
        self.app=gw.Gateway(c,lambda login,code,mode:self.out.append(code))

    def post(self,op,data,session='',want=200,**extra):
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=gw.web.SITE,PATH_INFO=gw.PREFIX+op,
                 REQUEST_METHOD='POST',CONTENT_TYPE='application/octet-stream',
                 HTTP_X_FG_INVITE=session,CONTENT_LENGTH=str(len(data)),**extra)
        env['wsgi.input']=io.BytesIO(data)
        status=[]
        body=b''.join(self.app(env,lambda s,h:status.append(int(s[:3]))))
        self.assertEqual(status,[want],op)
        return body

    def begin(self,mode='new',password=PASSWORD,backup=''):
        return self.post('begin','\n'.join([PLAYER,mode,password,backup]).encode()).decode()

    def register(self):
        ticket=self.begin()
        code=self.out[-1].encode()
        self.session,self.gid,self.backup=self.post('finish',code,ticket).decode().split('\n')
        self.post('finish',code,ticket,403)
        self.assertTrue(self.gid.startswith('FG-'))

    def enroll(self):
        self.register()
        self.post('device',CSR,self.session,403)
        name=trust.request('client',CSR)[0]
        with patch('central_network.assign_name',return_value=name):
            self.assertEqual(self.post('assign',b'-',self.session),name.encode())
        self.post('device',(FIX/'1.csr').read_bytes(),self.session,403)
        device=self.post('device',CSR,self.session)
        self.post('assign',b'-',self.session,403)
        self.receipt=self.post('device',CSR,self.session).decode()
        self.post('certificate',CSR,device.decode(),403)
        self.post('certificate',CSR,'0'*64,403)
        self.post('device',(FIX/'1.csr').read_bytes(),self.session,403)
        self.post('certificate',CSR,self.receipt,202)
        self.assertEqual(self.c.cycle(lambda job:None),0)
        with self.assertRaises(ValueError):
            self.c.cycle(lambda job:(FIX/'1.crt').read_bytes())
        self.post('certificate',CSR,self.receipt,202)
        def issue(job):
            self.assertEqual(job['csr'].encode(),CSR)
            self.assertIsNone(job['prior'])
            return CERT
        self.assertEqual(self.c.cycle(issue),1)
        self.assertEqual(self.c.cycle(issue),0)
        self.assertEqual(self.post('certificate',CSR,self.receipt),CERT)

    def visible(self,server,flag=True):
        self.c.moderate(self.admin,'visibility',dict(server=server,confirm=server,public=flag))

    def test_identity(self):
        self.register()
        self.begin('login','incorrect test password')
        self.assertEqual(len(self.out),1)
        ticket=self.begin('recover','a replacement password',self.backup)
        new,gid,backup=self.post('finish',self.out[-1].encode(),ticket).decode().split('\n')
        self.assertEqual(gid,self.gid)
        self.assertNotEqual(self.backup,backup)
        self.post('cases',b'-',self.session,403)
        self.post('cases',b'-',new)
        self.begin('recover',PASSWORD,self.backup)
        self.assertEqual(len(self.out),2)
        t=self.begin('login','a replacement password')
        session=self.post('finish',self.out[-1].encode(),t).decode().split('\n')[0]
        self.post('logout',b'-',session)
        self.post('cases',b'-',session,403)

    def test_expiry(self):
        t=self.begin()
        code=self.out[-1]
        for _ in range(5):
            self.post('finish',f'{(int(code)+1)%100000000:08d}'.encode(),t,403)
        self.post('finish',code.encode(),t,403)
        t=self.begin()
        with patch.object(trust,'now',return_value=trust.now()+301):
            self.post('finish',self.out[-1].encode(),t,403)
        self.post('device',CSR,'0'*64,403)
        self.post('begin',b'test',want=403,HTTP_ORIGIN='null')
        self.post('certificate',CSR,want=403,HTTP_COOKIE='fake')
        self.post('begin',b'x'*4097,want=403)

    def test_network(self):
        self.enroll()
        path=str(self.base/'policy.sock')
        guard=GuardServer(path,Policy)
        guard.portal=self.c
        self.addCleanup(guard.server_close)
        threading.Thread(target=guard.serve_forever,daemon=True).start()
        self.addCleanup(guard.shutdown)
        def access(expected):
            result=[]
            for server in (fp('server'),'b'*64):
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(1)
                    sock.connect(path)
                    sock.sendall((server+' '+fp('player')+'\n').encode())
                    result.append(sock.recv(16).strip().decode())
            self.assertEqual(' '.join(result),expected)
        access('NO NO')
        self.visible(SERVER)
        self.visible(OTHER)
        access('OK OK')
        self.c.grant(self.admin,SERVER,PLAYER,False)
        access('NO OK')
        self.c.grant(self.admin,SERVER,PLAYER,True)
        access('OK OK')
        args=dict(gid=self.gid,confirm=self.gid,hours=1,reason='rules',evidence='synthetic test evidence')
        with self.assertRaises(ValueError):
            self.c.moderate(self.owner,'ban',dict(args,server=SERVER))
        local=self.c.moderate(self.owner,'ban',dict(args,server=OTHER))
        access('OK NO')
        self.assertEqual(self.c.snapshot(OWNER,self.owner)['cases'][0]['ref'],local)
        self.c.moderate(self.owner,'review',dict(ref=local,lift=True,decision='local decision'))
        access('OK OK')
        ban=dict(args,reason='cheat-confirmed',hours=0)
        for session in (self.owner,self.session):
            with self.assertRaises(ValueError):
                self.c.moderate(session,'ban',ban)
        with self.assertRaises(ValueError):
            self.c.moderate(self.admin,'ban',dict(ban,reason='incompatible'))
        ref=self.c.moderate(self.admin,'ban',ban)
        access('NO NO')
        self.post('certificate',CSR,self.receipt,403)
        self.assertNotIn(b'evidence',self.post('cases',b'-',self.session))
        self.post('appeal',(ref+'\nsolicito revision').encode(),self.session)
        self.post('appeal',(ref+'\nsolicito revision').encode(),self.session,403)
        review=dict(ref=ref,lift=True,decision='appeal accepted')
        with self.assertRaises(ValueError):
            self.c.moderate(self.owner,'review',review)
        self.c.moderate(self.admin,'review',review)
        access('OK OK')
        self.c.moderate(self.admin,'ban',dict(ban,hours=1))
        access('NO NO')
        with patch.object(trust,'now',return_value=trust.now()+3601):
            access('OK OK')
        self.c.revoke(trust.request('client',CSR)[0])
        self.post('certificate',CSR,self.receipt,403)

    def test_renewal(self):
        self.enroll()
        with self.c.tx() as db:
            db.execute('UPDATE identity SET expires=? WHERE fp=?',(trust.now()+300,fp('player')))
        jobs=[]
        self.c.cycle(jobs.append)
        self.assertEqual(len(jobs),1)
        self.assertEqual(jobs[0]['prior'],fp('player'))
        self.assertEqual(self.c.cycle(lambda job:CERT),0)
        self.assertEqual([j for j in self.c.jobs() if j['id']==jobs[0]['id']],jobs)
        with self.c.tx() as db:
            db.execute('UPDATE trust SET end=?',(trust.now(),))
        self.post('certificate',CSR,self.receipt,403)


if __name__=='__main__':
    unittest.main(verbosity=2)
