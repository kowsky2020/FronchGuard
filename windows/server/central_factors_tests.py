"""D14.1 controlled tests. No VM credentials, no real delivery."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import central_public as p
import central_factors as f
import central_mail as mail

ADMIN='admin@example.invalid'


class Factors(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.c=p.Portal(Path(tmp.name)/'db',Path('public'))
        self.secret=self.c.bootstrap(ADMIN)
        self.web=p.Web(self.c)
        with self.c.tx() as db:
            db.execute('INSERT INTO web_key VALUES(?,?,?)',(ADMIN,b'credential',b'first'))
            self.session=f.session_for(db,ADMIN,p.tag(self.secret),'passkey',b'first')

    def start(self):
        with patch.object(f,'deliver') as send:
            r=f.request_mail(self.c,{'code':self.secret})
            self.assertEqual(send.call_args.args[0],ADMIN)
            return dict(**r,otp=send.call_args.args[1])

    def manage(self,op,session=None,**args):
        with self.c.tx() as db:
            return f.manage(db,ADMIN,session or self.session,op,args)

    def test_replay_race(self):
        msg=self.start()
        def login(_):
            try:
                return f.confirm_mail(self.c,msg)
            except ValueError:
                return None
        with ThreadPoolExecutor(4) as pool:
            sessions=list(filter(bool,pool.map(login,range(4))))
        self.assertEqual(len(sessions),1)
        self.assertEqual(self.manage('security',sessions[0])['method'],'email')
        self.assertRaises(ValueError,self.manage,'backups',sessions[0])
        self.assertRaises(ValueError,self.web.begin,{'mode':'add'},sessions[0])

    def test_limits(self):
        msg=self.start()
        self.assertRaises(ValueError,self.start)
        bad=dict(msg,otp=f"{(int(msg['otp'])+1)%100000000:08d}")
        for _ in range(5):
            self.assertRaises(ValueError,f.confirm_mail,self.c,bad)
        self.assertRaises(ValueError,f.confirm_mail,self.c,msg)

    def test_expiration_and_resend(self):
        msg=self.start()
        now=p.trust.now()
        with patch.object(p.trust,'now',return_value=now+301):
            self.assertRaises(ValueError,f.confirm_mail,self.c,msg)
            second=self.start()
            self.assertRaises(ValueError,f.confirm_mail,self.c,msg)
            f.confirm_mail(self.c,second)

    def test_send_failure(self):
        with patch.object(f,'deliver',side_effect=OSError):
            self.assertRaises(OSError,f.request_mail,self.c,{'code':self.secret})
        with self.c.tx() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM web_mail').fetchone()[0],0)

    def test_recipient(self):
        with patch.object(mail,'gmail') as smtp:
            cfg=dict(sender='fg-example-1@example.invalid',recipient=ADMIN)
            self.assertRaises(ValueError,mail.send,cfg,'other@example.invalid 12345678')
            self.assertRaises(ValueError,mail.send,cfg,ADMIN+' 12345678 extra')
            smtp.assert_not_called()
            mail.send(cfg,ADMIN+' 12345678')
            self.assertEqual(smtp.call_args.args[1]['To'],ADMIN)

    def test_backup(self):
        old=self.manage('backups')['codes'][0]
        current=self.manage('backups')['codes']
        self.assertEqual(len(set(current)),8)
        self.assertRaises(ValueError,f.recover,self.c,dict(code=self.secret,backup=old))
        args=dict(code=self.secret,backup=current[0])
        session=f.recover(self.c,args)
        self.assertEqual(self.manage('security',session)['remaining'],7)
        self.assertRaises(ValueError,f.recover,self.c,args)
        self.assertRaises(ValueError,self.manage,'backups',session)

    def test_delete(self):
        original=self.manage('security')['keys'][0]
        self.assertRaises(ValueError,self.manage,'remove-key',id=original['id'])
        with self.c.tx() as db:
            db.execute('INSERT INTO web_extra VALUES(?,?,?,?,?)',(b'second',ADMIN,b'cred2','PC',1))
        self.assertRaises(ValueError,self.manage,'remove-key',id=original['id'])
        with self.c.tx() as db:
            session=f.session_for(db,ADMIN,p.tag(self.secret),'passkey',b'second')
        self.manage('remove-key',session,id=original['id'])
        self.assertTrue(self.manage('security',session)['keys'][0]['current'])

    def test_block_and_reset(self):
        msg=self.start()
        backup=self.manage('backups')['codes'][0]
        with self.c.tx() as db:
            db.execute('UPDATE account SET secret=? WHERE login=?',(p.tag(p.token()),ADMIN))
        self.assertRaises(ValueError,f.confirm_mail,self.c,msg)
        self.assertRaises(ValueError,f.recover,self.c,dict(code=self.secret,backup=backup))


if __name__=='__main__':
    unittest.main(verbosity=2)
