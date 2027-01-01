"""D13. Disposable DB, public fixtures and actual installer bytes."""
import unittest
from unittest.mock import patch
from central_panel_tests import TestPanel, ADMIN, OWNER, PLAYER, FIX
from central_migrate import migrate, fp
from central_web import ZIP_SHA, digest
from central_portal import Portal

OFFER=dict(server='server-dynamic',player=PLAYER)


class Beta(TestPanel):
    def prepare(self):
        self.init()
        migrate(self.c)
        # Use the real signed fixture as a new player in the isolated database.
        with self.c.tx() as db:
            db.execute("DELETE FROM permit WHERE player='lab-d8@device.invalid'")
            db.execute("DELETE FROM identity WHERE login='lab-d8@device.invalid'")
        code=self.request(ADMIN,'offer',dict(**OFFER,create=True))['once']
        self.request(OWNER,'register',dict(code=code),status=403)
        secret=self.request(PLAYER,'register',dict(code=code))['once']
        self.access(PLAYER,secret)
        return secret

    def test_join(self):
        self.prepare()
        self.add(OWNER,'owner')
        self.assertFalse(self.request(OWNER,'snapshot')['offers'])
        self.request(OWNER,'cancel',OFFER,status=403)
        self.request(OWNER,'offer',OFFER,status=403)
        self.request(PLAYER,'accept',OFFER,status=403)
        code=self.request(PLAYER,'device')['once'].split('d11-')[1]
        self.c.bind(PLAYER,code,(FIX/'player.csr').read_bytes())
        row=self.request(PLAYER,'snapshot')['identities'][0]
        self.request(ADMIN,'approve',row)
        self.request(PLAYER,'accept',OFFER,status=403)
        self.c.publish(row['id'],(FIX/'player.crt').read_bytes())
        with self.assertRaises(ValueError):
            self.c.policy(fp('server'),fp('player'))
        self.app.c=Portal(self.c.state,self.c.public)
        self.request(PLAYER,'accept',OFFER)
        self.assertTrue(self.c.policy(fp('server'),fp('player')))
        self.request(PLAYER,'accept',OFFER,status=403)
        self.request(ADMIN,'grant',dict(**OFFER,allow=False))
        self.request(ADMIN,'offer',OFFER)
        self.request(ADMIN,'grant',dict(**OFFER,allow=False))
        self.request(PLAYER,'accept',OFFER,status=403)
        with self.assertRaises(ValueError):
            self.c.policy(fp('server'),fp('player'))
        self.request(ADMIN,'offer',OFFER)
        with self.c.tx() as db:
            db.execute('UPDATE panel_offer SET deadline=0')
        self.request(PLAYER,'accept',OFFER,status=403)

    def test_cancel(self):
        self.init()
        migrate(self.c)
        code=self.request(ADMIN,'offer',dict(**OFFER,create=True))['once']
        self.request(ADMIN,'cancel',OFFER)
        self.request(PLAYER,'register',dict(code=code),status=403)

    def test_recover(self):
        old=self.prepare()
        args=dict(player=PLAYER,confirm=PLAYER)
        self.request(PLAYER,'recover',args,status=403)
        self.request(ADMIN,'recover',dict(player=ADMIN,confirm=ADMIN),status=403)
        code=self.request(ADMIN,'recover',args)['once']
        self.request(PLAYER,'snapshot',status=403)
        self.request(PLAYER,'login',dict(code=old),status=403)
        self.request(OWNER,'register',dict(code=code),status=403)
        with self.c.tx() as db:
            db.execute('UPDATE panel_reset SET deadline=0')
        self.request(PLAYER,'register',dict(code=code),status=403)
        code=self.request(ADMIN,'recover',args)['once']
        secret=self.request(PLAYER,'register',dict(code=code))['once']
        self.request(PLAYER,'register',dict(code=code),status=403)
        self.access(PLAYER,secret)
        self.assertFalse(self.request(PLAYER,'snapshot')['permits'])

    def test_installer(self):
        self.prepare()
        self.request(ADMIN,'installer',status=403)
        self.request(PLAYER,'installer',status=403,HTTP_COOKIE='')
        self.assertEqual(digest(self.request(PLAYER,'installer')),ZIP_SHA)
        with patch('central_web.ZIP_SHA','0'*64):
            self.request(PLAYER,'installer',status=403)
        with self.c.tx() as db:
            db.execute('UPDATE policy SET expires=0')
        self.request(PLAYER,'installer',status=403)


if __name__=='__main__':
    unittest.main(module=None,argv=['test','central_beta_tests.Beta','-v'])
