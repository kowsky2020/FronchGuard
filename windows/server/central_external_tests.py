"""Public enrollment via WSGI in an isolated lab with signed public fixtures."""
import io
import unittest
from unittest.mock import patch
import central_public as web
import central_beta_tests as beta
from central_beta_tests import ADMIN, PLAYER, OFFER, FIX, fp


class External(unittest.TestCase):
    setUp=beta.Beta.setUp

    def setup_player(self):
        self.panel=beta.Beta()
        self.panel.c=self.c
        secret=self.panel.prepare()
        self.c=self.panel.c
        self.app=web.Web(self.c)
        with self.c.tx() as db:
            session=web.factors.session_for(db,PLAYER,web.tag(secret),'passkey',b'fixture')
        self.panel.app=self.app
        self.panel.sessions[PLAYER]=web.COOKIE+'='+session

    def api(self,op,status=200,**kw):
        return self.panel.request(PLAYER,op,status=status,HTTP_HOST=web.SITE,HTTP_ORIGIN=web.ORIGIN,**kw)

    def post(self,code,status,name='player',**kw):
        csr=(FIX/(name+'.csr')).read_bytes()
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=web.SITE,PATH_INFO='/central/d15/device',
                 REQUEST_METHOD='POST',CONTENT_TYPE='application/pkcs10',
                 CONTENT_LENGTH=str(len(csr)),HTTP_X_FG_INVITE=code,**kw)
        env['wsgi.input']=io.BytesIO(csr)
        result=[]
        body=b''.join(self.app(env,lambda s,h:result.append(int(s[:3]))))
        self.assertEqual(result,[status])
        return body

    def admin(self,op,args):
        self.c.action(ADMIN,self.panel.sessions[ADMIN].split('=')[1],op,args)

    def test_flow(self):
        self.setup_player()
        self.api('installer',403,HTTP_COOKIE='')
        self.assertEqual(web.external.digest(self.api('installer')),web.external.SHA)
        with patch.object(web.external,'SHA','0'*64):
            self.api('installer',403)
        code=self.api('device')['once'].split(':d15-')[1]
        self.post(code,403,HTTP_ORIGIN=web.ORIGIN)
        self.post(code,403,HTTP_COOKIE='test')
        self.post(code,202)
        self.post(code,202)
        self.post(code,403,'next')
        row=self.api('snapshot')['identities'][0]
        self.admin('approve',row)
        self.post(code,202)
        cert=(FIX/'player.crt').read_bytes()
        self.c.publish(row['id'],cert)
        self.assertEqual(self.post(code,200),cert)
        self.api('accept',args=OFFER)
        self.assertTrue(self.c.policy(fp('server'),fp('player')))
        self.admin('grant',dict(**OFFER,allow=False))
        self.post(code,403)
        with self.assertRaises(ValueError):
            self.c.policy(fp('server'),fp('player'))

    def test_scope(self):
        self.setup_player()
        session=self.panel.sessions[PLAYER].split('=')[1]
        raw=self.c.action(PLAYER,session,'device',{})['once'].split(':d11-')[1]
        self.post(raw,403)
        first=self.api('device')['once'].split(':d15-')[1]
        second=self.api('device')['once'].split(':d15-')[1]
        self.post(first,403)
        with self.c.tx() as db:
            db.execute("UPDATE web_method SET kind='recovery'")
        self.api('device',403)
        self.api('installer',403)
        self.admin('cancel',OFFER)
        self.post(second,403)


if __name__=='__main__':
    unittest.main()
