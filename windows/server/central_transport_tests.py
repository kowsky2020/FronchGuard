"""Loopback HTTP + Unix sockets. Mail and issuer are in-memory test peers."""
from http.client import HTTPConnection as connection
import json
import socketserver
import threading
from unittest.mock import patch
from wsgiref.simple_server import make_server, WSGIRequestHandler
import unittest
import central_gateway as gw
from central_delivery16 import message
from central_network_tests import NetworkTests as Base, CSR, CERT, PLAYER, PASSWORD, trust


class Silent(WSGIRequestHandler):
    def log_message(self,*args):
        pass


class Transport(unittest.TestCase):
    setUp=Base.setUp

    def serve(self,server):
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def test_roundtrip(self):
        self.app.deliver=gw.mail
        http=make_server('127.0.0.1',0,self.app,handler_class=Silent)
        self.serve(http)
        box=[]
        def post(op,body,session='0'*64,status=200):
            conn=connection('127.0.0.1',http.server_port,timeout=8)
            try:
                conn.request('POST',gw.PREFIX+op,body,
                             {'Host':gw.web.SITE,'Content-Type':'application/octet-stream',
                              'X-FG-Invite':session})
                resp=conn.getresponse()
                self.assertEqual(resp.status,status)
                return resp.read()
            finally:
                conn.close()

        class Mail(socketserver.StreamRequestHandler):
            def handle(self):
                req=json.loads(self.rfile.readline(2048))
                msg=message('test@example.invalid',req)
                if msg['To']==PLAYER and req['code'] in msg.get_content():
                    box.append(req['code'])
                    self.wfile.write(b'OK\n')

        class Issuer(socketserver.StreamRequestHandler):
            def handle(self):
                job=json.loads(self.rfile.readline(8192))
                if job['role']=='client' and job['csr'].encode()==CSR and job['prior'] is None:
                    self.wfile.write(CERT)

        self.serve(socketserver.UnixStreamServer(str(self.base/'players.sock'),Mail))
        self.serve(socketserver.UnixStreamServer(str(self.base/'issuer.sock'),Issuer))
        with patch.object(gw,'STATE',self.base):
            ticket=post('begin',f'{PLAYER}\nnew\n{PASSWORD}\n'.encode()).decode()
            session=post('finish',box.pop().encode(),ticket).decode().split('\n')[0]
            with patch('central_network.assign_name',return_value=trust.request('client',CSR)[0]):
                post('assign',b'-',session)
            receipt=post('device',CSR,session).decode()
            post('certificate',CSR,receipt,202)
            self.assertEqual(self.c.cycle(gw.issue),1)
            self.assertEqual(post('certificate',CSR,receipt),CERT)
            self.assertEqual(post('logout',b'-',session),b'OK')
            post('cases',b'-',session,403)
            self.assertEqual(post('certificate',CSR,receipt),CERT)
        with self.assertRaises(ValueError):
            message('test@example.invalid',dict(login=PLAYER+'\nBcc:other',mode='new',code='12345678'))


if __name__=='__main__':
    unittest.main(defaultTest='Transport')
