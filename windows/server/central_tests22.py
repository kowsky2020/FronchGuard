"""Offline release checks. Synthetic payloads, no SMTP or external network."""
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
import central_publish22 as gate


class Release(unittest.TestCase):
    host='api.fronchguard.ar'
    delivery=b'203.0.113.11:27032'

    def setUp(self):
        self.binary=f'MZ FG-BUILD-22|PUBLIC|{self.host}|203.0.113.11|{gate.digest(self.delivery)}|END connect 203.0.113.11:27018'.encode()

    def test_target(self):
        gate.profile(self.binary,self.host,self.delivery)
        for data in (b'MZ', b'MZFG-BUILD-22|LAB|END', self.binary+b'FG-BUILD-22|LAB|END',
                     self.binary+self.binary.replace(b'api.',b'new.'),self.binary[2:],
                     self.binary+b'connect 192.0.2.10:27018',
                     self.binary.replace(b'connect 203.0.113.11',b'connect 1.1.1.2')):
            with self.assertRaises(ValueError):
                gate.profile(data,self.host,self.delivery)

    def test_endpoint(self):
        for host,delivery in (('other.fronchguard.ar',self.delivery),
                              (self.host,self.delivery+b'\n'),
                              (self.host,b'192.0.2.10:27032'),
                              ('central.example.invalid',self.delivery)):
            with self.assertRaises(ValueError):
                gate.profile(self.binary,host,delivery)

    def test_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            src=root/'build.exe'
            src.write_bytes(self.binary)
            folder=root/'review'
            with patch.object(gate,'review',return_value=gate.trust.now()+86400):
                with self.assertRaises(ValueError):
                    gate.prepare(src,self.host,root,folder)
            self.assertFalse(folder.exists())
            with patch.object(gate,'review',return_value=gate.trust.now()+40*86400):
                gate.prepare(src,self.host,root,folder)
                self.assertEqual((folder/gate.EXE).read_bytes(),self.binary)
                self.assertFalse((folder/'release21.sig').exists())
                with self.assertRaises(FileExistsError):
                    gate.prepare(src,self.host,root,folder)
                with self.assertRaises(ValueError):
                    gate.check(folder,self.host,root)


if __name__=='__main__':
    unittest.main(verbosity=2)
