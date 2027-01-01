"""Test the exact kit in a temporary simulated game directory, never an actual HLDS."""
import sys
import tempfile
import subprocess
import zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_check20 import ARCHIVE,check
from central_server19 import PINS
from d9 import require


def trial(archive,signed=True):
    if signed:
        check(archive)
    with tempfile.TemporaryDirectory() as temp:
        tmp=Path(temp)
        with zipfile.ZipFile(archive) as z:
            expected={'payload/'+n for n in PINS}|{'central_server19.py','central_host20.py',
                     'central_trust.py','d9.py','server-ca.crt','LEEME.md'}
            require(sorted(z.namelist())==sorted(expected))
            z.extractall(tmp)
        fake=tmp/'hlds'
        addons=fake/'cstrike/addons'
        plugins=addons/'metamod/plugins.ini'
        plugins.parent.mkdir(parents=True)
        plugins.write_bytes(b'; synthetic only\n')
        binary=fake/'hlds_linux'
        header=b'\x7fELF\x01\x01'+bytes(12)+b'\x03\x00'
        binary.write_bytes(header)
        def run(action,ok,ip='192.0.2.10'):
            result=subprocess.run([sys.executable,'-IB',str(tmp/'central_host20.py'),
                action,'--hlds',str(fake),'--ip',ip],capture_output=True)
            if (result.returncode==0)!=ok:
                raise RuntimeError(action,result.stderr)
        run('stage',False,'0.0.0.0')
        run('stage',True)
        run('stage',False)
        run('check',False)
        require(plugins.read_bytes()==b'; synthetic only\n' and binary.read_bytes()==header)
        require((addons/'fronchguard/configs/fronchguard.cfg').read_text()=='bind=192.0.2.10:27031\nenforce=1\n')
        require(not (addons/'fronchguard/pki/server.key').exists())
        print('D20 stage OK, duplicate, invalid address and missing identity denied')


if __name__=='__main__':
    trial(Path(ARCHIVE))
