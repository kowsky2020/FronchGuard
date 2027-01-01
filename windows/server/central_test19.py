"""Synthetic HLDS layout only, no game, no credentials."""
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_verify19 import verify,SERVER
from central_server19 import SO
from central_package19 import inputs

def test():
    if Path(SERVER).exists():
        verify(Path(SERVER))
        with zipfile.ZipFile(SERVER) as z:
            data={n:z.read(n) for n in z.namelist()}
    else:
        data=inputs()[SERVER]
    with tempfile.TemporaryDirectory() as temp:
        base=Path(temp).resolve()
        for n,v in data.items():
            (base/n).parent.mkdir(parents=True,exist_ok=True)
            (base/n).write_bytes(v)
        game=base/'fake'
        addons=game/'cstrike/addons'
        plugins=addons/'metamod/plugins.ini'
        plugins.parent.mkdir(parents=True)
        plugins.write_bytes(b'; placeholder\n')
        header=b'\x7fELF\x01\x01'+bytes(12)+b'\x03\x00'
        (game/'hlds_linux').write_bytes(header)
        def run(action,ok):
            args=[sys.executable,'-IB',str(base/'install.py'),action,'--hlds',str(game),
                  '--bind','192.0.2.4','--delivery','192.0.2.5']
            r=subprocess.run(args,capture_output=True)
            if (r.returncode==0)!=ok:
                raise RuntimeError(action,r.stderr)
        run('verify',True)
        run('install',True)
        run('install',False)
        run('check',False)
        if plugins.read_bytes()!=b'; placeholder\n' or (game/'hlds_linux').read_bytes()!=header:
            raise RuntimeError('changed game')
        (base/'payload'/SO).write_bytes(b'invalid')
        run('verify',False)
        print('D19 synthetic OK')

if __name__=='__main__':
    test()
