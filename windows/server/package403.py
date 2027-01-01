"""Build from the reviewed D26 source set and the signed D40.2 release in the VM."""
from pathlib import Path
import ast,hashlib,os,sys,zipfile
ROOT=Path(__file__).resolve().parent
D=ROOT.parent/'fg-d26.2zh99aeZ'
def read(p,h):
    data=p.read_bytes()
    if hashlib.sha256(data).hexdigest()!=h:raise ValueError(p.name)
    return data.decode()
def approved_pair(installed):
    # The old template lacks the independent Central check. Only reuse the
    # audited pair on the VM. Missing files or changed bytes require review.
    return {name:read(installed/name,h).encode() for name,h in (
        ('issuer403.py','80271b641a744dba397c9b2fdc11c1a452ab4df806b51797ad3e3efa1e417d7d'),
        ('authorize403.py','7707f6817d62447b5a1d421fef2c7de97aa47418badfe32a7effeb6feb77e3b0'))}
def build():
    files={}
    for name,h in [('gateway','91b758af191d5f8438ba36bac30b1dda4bb53552a7b6ae0a114a3e3dd1a93278'),
                   ('provider','5898740a4f25a0b1c67b58b2851bd56657b68c33aef2d89fda98dadf894cd5d8'),
                   ('rotation','5b2aaafa373ea975d248fbd5cf4f3883809df4082b6a32d47d884f525ebd78c3'),
                   ('registry','62997a54a758354749b3523bda0c27a4d0938e8686f1107734854e30159cdaf9'),
                   ('auto17','c22d9493df2c5a803ec46ac641d805a065c97756780aba8289b9ac4b9fc57cb3')]:
        file='central_'+name+'.py'
        files[file]=read(D/file,h).encode()
    files.update(approved_pair(Path('/usr/local/lib/fg-central/app403')))
    for name in ['native403.py','download403candidate.py','route25.bin','beta/FronchGuard.exe','beta/release21.txt',
                 'beta/release21.sig','public/client-ca.crt','public/updates.pub','public/client.bundle','public/transport-ca.crt']:
        files[name]=(ROOT/name).read_bytes()
    target=ROOT/'app403.zip'
    with zipfile.ZipFile(target,'w') as z:
        for name,data in files.items():
            if name.endswith('.py'):compile(data,name,'exec')
            z.writestr(name,data)
    print(hashlib.sha256(target.read_bytes()).hexdigest())
if __name__=='__main__':build()
