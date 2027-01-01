"""Build an isolated signed update sequence for the real Auth integration tests."""
import os, sys, shutil, subprocess
from pathlib import Path
from crl_consumer import Store
from signed_crl import generate_signer, publish, sign, read_limited
from server_enroll import ssl
os.umask(0o077)
p=Path(sys.argv[1]).resolve()
subprocess.run([sys.executable,str(Path(__file__).with_name('make-fixtures.py')),str(p)],check=True)
signer=p/'update-signer'; generate_signer(signer)
st=Store(p/'publication.db',p/'client-ca.crt','client'); st.initialize(1)
for n in (1,2):
    assert publish(st,p/f'client-{n}.crl',signer/'updates.key',p/f'update-{n}.bundle')==n
try: publish(st,p/'client-1.crl',signer/'updates.key',p/'rollback.bundle')
except ValueError: print('PASS: publisher rejects rollback')
else: raise AssertionError('publisher accepted rollback')
try: publish(st,p/'server-1.crl',signer/'updates.key',p/'wrong-role.bundle')
except ValueError: print('PASS: publisher rejects wrong role issuer')
else: raise AssertionError('publisher accepted wrong issuer')
b=(p/'update-2.bundle').read_bytes(); (p/'bad-signature.bundle').write_bytes(b[:-1]+bytes([b[-1]^1]))
# A deliberately conflicting signed test message; not a valid publication.
body=bytearray(b[:-64]); body[25:33]=(int.from_bytes(body[25:33],"big")-1).to_bytes(8,"big")
(p/'conflict.bundle').write_bytes(sign(signer/'updates.key',bytes(body)))
d=p/'dynamic'; d.mkdir()
for n in ('server.crt','server.key','client-ca.crt'): shutil.copyfile(p/n,d/n)
shutil.copyfile(signer/'updates.pub',d/'updates.pub')
shutil.copyfile(p/'update-1.bundle',d/'accepted.bundle')
# Independently verify the Ed25519 signatures with OpenSSL.
for n in (1,2):
    b=(p/f'update-{n}.bundle').read_bytes()
    (p/'body').write_bytes(b[:-64]); (p/'sig').write_bytes(b[-64:])
    ssl('pkey','-in',signer/'updates.key','-pubout','-out',p/'signer-public.pem')
    ssl('pkeyutl','-verify','-rawin','-pubin','-inkey',p/'signer-public.pem','-in',p/'body','-sigfile',p/'sig')
print('SIGNED CRL FIXTURES READY')
