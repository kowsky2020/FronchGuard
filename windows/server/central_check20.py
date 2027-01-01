"""Verify the archive before opening it. Obtain this script independently."""
import hashlib
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ARCHIVE='FronchGuard-Servidor-D20.zip'
KEY=bytes.fromhex('74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c')


def manifest(path):
    if path.name!=ARCHIVE or path.is_symlink() or not 0<path.stat().st_size<=32000000:
        raise ValueError('archivo')
    data=path.read_bytes()
    return f'FG-SERVER-KIT-20\n{ARCHIVE}\n{len(data)}\n{hashlib.sha256(data).hexdigest()}\n'.encode()


def check(path):
    sig=path.with_name(ARCHIVE+'.sig')
    if sig.stat().st_size!=64:
        raise ValueError('firma')
    Ed25519PublicKey.from_public_bytes(KEY).verify(sig.read_bytes(),manifest(path))
    print('D20 firma de servidor OK')


if __name__=='__main__':
    check(Path(sys.argv[1]))
