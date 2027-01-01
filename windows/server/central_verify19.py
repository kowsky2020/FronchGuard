"""Verificar desde una copia de confianza antes de extraer un ZIP D19."""
from pathlib import Path
import hashlib
import sys
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PUBLIC = bytes.fromhex('74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c')
SERVER = 'FronchGuard-Servidor-D19.zip'
CLIENT = 'FronchGuard-LAN-D19.zip'
EXE = 'FronchGuard-D19-Lab.exe'
FILES = {SERVER: {'install.py', 'LEEME.md', 'payload/dlls/fronchguard_mm_i386.so',
                  'payload/configs/approved-integrity.tsv', 'payload/pki/transport-ca.crt',
                  'payload/pki/client-ca.crt', 'payload/pki/updates.pub'},
         CLIENT: {EXE, 'LEEME.md'}}


def manifest(name, data):
    if set(data) != FILES[name]:
        raise ValueError('Contenido inesperado')
    rows = ['FG-D19-PACKAGE-1', name]
    for path, value in sorted(data.items()):
        rows.append(f'{hashlib.sha256(value).hexdigest()}\t{len(value)}\t{path}')
    return ('\n'.join(rows)+'\n').encode()


def verify(path):
    with zipfile.ZipFile(path) as z:
        allowed = FILES[path.name] | {'package.sig'}
        if sorted(z.namelist()) != sorted(allowed) or sum(i.file_size for i in z.infolist()) > 64000000:
            raise ValueError('ZIP inesperado')
        for info in z.infolist():
            if info.orig_filename != info.filename or info.external_attr >> 16 != 0o100644:
                raise ValueError('Entrada no regular')
        body = manifest(path.name, {n:z.read(n) for n in FILES[path.name]})
        Ed25519PublicKey.from_public_bytes(PUBLIC).verify(z.read('package.sig'), body)
    print('Firma y archivos OK', path.name)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit('Indique el ZIP')
    for arg in sys.argv[1:]:
        verify(Path(arg))
