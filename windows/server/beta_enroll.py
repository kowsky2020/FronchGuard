"""D8 operator tool. Public CSR only. Never sign or open a CA key."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import sys
import tempfile

from cryptography import x509
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

PINS = {
    'client_enroll.py': '0c29607f8ec52d4884aba696bf482753ea45606aa05dd88ba174d31e16ba6922',
    'server_enroll.py': '2848ed19fdeeb63145003cfd5ae213b4da7df92b6a4db3a08782e4c3a03f032a',
}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tools', type=Path)
    parser.add_argument('csr', type=Path)
    parser.add_argument('--registry', type=Path)
    parser.add_argument('--confirm', help='independent participant fingerprint')
    args = parser.parse_args()
    if (args.registry is None) != (args.confirm is None):
        parser.error('approval requires both --registry and --confirm')
    for script, pin in PINS.items():
        if hashlib.sha256((args.tools / script).read_bytes()).hexdigest() != pin:
            parser.error('unrecognized enrollment tool')
    sys.path.insert(0, str(args.tools.resolve()))
    import client_enroll as ca

    if args.csr.suffix != '.csr' or args.csr.is_symlink() or not args.csr.is_file():
        parser.error('expected regular .csr')
    pem, ch, kh = ca.parse_csr(args.csr)
    req = x509.load_pem_x509_csr(pem)
    names = req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if (len(names) != 1 or len(req.subject) != 1 or req.extensions or req.attributes
            or req.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256
            or not req.is_signature_valid):
        parser.error('unexpected CSR profile')
    name = ca.cid(names[0].value)
    proof = ca.approval_digest(name, ch, kh)
    if args.confirm is None:
        print(name, proof)
        return
    if not hmac.compare_digest(proof, args.confirm.lower()):
        parser.error('independent confirmation mismatch')
    # Freeze the reviewed public request. The existing registry enforces uniqueness.
    with tempfile.TemporaryDirectory() as stage:
        frozen = Path(stage) / 'client.csr'
        frozen.write_bytes(pem)
        if ca.submit(args.registry, name, frozen) != proof:
            parser.error('request changed')
        ca.approve(args.registry, name, proof)


if __name__ == '__main__':
    main()
