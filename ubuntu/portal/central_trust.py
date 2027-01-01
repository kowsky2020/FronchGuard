"""D10 public trust inputs. No key store, credential loader or signer."""
import http.client
import ipaddress
from pathlib import Path
import re
import ssl
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import (NameOID, ExtendedKeyUsageOID as EKU,
                                   SignatureAlgorithmOID as Sig)
from d9 import digest, require, parse, CA_HASH

PINS = {
    'client-ca.crt': CA_HASH,
    'server-ca.crt': '6783f912df66ec7d56294711af748e4b69885a861201c085b61233ea2f0182fa',
    'updates.pub': '97034a171fa0b79c6bc7a4091cc1e63e0a4cc871e2d2f55c6f446adb39c60aee',
    'transport-ca.crt': 'a039b8894a6971a4fdee521013182cb7066aaa91f8f5edcaca2d0c817280804a',
}
ROLES = {'client': b'FGCRL001', 'server': b'FGSRL001'}
RELEASE_KEY = bytes.fromhex('74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c')
RC3 = '369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849'
# Operator-reviewed D3 admission policy. A valid signature alone cannot raise this list.
RELEASES = {RC3: (3, 9, 1799712000)}  # 2027-01-12 00:00 UTC exclusive
RC4 = '584356c2806fa42e846617f0bbcdd8408802f8affb405cc40ed4becb88666f40'
# RC4 changes the GUI only. It inherits the same Worker and expiry.
RELEASES[RC4] = (4, 9, RELEASES[RC3][2])
FILES = ('FronchGuardGuiRecoveryLab.exe', 'FronchGuardLauncherWorker.exe')


def now():
    return int(time.time())


def read(path, limit=65536):
    require(not path.is_symlink() and path.is_file())
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit)
    return data


def pinned(base, name):
    data = read(base / name)
    require(digest(data) == PINS[name])
    return data


def release(folder):
    raw = read(folder / 'fg-release.tsv', 4096)
    ed25519.Ed25519PublicKey.from_public_bytes(RELEASE_KEY).verify(
        read(folder / 'fg-release.sig', 64), raw)
    key = digest(raw)
    require(key in RELEASES)
    level, protocol, expiry = RELEASES[key]
    require(now() < expiry)
    expected = 'FG-CLIENT-RELEASE-1\tLAB10-B\n'
    for name in FILES:
        data = read(folder / name, 256 * 1024 * 1024)
        expected += f'{name}\t{len(data)}\t{digest(data)}\n'
    require(raw == expected.encode())
    return key, level, protocol, expiry


def fetch(base, role):
    require(role in ROLES)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=pinned(base, 'transport-ca.crt').decode('ascii'))
    conn = http.client.HTTPSConnection('192.0.2.10', 27032, timeout=5, context=ctx)
    try:
        conn.request('GET', f'/v1/{role}.bundle', headers={'Connection': 'close'})
        reply = conn.getresponse()
        require(reply.status == 200)
        return reply.read(4194438)
    finally:
        conn.close()


def envelope(base, role, data):
    require(133 < len(data) <= 4194437)
    ed25519.Ed25519PublicKey.from_public_bytes(pinned(base, 'updates.pub')).verify(data[-64:], data[:-64])
    magic, version, number, start, end, length, issuer = struct.unpack('>8sBQQQI32s', data[:69])
    pem = pinned(base, role + '-ca.crt')
    require(magic == ROLES[role] and version == 1 and issuer.hex() == digest(pem)
            and 0 < number < 2**63 and length == len(data)-133 and 0 < end-start <= 86400)
    ca = x509.load_pem_x509_certificate(pem)
    require(ca.not_valid_before_utc.timestamp() <= now() < ca.not_valid_after_utc.timestamp())
    crl = x509.load_pem_x509_crl(data[69:-64])
    require(crl.issuer == ca.subject and crl.is_signature_valid(ca.public_key())
            and crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == number
            and crl.last_update_utc.timestamp() == start and crl.next_update_utc.timestamp() == end)
    return number, start, end, ca, crl


def endpoint(ip, game, auth):
    addr = ipaddress.IPv4Address(ip)
    require(not (addr.is_multicast or addr.is_unspecified or addr.is_loopback or
                 addr.is_link_local or addr.is_reserved))
    require(all(type(p) is int and 1 <= p <= 65535 for p in (game, auth)) and game != auth)
    return str(addr), game, auth


def key_hash(key):
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
    return digest(key.public_bytes(fmt.Encoding.DER, fmt.PublicFormat.SubjectPublicKeyInfo))


def request(role, data, address=None):
    require(len(data) <= 4096 and role in ROLES)
    req = x509.load_pem_x509_csr(data)
    kh = key_hash(req.public_key())
    if role == 'client':
        name, proof = parse(data)
    else:
        require(re.fullmatch(rb'-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*', data))
        names = req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        require(len(names) == len(req.subject) == 1 and req.is_signature_valid
                and not req.attributes and not req.extensions
                and req.signature_algorithm_oid == Sig.ECDSA_WITH_SHA256)
        name = names[0].value
        require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name))
        ip, game, auth = endpoint(*address)
        ch = digest(req.public_bytes(fmt.Encoding.DER))
        proof = digest(f'FG-LAB-v1\n{name}\n{ip}\n{game}\n{auth}\n{ch}\n{kh}\n'.encode())
    return name, proof, kh


def certificate(base, row, data, bundle):
    role, name = row['role'], row['id']
    _, start, end, ca, crl = envelope(base, role, bundle)
    require(start <= now() < end and len(data) < 16384)
    require(re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*', data))
    cert = x509.load_pem_x509_certificate(data)
    cert.verify_directly_issued_by(ca)
    serial = cert.serial_number
    require(not crl.get_revoked_certificate_by_serial_number(serial)
            and cert.signature_algorithm_oid == Sig.ECDSA_WITH_SHA256
            and cert.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            and key_hash(cert.public_key()) == row['kh'])
    before, after = cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp()
    require(before <= now() < after and after-before <= 30*86400)
    ext = cert.extensions.get_extension_for_class
    usage = ext(x509.KeyUsage).value
    require(not ext(x509.BasicConstraints).value.ca and usage.digital_signature
            and not any([usage.content_commitment, usage.key_encipherment, usage.data_encipherment,
                         usage.key_agreement, usage.key_cert_sign, usage.crl_sign]))
    if role == 'client':
        san, purpose = x509.UniformResourceIdentifier('urn:fronchguard:installation:'+name), EKU.CLIENT_AUTH
    else:
        san, purpose = x509.IPAddress(ipaddress.IPv4Address(row['ip'])), EKU.SERVER_AUTH
    require(list(ext(x509.SubjectAlternativeName).value) == [san]
            and list(ext(x509.ExtendedKeyUsage).value) == [purpose])
    return format(serial, 'x'), digest(cert.public_bytes(fmt.Encoding.DER)), int(after)
