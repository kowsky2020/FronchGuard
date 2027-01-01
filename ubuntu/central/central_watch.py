"""Read-only D12 expiry and revocation checks. Never connects as a player."""
import socket
import ssl
import sys
from pathlib import Path
ROOT=Path('/usr/local/lib/fg-central')
sys.path.insert(0,str(ROOT))
from central import trust,require
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from d9 import digest

IP='192.0.2.10'
PUBLIC=ROOT/'public'


def peer(port,role):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cadata=trust.pinned(PUBLIC,role+'-ca.crt').decode())
    with socket.create_connection((IP,port),timeout=4) as raw,ctx.wrap_socket(raw,server_hostname=IP) as conn:
        cert=x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
        if role=='server':
            try:
                conn.recv(1)
            except ssl.SSLError as exc:
                require(exc.reason=='TLSV13_ALERT_CERTIFICATE_REQUIRED')
            else:
                raise ValueError('missing client certificate rejection')
        return cert


from central_trust import envelope,now,re,Sig,NameOID,key_hash,ipaddress,EKU,fmt
def watch_certificate(base, row, data, bundle):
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
    require(list(ext(x509.SubjectAlternativeName).value) == [san,x509.IPAddress(ipaddress.IPv4Address("198.51.100.10"))]
            and list(ext(x509.ExtendedKeyUsage).value) == [purpose])
    return format(serial, 'x'), digest(cert.public_bytes(fmt.Encoding.DER)), int(after)

def inspect():
    results={}
    for role in trust.ROLES:
        signed=trust.fetch(PUBLIC,role)
        old=trust.read(PUBLIC/(role+'.bundle'),4194437)
        floor,first,last,_,_=trust.envelope(PUBLIC,role,old)
        n,start,end,_,crl=trust.envelope(PUBLIC,role,signed)
        require(start<=trust.now()<end and (signed==old or (n>floor and start>=first and end>=last)))
        results[role+'-crl-'+str(n)]=end
        if role=='server':
            cert=peer(27031,'server')
            record=dict(role='server',id='server-dynamic',ip=IP,kh=trust.key_hash(cert.public_key()))
            _,fp,expiry=watch_certificate(PUBLIC,record,cert.public_bytes(Encoding.PEM),signed)
            require(fp=='2ab4c1db2e1f5c5015a9963113ee674944e83b0c708f7412f7271c4fee4c67d3')
            if trust.now()<1799513158:
                require(crl.get_revoked_certificate_by_serial_number(int('1E3EB631E418682F763288672FC6E6E9',16)) is not None)
            results['Auth']=expiry
    results['HTTPS']=int(peer(27032,'transport').not_valid_after_utc.timestamp())
    for folder,pin in [('rc3',trust.RC3),('rc4',trust.RC4)]:
        key,_,proto,expires=trust.release(PUBLIC/folder)
        require(key==pin and proto==9)
        results[folder]=expires
    import hashlib
    release=ROOT/'app403'/'beta'
    raw=trust.read(release/'release21.txt',512)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(trust.read(release/'release21.sig',64),raw)
    require(hashlib.sha256(raw).hexdigest()=='c0d7c9c09305a387766d50963a52754a967ec58c570eb1278ba562a6cb5b9a76')
    results['D404']=int(raw.splitlines()[4])
    require(trust.now()<results['D404'])
    return results


if __name__=='__main__':
    warning=False
    for name,expiry in inspect().items():
        remaining=expiry-trust.now()
        due=remaining<=(8*3600 if '-crl-' in name else 7*86400)
        print('D12',name,'expires',expiry,'RENEW' if due else 'OK',flush=True)
        warning |= due
    sys.exit(2 if warning else 0)
