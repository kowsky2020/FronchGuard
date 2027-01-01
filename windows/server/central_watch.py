"""Read-only D12 expiry and revocation checks. Never connects as a player."""
import socket
import ssl
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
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
            _,fp,expiry=trust.certificate(PUBLIC,record,cert.public_bytes(Encoding.PEM),signed)
            require(fp=='2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37')
            if trust.now()<1799513158:
                require(crl.get_revoked_certificate_by_serial_number(int('1E3EB631E418682F763288672FC6E6E9',16)) is not None)
            results['Auth']=expiry
    results['HTTPS']=int(peer(27032,'transport').not_valid_after_utc.timestamp())
    for folder,pin in [('rc3',trust.RC3),('rc4',trust.RC4)]:
        key,_,proto,expires=trust.release(PUBLIC/folder)
        require(key==pin and proto==9)
        results[folder]=expires
    return results


if __name__=='__main__':
    warning=False
    for name,expiry in inspect().items():
        remaining=expiry-trust.now()
        due=remaining<=(8*3600 if '-crl-' in name else 7*86400)
        print('D12',name,'expires',expiry,'RENEW' if due else 'OK',flush=True)
        warning |= due
    sys.exit(2 if warning else 0)
