"""D40. Validate the two live LAN services against public material, never load client credentials."""
import ipaddress
import socket
import ssl
import sys
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
sys.path.insert(0,'/usr/local/lib/fg-central')
import central_trust as t

LAN='192.0.2.10'
PUBLIC=Path.home()/'fg-d3.5ZrMJyaK/d12.3xidpLHE/public'

def ip(value):
    addr=ipaddress.IPv4Address(value)
    t.require(addr.is_global and not addr.is_multicast and not addr.is_reserved and str(addr)==value)
    return addr

def names(lan,wan):
    return [x509.IPAddress(ipaddress.IPv4Address(lan)),x509.IPAddress(ip(wan))]

def verify_names(actual,wan):
    # Only the launcher's two explicit destinations. The NAT IP is not a TLS identity.
    t.require(list(actual)==names(LAN,wan))

def inspect(port,issuer,wan,crl=None):
    ca=t.pinned(PUBLIC,issuer)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3 if port==27031 else ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=ca.decode('ascii'))
    if port==27031: ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    with socket.create_connection((LAN,port),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname=LAN) as s:
            version=s.version()
            cert=x509.load_der_x509_certificate(s.getpeercert(binary_form=True))
            cert.verify_directly_issued_by(x509.load_pem_x509_certificate(ca))
            ext=lambda c:cert.extensions.get_extension_for_class(c).value
            t.require(not ext(x509.BasicConstraints).ca and list(ext(x509.ExtendedKeyUsage))==[EKU.SERVER_AUTH])
            if crl is not None:
                t.require(crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None)
                try:s.recv(1)
                except ssl.SSLError as exc:
                    t.require(exc.reason=='TLSV13_ALERT_CERTIFICATE_REQUIRED')
                else:raise ValueError('expected mandatory client certificate')
                print('Auth rejects unauthenticated TLS')
            san=list(ext(x509.SubjectAlternativeName))
            print(port,'LAN OK',version,'expires',cert.not_valid_after_utc)
            if san==names(LAN,wan)[:1]:
                print(port,'BLOCKED public SAN missing')
                return False
            verify_names(san,wan)
            return True

def test():
    good=names(LAN,'203.0.113.11')
    verify_names(good,'203.0.113.11')
    for value in (good[:1],good[1:],good[::-1],good+good,names(LAN,'8.8.8.8')):
        try:verify_names(value,'203.0.113.11')
        except ValueError:continue
        raise AssertionError('SAN')
    for value in ['192.168.100.200','127.0.0.1','224.0.0.1','100.64.0.1','192.0.2.1']:
        try:ip(value)
        except ValueError:continue
        raise AssertionError('address')
    print('D40 address and SAN tests OK')

if __name__=='__main__':
    test()
    wan=sys.argv[1]
    ip(wan)
    for role in ('client','server'):
        n,start,end,_,crl=t.envelope(PUBLIC,role,t.fetch(PUBLIC,role))
        t.require(start<=t.now()<end)
        print(role,'signed CRL current',n)
    auth=inspect(27031,'server-ca.crt',wan,crl)
    trust=inspect(27032,'transport-ca.crt',wan)
    if not (auth and trust):sys.exit(2)
    print('D40 TLS preflight only. Does not authorize deployment.')
