"""Offline D15 check of public material for a future dedicated game host."""
from pathlib import Path
import ipaddress
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import central_trust as t
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID


def address(ip,delivery):
    t.endpoint(ip,27018,27031)
    t.require(ipaddress.IPv4Address(ip).is_global)
    t.require(delivery.strip()==(ip+':27032').encode())


def check(ip,folder):
    address(ip,t.read(folder/'delivery.addr',128))
    csr=t.read(folder/'server.csr',4096)
    name,proof,kh=t.request('server',csr,(ip,27018,27031))
    row=dict(role='server',ip=ip,id=name,kh=kh)
    for role in t.ROLES:
        bundle=t.read(folder/(role+'.bundle'),4194437)
        _,start,end,_,_=t.envelope(folder,role,bundle)
        t.require(start<=t.now()<end)
        if role=='server':
            t.certificate(folder,row,t.read(folder/'server.crt',16384),bundle)
    pem=t.read(folder/'transport.crt',16384)
    t.require(pem.startswith(b'-----BEGIN CERTIFICATE-----') and pem.count(b'-----BEGIN')==1)
    ca=x509.load_pem_x509_certificate(t.pinned(folder,'transport-ca.crt'))
    cert=x509.load_pem_x509_certificate(pem)
    cert.verify_directly_issued_by(ca)
    for obj in (ca,cert):
        t.require(obj.not_valid_before_utc.timestamp()<=t.now()<obj.not_valid_after_utc.timestamp())
    ext=lambda cls: cert.extensions.get_extension_for_class(cls).value
    t.require(not ext(x509.BasicConstraints).ca)
    t.require(ExtendedKeyUsageOID.SERVER_AUTH in ext(x509.ExtendedKeyUsage))
    t.require(ipaddress.IPv4Address(ip) in ext(x509.SubjectAlternativeName).get_values_for_type(x509.IPAddress))
    return name,proof


if __name__=='__main__':
    if sys.argv[1:]==['--test']:
        address('203.0.113.11',b'203.0.113.11:27032')
        for ip in ['192.0.2.10','100.64.1.1','127.0.0.1','224.1.1.1','192.0.2.1','::1','0.0.0.0','169.254.1.1','240.0.0.1','255.255.255.255','10.0.0.1','172.16.0.1','198.18.1.1','203.0.113.1','198.51.100.1','192.168.0.1']:
            try:
                address(ip,(ip+':27032').encode())
            except ValueError:
                continue
            raise AssertionError(ip)
        try:
            address('203.0.113.11',b'192.0.2.10:27032')
        except ValueError:
            print('D15 offline address tests OK')
        else:
            raise AssertionError('delivery')
    elif len(sys.argv)==3:
        print('D15 public material OK',*check(sys.argv[1],Path(sys.argv[2])))
    else:
        raise SystemExit('central_vps.py --test | IPv4 PUBLIC_FOLDER')
