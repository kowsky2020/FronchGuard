"""Stage the D25 route validator for this dual-address LAN. No signing."""
from pathlib import Path
import sys, hashlib, runpy

ROOT=Path(__file__).resolve().parent
OLD=Path.home()/'fg-d25.8Hz1nUuu'
LAN='192.0.2.10'
def pinned(file,digest):
    raw=file.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError(file.name)
    return raw.decode()

def change(src,old,new):
    if src.count(old)!=1:raise ValueError(old)
    return src.replace(old,new)

def build(wan):
    from ipaddress import IPv4Address
    ip=IPv4Address(wan)
    if not ip.is_global or ip.is_multicast or ip.is_reserved:raise ValueError('WAN')
    dest=ROOT/'dual402'
    dual=pinned(dest/'central_trust.py','41bf2a091f7d9ad0a8f9f653bb0b6988628c401a91fb8afd407b0f3774508431')
    if repr(wan) not in dual:raise ValueError('wrong staged address')
    v=pinned(OLD/'central_vps.py','b9a9e07b47ece2ca50a44f0489dbd2ef3ee9b2eefc9ebd6b3e78a4f26991de33')
    v=change(v,'t.endpoint(ip,27018,27031)',f't.require(ip=={wan!r})\n    t.endpoint(ip,49946,27031)')
    # CSR proof and Central identity retain the private game endpoint.
    v=change(v,'csr,(ip,27018,27031)',f'csr,({LAN!r},27018,27031)')
    v=change(v,"role='server',ip=ip",f"role='server',ip={LAN!r}")
    v=change(v,"t.require(ExtendedKeyUsageOID.SERVER_AUTH in ext(x509.ExtendedKeyUsage))",
             "t.require(list(ext(x509.ExtendedKeyUsage))==[ExtendedKeyUsageOID.SERVER_AUTH])")
    v=change(v,'ipaddress.IPv4Address(ip) in ext(x509.SubjectAlternativeName).get_values_for_type(x509.IPAddress)',
             f'list(ext(x509.SubjectAlternativeName))==[x509.IPAddress(ipaddress.IPv4Address(addr)) for addr in ({LAN!r},ip)]')
    v=v.split("if __name__=='__main__':")[0]
    route=pinned(OLD/'central_route25.py','a34b531ee6bd80ead26161f797f5193cc07955b10adc05685ce98429eb71dd85')
    route=change(route,"sys.path.insert(0, str(ROOT))",
                 "sys.path.insert(0,str(ROOT))\nsys.path.insert(1,str(Path.home()/'fg-d25.8Hz1nUuu'))\nimport central_vps as checked\nif Path(checked.t.__file__).resolve()!=ROOT/'central_trust.py' or Path(checked.__file__).resolve()!=ROOT/'central_vps.py': raise ValueError('wrong verifier')")
    route=change(route,"trust.release(ROOT/'rc6')","trust.release(Path.home()/'fg-d25.8Hz1nUuu/rc6')")
    route=change(route,"trust.read(ROOT/'rc6'/name","trust.read(Path.home()/'fg-d25.8Hz1nUuu/rc6'/name")
    for name,source in [('central_vps.py',v),('central_route25.py',route)]:
        compile(source,name,'exec')
        f=dest/name
        if f.exists():
            if f.read_text()!=source:raise ValueError('drift')
        else:
            with f.open('x') as out:out.write(source)
    mod=runpy.run_path(str(dest/'central_route25.py'))
    validator=mod['v17']
    if Path(validator.t.__file__).resolve()!=dest/'central_trust.py':raise ValueError('wrong verifier')
    mod['profile']((ROOT/'candidate/FronchGuard.exe').read_bytes())
    validator.address(wan,(wan+':27032').encode())
    for host,port in [(LAN,27032),('203.0.113.11',27032),(wan,49946),(wan,27031)]:
        try:validator.address(host,f'{host}:{port}'.encode())
        except ValueError:continue
        raise ValueError('wrong route accepted')
    print('D402 route staging OK, no signed route issued')

if __name__=='__main__':build(sys.argv[1])
