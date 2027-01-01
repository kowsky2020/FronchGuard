"""Create isolated D40 issuer/verifier candidates from reviewed sources. Never invoke signing."""
from hashlib import sha256
from pathlib import Path
import ipaddress
import sys

LAN='192.0.2.10'
NAME='server-dynamic'
LAB=Path.home()/'fronchguard-experiments/v031f2e3c-pki-lab'

def pinned(path, expected):
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=expected: raise ValueError('source revision')
    return raw.decode()

def replace(s,old,new):
    if s.count(old)!=1: raise ValueError('unexpected issuer source')
    return s.replace(old,new)

def stage(wan,out):
    addr=ipaddress.IPv4Address(wan)
    if not addr.is_global or addr.is_reserved or addr.is_multicast or str(addr)!=wan:
        raise ValueError('WAN')
    issuer=pinned(LAB/'lifecycle.py','7114a4adbf52772f078f265401a1bcf591b5e503da1164a581dedb9c7d4f9499')
    verify=pinned(Path('/usr/local/lib/fg-central/central_trust.py'),
                  '394a276b73a10a8b633a9bbb7739dc85d1bde240809ab2ef2c1a075107201ab5')
    # Approval commits to both identities. Any outstanding old proof must fail.
    issuer=replace(issuer,'        return s.digest(f"FG-RENEW-LAB-v1',
        f"""        if self.role=='server':
            if name!='{NAME}' or endpoint!='{LAN}:27018:27031': raise ValueError('D40 scope')
            endpoint+='|D402|{wan}:49946:27031:27032'
        return s.digest(f"FG-RENEW-LAB-v1""")
    issuer=replace(issuer,"san='IP:'+ip;",f"san='IP:'+ip+',IP:{wan}';")
    issuer=replace(issuer,"                if cert_key(cert)!=kh:",
        f"""                if self.role=='server':
                    s.ssl('verify','-x509_strict','-partial_chain','-trusted',self.ca,'-purpose',purpose,'-verify_ip','{wan}',cert)
                if cert_key(cert)!=kh:""")
    verify=replace(verify,'    require(list(ext(x509.SubjectAlternativeName).value) == [san]',
        f"""    expected=[san]
    if role=='server':
        require(name=='{NAME}' and row['ip'] in ('{LAN}','{wan}'))
        expected=[x509.IPAddress(ipaddress.IPv4Address(a)) for a in ('{LAN}','{wan}')]
    require(list(ext(x509.SubjectAlternativeName).value) == expected""")
    sources={'lifecycle.py':issuer,'central_trust.py':verify}
    for name,s in sources.items():compile(s,name,'exec')
    out.mkdir(mode=0o700)
    for name,s in sources.items():
        (out/name).write_text(s)
        print(name,sha256(s.encode()).hexdigest())
    (out/'delivery.ext').write_text(
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
        f'subjectAltName=IP:{LAN},IP:{wan}\n')
    return issuer

def test(issuer,wan):
    # Exercise just the approval function without loading an authority.
    import ast,types
    fun,=[n for n in ast.walk(ast.parse(issuer)) if isinstance(n,ast.FunctionDef) and n.name=='digest']
    ns={'s':types.SimpleNamespace(digest=lambda data:sha256(data).hexdigest())}
    exec(compile(ast.Module(body=[fun],type_ignores=[]),'approval','exec'),ns)
    def proof(ip=LAN):
        return ns['digest'](types.SimpleNamespace(role='server'),NAME,
            dict(generation=2,serial='ab'),dict(ip=ip,game=27018,auth=27031),'csr','spki')
    a=proof()
    try:proof('192.168.100.200')
    except ValueError:pass
    else:raise AssertionError('unexpected internal address')
    assert a==sha256(f'FG-RENEW-LAB-v1\nserver\n{NAME}\n2\nab\n{LAN}:27018:27031|D402|{wan}:49946:27031:27032\ncsr\nspki\n'.encode()).hexdigest()
    print('D40 dual approval OK, unsigned only')

if __name__=='__main__':
    test(stage(sys.argv[1],Path(sys.argv[2])),sys.argv[1])
