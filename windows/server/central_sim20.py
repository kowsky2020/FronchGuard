"""D20 isolated test actors. Ephemeral only, no key import or export."""
import ipaddress
import json
import resource
import sys
import os
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_ephemeral18 import (Authority,Device,base,usage,dn,PEM,trust,require,
                                  x509,ec,hashes,ExtendedKeyUsageOID)


class Lab(Authority):
    def __init__(self):
        super().__init__()
        self.hosts={}

    def handle(self,op,arg):
        if op=='replay':
            rows=list(self.issued.items())
            self.heads={}
            self.issued={}
            self.revoked=[]
            for proof,(job,cert) in rows:
                self.restore_client(proof,job,cert)
            return len(self.heads)
        if op!='host':
            return super().handle(op,arg)
        require(arg['role']=='server' and arg['prior'] is None)
        addr=arg['address']
        require(addr in [['192.0.2.10',27018,27031],['192.0.2.11',27018,27031]])
        csr=arg['csr'].encode('ascii')
        name,proof,_=trust.request('server',csr,addr)
        require(name==arg['id'] and proof==arg['proof'])
        if name in self.hosts:
            require(arg==self.hosts[name][0])
            return self.hosts[name][1]
        req=x509.load_pem_x509_csr(csr)
        cert=(base(req.subject,self.roots['server'].subject,req.public_key(),20)
              .add_extension(x509.BasicConstraints(False,None),True)
              .add_extension(usage(False),True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(addr[0]))]),False)
              .sign(self.keys['server'],hashes.SHA256()).public_bytes(PEM).decode())
        self.hosts[name]=(arg,cert)
        return cert


class Host:
    def handle(self,op,name):
        require(op=='request' and name in ('server-alpha','server-beta'))
        key=ec.generate_private_key(ec.SECP256R1())
        return x509.CertificateSigningRequestBuilder().subject_name(dn(name)).sign(
            key,hashes.SHA256()).public_bytes(PEM).decode()


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(os.getuid()!=0 and not sys.stdin.isatty())
    actor={'ca':Lab,'device':Device,'host':Host}[sys.argv[1]]()
    for line in sys.stdin.buffer:
        try:
            require(len(line)<16384)
            print(json.dumps([True,actor.handle(*json.loads(line))]),flush=True)
        except Exception as e:
            print(json.dumps([False,type(e).__name__]),flush=True)
