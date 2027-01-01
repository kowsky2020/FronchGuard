"""Disposable CA / device for D18 integration. One process per role. No key I/O."""
from pathlib import Path
import os
import sys
import json
import struct
import resource
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_auto17 import unpack,trust,require,digest
PEM=serialization.Encoding.PEM


def dn(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def base(subject,issuer,key,days):
    return (x509.CertificateBuilder().serial_number(x509.random_serial_number())
            .subject_name(subject).issuer_name(issuer).public_key(key)
            .not_valid_before(now()-timedelta(seconds=3)).not_valid_after(now()+timedelta(days=days)))


def usage(ca):
    return x509.KeyUsage(True,False,False,False,False,ca,ca,False,False)


class Authority:
    def __init__(self):
        self.signer=ed25519.Ed25519PrivateKey.generate()
        self.roots={}
        self.keys={}
        self.revoked=[]
        self.number=0
        self.issued={}
        self.heads={}
        for role in ('client','server'):
            key=ec.generate_private_key(ec.SECP256R1())
            name=dn('FronchGuard D18 ephemeral '+role)
            cert=(base(name,name,key.public_key(),35)
                  .add_extension(x509.BasicConstraints(True,0),True)
                  .add_extension(usage(True),True).sign(key,hashes.SHA256()))
            self.roots[role]=cert
            self.keys[role]=key

    def restore_client(self,proof,job,cert):
        # Replay one signed public record in commit order, independently per device.
        cert.verify_directly_issued_by(self.roots['client'])
        csr=job['csr'].encode('ascii')
        name,pin,kh=trust.request('client',csr)
        require(job['role']=='client' and job['address'] is None and job['id']==name)
        require(pin==job['proof']==proof and proof not in self.issued)
        require(cert.subject==dn(name) and trust.key_hash(cert.public_key())==kh)
        require(all(kh!=trust.key_hash(c.public_key()) for _,c in self.issued.values()))
        head=self.heads.get(name)
        if head:
            previous=self.issued[head][1]
            old=dict(id=name,kh=trust.key_hash(previous.public_key()),
                     cert=previous.public_bytes(PEM),fp=job['prior'])
            require(unpack(old,job['body'].encode())==(csr,proof,kh))
            self.revoked.append(previous.serial_number)
        else:
            require(job['prior'] is None)
        self.issued[proof]=(job,cert)
        self.heads[name]=proof

    def bundle(self,role):
        self.number+=1
        start=now()
        end=start+timedelta(hours=8)
        issuer=self.roots[role]
        crl=(x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
              .last_update(start).next_update(end).add_extension(x509.CRLNumber(self.number),False))
        if role=='client':
            for n in self.revoked:
                crl=crl.add_revoked_certificate(x509.RevokedCertificateBuilder()
                       .serial_number(n).revocation_date(start).build())
        raw=crl.sign(self.keys[role],hashes.SHA256()).public_bytes(PEM)
        header=struct.pack('>8sBQQQI32s',trust.ROLES[role],1,self.number,int(start.timestamp()),
            int(end.timestamp()),len(raw),bytes.fromhex(digest(issuer.public_bytes(PEM))))
        return (header+raw+self.signer.sign(header+raw)).hex()

    def handle(self,op,arg):
        if op=='roots':
            return {'updates.pub':self.signer.public_key().public_bytes_raw().hex(),
                    **{r+'-ca.crt':v.public_bytes(PEM).hex() for r,v in self.roots.items()}}
        if op=='bundle':
            return self.bundle(arg)
        if op=='counts':
            return [len(self.issued),len(self.revoked)]
        require(op=='issue' and arg['role']=='client' and arg['address'] is None)
        csr=arg['csr'].encode('ascii')
        name,proof,kh=trust.request('client',csr)
        require(name==arg['id'] and proof==arg['proof'])
        head=self.heads.get(name)
        if proof in self.issued:
            job,cert=self.issued[proof]
            require(arg==job and proof==head)
            return cert.public_bytes(PEM).decode()
        require(all(kh!=trust.key_hash(c.public_key()) for _,c in self.issued.values()))
        if head:
            prev,previous=self.issued[head]
            old=dict(id=prev['id'],kh=trust.key_hash(previous.public_key()),
                     cert=previous.public_bytes(PEM),fp=arg['prior'])
            require(unpack(old,arg['body'].encode())==(csr,proof,kh))
            require(previous.not_valid_after_utc>now() and previous.not_valid_after_utc<=now()+timedelta(days=7))
        else:
            require(arg['prior'] is None)
        req=x509.load_pem_x509_csr(csr)
        cert=(base(req.subject,self.roots['client'].subject,req.public_key(),6 if not head else 29)
              .add_extension(x509.BasicConstraints(False,None),True)
              .add_extension(usage(False),True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
              .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
                   'urn:fronchguard:installation:'+name)]),False)
              .sign(self.keys['client'],hashes.SHA256()))
        if head:
            self.revoked.append(previous.serial_number)
        self.issued[proof]=(arg,cert)
        self.heads[name]=proof
        return cert.public_bytes(PEM).decode()


class Device:
    def __init__(self):
        self.active=None

    def handle(self,op,arg):
        require(op in ('first','rotate'))
        key=ec.generate_private_key(ec.SECP256R1())
        name=arg['name']
        csr=(x509.CertificateSigningRequestBuilder().subject_name(dn(name))
            .sign(key,hashes.SHA256()).public_bytes(PEM))
        trust.request('client',csr)
        if op=='first':
            require(self.active is None)
            self.active=key
            return csr.decode()
        cert=arg['cert'].encode()
        require(x509.load_pem_x509_certificate(cert).public_key()==self.active.public_key())
        data=b'FG-D16-ROTATE-1\n'+digest(cert).encode()+b'\n'+csr
        sig=self.active.sign(data,ec.ECDSA(hashes.SHA256()))
        self.next=key
        return sig.hex()+'\n'+csr.decode()


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(os.getuid()!=0 and not sys.stdin.isatty())
    actor={'ca':Authority,'device':Device}[sys.argv[1]]()
    for line in sys.stdin.buffer:
        try:
            require(len(line)<16384)
            result=actor.handle(*json.loads(line))
            print(json.dumps([True,result]),flush=True)
        except Exception as exc:
            print(json.dumps([False,type(exc).__name__]),flush=True)
