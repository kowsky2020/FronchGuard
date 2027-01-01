"""Operator signs separately. Only public files are used here."""
from pathlib import Path
from hashlib import sha256
import os
import sys

ROOT=Path(__file__).resolve().parent
PREV=Path.home()/'fg-d25.8Hz1nUuu'
STAGE=ROOT/'candidate'
DIGEST='17d3b8073fe3c63e4c4994a5d0767ded40c8184044775a4a483186e4f9d940c9'
if sha256((PREV/'central_route25.py').read_bytes()).hexdigest()!='a34b531ee6bd80ead26161f797f5193cc07955b10adc05685ce98429eb71dd85':
    raise ValueError('unexpected verifier')
sys.path.insert(0,str(PREV))
import central_route25 as route

def check():
    data=route.trust.read(STAGE/route.EXE,64<<20)
    route.require(len(data)==31304704 and sha256(data).hexdigest()==DIGEST)
    route.profile(data)
    return data

def verify():
    binary=check()
    data,start,end=route.artifact(STAGE,route.SITE)
    route.require(binary==data and end<=route.LIMIT)
    sig=route.trust.read(STAGE/'release21.sig',64)
    expected=route.message # the delivery message is never signed as a release
    raw=route.trust.read(STAGE/'release21.txt',512)
    key=route.Ed25519PublicKey.from_public_bytes(route.trust.RELEASE_KEY)
    from cryptography.exceptions import InvalidSignature
    for msg in [raw+b'!',raw.replace(DIGEST.encode(),b'0'*64),expected('203.0.113.11',start,end)]:
        try:key.verify(sig,msg)
        except InvalidSignature:continue
        raise ValueError('invalid signature test')
    print('D402 SIGNATURE OK',DIGEST,start,end)

if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['prepare']:
        check()
        route.prepare(STAGE)
    elif sys.argv[1:]==['check']:
        verify()
    else:raise SystemExit('prepare | check')
