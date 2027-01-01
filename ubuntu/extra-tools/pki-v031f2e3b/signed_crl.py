"""LAB publisher: explicit local trusted signer, no network or game-server keys.
Only sign CRLs accepted by the validated issuer-specific Store.
"""
import hashlib, os, struct, tempfile, time
from pathlib import Path
from crl_consumer import Store, read_limited
from server_enroll import ssl, write_new

MAGIC=b'FGCRL001'
PREFIX=bytes.fromhex('302a300506032b6570032100')

def generate_signer(directory):
    directory=Path(directory); directory.mkdir(mode=0o700)
    key=directory/'updates.key'
    ssl('genpkey','-algorithm','ED25519','-out',key)
    der,_=ssl('pkey','-in',key,'-pubout','-outform','DER')
    if len(der)!=44 or not der.startswith(PREFIX): raise ValueError('unexpected Ed25519 SPKI')
    write_new(directory/'updates.pub',der[len(PREFIX):])

def sign(key, body):
    with tempfile.TemporaryDirectory() as tmp:
        source=Path(tmp)/'body'; source.write_bytes(body)
        signature,_=ssl('pkeyutl','-sign','-rawin','-inkey',key,'-in',source)
    if len(signature)!=64: raise ValueError('unexpected signature length')
    return body+signature

def publish(store, path, key, out):
    if store.role!='client': raise ValueError('server-side client CRL only')
    now=int(time.time())
    store.accept(path,now)
    pem=store.current(now)
    number,_,pem,last,end=store.inspect(pem)
    body=struct.pack('>8sBQQQI32s',MAGIC,1,number,last,end,len(pem),hashlib.sha256(store.ca).digest())+pem
    write_new(out,sign(key,body))
    return number
