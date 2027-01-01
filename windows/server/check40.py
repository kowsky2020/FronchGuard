"""Isolated validation of generated transactions. Requires a fresh net namespace."""
import hashlib
import os
from pathlib import Path
import re
import socket
import subprocess as sp

if os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
    raise SystemExit('requires isolated empty namespace')

def load(name,expected):
    data=Path(name).read_bytes()
    if hashlib.sha256(data).hexdigest()!=expected:raise SystemExit('unexpected review copy')
    return data

def apply(data):
    for args in (['-c'],[]):
        sp.run(['/usr/sbin/nft',*args,'-f','-'],input=data,check=True)

def current():
    data=sp.check_output(['/usr/sbin/nft','list','ruleset'])
    return re.sub(rb'counter packets [0-9]+ bytes [0-9]+',b'counter',data)

apply(load('before.txt','69012f4eb8a71f6d597c6524523b06155fbf95a5283c8411db0032692b392447'))
base=current()
apply(load('enable.review','87dff87f0bf2a43fa1028566f25cec7ad5a238ff3992517e759326b98bbfed8a'))
if current().count(b'dnat to 192.0.2.10')!=2:raise ValueError('translation')
apply(load('rollback.review','8688d3c32c0f091583f72dafb33264b6e4f22b554b56e0576976fb7903bfd2cb'))
if base!=current():raise ValueError('perimeter drift')
print('D40 RESTORE OK')
