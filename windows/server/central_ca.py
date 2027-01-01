"""One approved job per invocation. Run as CA operator, never as the web service."""
from pathlib import Path
import argparse
import json
import os
import re
import subprocess
import tempfile
import sys

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_provider as provider
import central_trust as trust
from d9 import require
from central_api import strict


def verify(job,proof,prior,cert,public):
    require(job['proof']==proof and job['prior']==prior)
    role=job['role']
    address=job['address']
    require(role in trust.ROLES and (address is None)==(role=='client'))
    ident,expected,kh=trust.request(role,job['csr'].encode('ascii'),address)
    require(ident==job['id'] and expected==proof)
    row=dict(id=ident,role=role,kh=kh,ip=address[0] if address else None)
    bundle=trust.fetch(public,role)
    _,fp,_=trust.certificate(public,row,cert,bundle)
    require(fp!=prior)
    return fp


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('proof')
    options=parser.add_mutually_exclusive_group()
    options.add_argument('--operator-issue',action='store_true')
    options.add_argument('--certificate',type=Path)
    parser.add_argument('--prior')
    args=parser.parse_args()
    require(os.getuid()!=0 and re.fullmatch('[0-9a-f]{64}',args.proof))
    if args.prior:
        require(args.certificate and re.fullmatch('[0-9a-f]{64}',args.prior))
    os.umask(0o077)
    stem=args.proof+'-'+(args.prior or 'new')
    state=Path('/var/lib/fg-central')
    def central(*cmd,**kwargs):
        return subprocess.run(['sudo','-u','fgcentral','--',*cmd],check=True,**kwargs)
    def request():
        return central('/usr/bin/cat',state/'out'/(stem+'.json'),stdout=subprocess.PIPE).stdout
    raw=request()
    job=json.loads(raw,object_pairs_hook=strict)
    require(job['proof']==args.proof and job['prior']==args.prior)
    if args.certificate:
        cert=trust.read(args.certificate,16384)
    else:
        tools=Path.home()/'fronchguard-experiments/v031f2e3b/pki-lab'
        authority=Path.home()/'fg-dynamic-v031f2e3b/authority'
        provider.check(job,args.proof,tools)
        if args.operator_issue:
            require(sys.stdin.isatty() and sys.stdout.isatty())
            print(job['role'],job['id'],job['address'])
            require(input('Repetir ID verificado para autorizar la emision: ')==job['id'])
            require(request()==raw)
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            require(provider.process(job,tools,authority,folder,args.proof,
                                     operator_issue=args.operator_issue)=='EXPORTED')
            cert=trust.read(folder/(stem+'.crt'),16384)
    fp=verify(job,args.proof,args.prior,cert,Path('/usr/local/lib/fg-central/public'))
    require(request()==raw)
    # Drop privileges before creating any file in the service-owned directory.
    central('/usr/bin/python3','-IB','-c',"""
import os,sys,tempfile
from pathlib import Path
path=Path(sys.argv[1])
with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
    tmp.write(sys.stdin.buffer.read())
    tmp.flush()
    os.fsync(tmp.fileno())
try:
    os.link(tmp.name,path)
finally:
    os.unlink(tmp.name)
""",state/'in'/(stem+'.crt'),input=cert)
    print('QUEUED',fp)


if __name__=='__main__':
    main()
