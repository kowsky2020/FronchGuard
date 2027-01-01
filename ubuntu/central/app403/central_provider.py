"""Operator-side D10 bridge. Never installed in the Central service.
Default operation is a read-only check. Signing requires a separate CA operator.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from d9 import digest, require
import central_trust as trust

TOOLS = {'client':'0c29607f8ec52d4884aba696bf482753ea45606aa05dd88ba174d31e16ba6922',
         'server':'2848ed19fdeeb63145003cfd5ae213b4da7df92b6a4db3a08782e4c3a03f032a'}


def check(job, proof, tools):
    for role, pin in TOOLS.items():
        require(digest(trust.read(tools/(role+'_enroll.py'))) == pin)
    require(job['role'] in TOOLS and job['prior'] is None)
    address = job['address']
    require((address is None) == (job['role']=='client'))
    name, expected, _ = trust.request(job['role'],job['csr'].encode('ascii'),address)
    require(name==job['id'] and proof==expected==job['proof'])


def active_certificate(registry,job):
    """Use current generation, including after a server key rotation."""
    with closing(sqlite3.connect(registry.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        row=db.execute('SELECT * FROM life WHERE id=? ORDER BY generation DESC LIMIT 1',
                       (job['id'],)).fetchone()
        if row is None:
            return None
        require(row['revoked'] is None)
        meta=db.execute("SELECT * FROM requests WHERE id=? AND state='ISSUED'",(job['id'],)).fetchone()
        require(meta is not None)
        if job['role']=='server':
            require(job['address']==[meta['ip'],meta['game'],meta['auth']])
        _,_,kh=trust.request(job['role'],job['csr'].encode('ascii'),job['address'])
        require(row['key_hash']==kh)
        if row['generation']==1:
            require(meta['approval_hash']==job['proof'] and meta['cert']==row['cert'])
        return row['cert']


def state(registry, job):
    with closing(sqlite3.connect(registry.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        row=db.execute('SELECT state,approval_hash FROM requests WHERE id=?',(job['id'],)).fetchone()
    if row is not None:
        require(row[1]==job['proof'])
        return row[0]
    return 'NEW'


def process(job, tools, root, output, proof, *, operator_issue=False):
    check(job,proof,tools)
    role=job['role']
    folder=root/role
    require(digest(trust.read(folder/(role+'-ca.crt')))==trust.PINS[role+'-ca.crt'])
    registry=folder/'registry.db'
    target=output/(proof+'-new.crt')
    active=active_certificate(registry,job)
    if active is not None:
        with target.open('xb') as f:
            f.write(active)
        return 'EXPORTED'
    phase=state(registry,job)
    name=job['id']
    if not operator_issue and phase!='ISSUED':
        return phase

    def run(action,*args):
        # The existing issuer owns its own PKI, configuration and registry.
        subprocess.run([sys.executable,'-B',str(tools/(role+'_enroll.py')),action,
                        str(folder),name,*map(str,args)],check=True,timeout=30,
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)

    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'request.csr'
        path.write_bytes(job['csr'].encode('ascii'))
        if phase=='NEW':
            run('submit',*(job['address'] or []),path)
            phase=state(registry,job)
        if phase=='PENDING':
            run('approve',proof)
            phase=state(registry,job)
        if phase=='APPROVED':
            run('issue')
        require(state(registry,job)=='ISSUED')
        if not operator_issue:
            return 'LIFECYCLE_REQUIRED'
        from central_registry import reconcile, BASE, fresh, PUBLIC
        require(folder.resolve()==BASE/'authority'/role)
        with closing(sqlite3.connect(registry.as_uri()+'?mode=ro',uri=True)) as db:
            pem=db.execute("SELECT cert FROM requests WHERE id=? AND state='ISSUED'",(name,)).fetchone()[0]
        bundle=fresh(role)
        addr=job['address']
        _,_,kh=trust.request(role,job['csr'].encode('ascii'),addr)
        _,fp,_=trust.certificate(PUBLIC,dict(id=name,role=role,kh=kh,ip=addr[0] if addr else None),pem,bundle)
        reconcile(folder,bundle,fp,role)
        cert=active_certificate(registry,job)
        require(cert==pem)
        with target.open('xb') as f:
            f.write(cert)
    return 'EXPORTED'


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('job',type=Path)
    p.add_argument('proof',help='fingerprint independently verified by the CA operator')
    p.add_argument('output',type=Path)
    p.add_argument('--operator-issue',action='store_true',help='CA operator only. Allow submit/approve/issue.')
    args=p.parse_args()
    require(args.job.suffix=='.json')
    tools=Path.home()/'fronchguard-experiments/v031f2e3b/pki-lab'
    root=Path.home()/'fg-dynamic-v031f2e3b/authority'
    print(process(json.loads(trust.read(args.job)),tools,root,args.output,args.proof,
                  operator_issue=args.operator_issue))
