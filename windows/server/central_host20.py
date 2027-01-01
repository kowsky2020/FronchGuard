"""Owner CLI for a stopped HLDS. No activation, no changes to the original game."""
import argparse
import getpass
import http.client
import json
import os
import re
import ssl
import sys
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import central_trust as trust
import central_server19 as kit
from d9 import require


def exchange(host,code,ip,csr):
    require(len(host)<=253 and '.' in host and all(
        re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in host.split('.')))
    require(re.fullmatch('[a-f0-9]{64}',code))
    conn=http.client.HTTPSConnection(host,timeout=10,context=ssl.create_default_context())
    try:
        conn.request('POST','/central/d17/host',ip.encode()+b'\n'+csr,
                     {'Content-Type':'application/octet-stream','X-FG-Invite':code})
        r=conn.getresponse()
        if r.status==202:
            return None
        require(r.status==200 and r.getheader('Content-Type')=='application/octet-stream')
        data=r.read(17000001)
        require(len(data)<=17000000)
        return json.loads(data)
    finally:
        conn.close()


def validate(public,ip,csr,reply):
    name,_,kh=trust.request('server',csr,[ip,27018,27031])
    cert=reply['certificate'].encode('ascii')
    client=bytes.fromhex(reply['client'])
    server=bytes.fromhex(reply['server'])
    _,start,end,_,_=trust.envelope(public,'client',client)
    require(start<=trust.now()<end)
    trust.certificate(public,dict(id=name,ip=ip,kh=kh,role='server'),cert,server)
    return {'accepted.bundle':client,'server.crt':cert}


def save(pki,files):
    # Exclusive creation, resumable after interruption with a fresh operator ticket.
    for name,data in files.items():
        target=pki/name
        if target.exists():
            require(trust.read(target,4194437)==data)
            continue
        with target.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def run():
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['stage','prepare','link','check'])
    p.add_argument('--hlds',required=True,type=Path)
    p.add_argument('--ip',required=True,type=kit.address)
    p.add_argument('--id')
    p.add_argument('--central')
    a=p.parse_args()
    require(os.getuid()!=0 and a.hlds.is_absolute())
    base=kit.inspect(a.hlds)
    dest=base/'fronchguard'
    pki=dest/'pki'
    if a.action in ('stage','prepare'):
        if a.action=='prepare':
            require(a.id and re.fullmatch('[a-z0-9][a-z0-9-]{0,47}',a.id))
        ca=trust.pinned(ROOT,'server-ca.crt')
        kit.stage(base,a.ip,a.ip)
        save(pki,{'server-ca.crt':ca})
        if a.action=='stage':
            return
        kit.request(dest,a.id)
    kit.verify(dest)
    require(dest.resolve()==dest and dest.stat().st_uid==os.getuid() and not dest.stat().st_mode&0o077)
    require(pki.resolve()==pki and pki.stat().st_uid==os.getuid() and not pki.stat().st_mode&0o077)
    require(trust.read(dest/'configs/fronchguard.cfg')==f'bind={a.ip}:27031\nenforce=1\n'.encode())
    require(trust.read(pki/'delivery.addr')==f'{a.ip}:27032\n'.encode())
    csr=trust.read(pki/'server.csr',4096)
    ident,proof,_=trust.request('server',csr,[a.ip,27018,27031])
    if a.action=='prepare':
        print('Confirmar por otro canal',ident,proof)
        return
    if a.action=='link':
        require(a.central and sys.stdin.isatty() and not (pki/'server.crt').exists())
        code=getpass.getpass('Código de vinculación de Central: ')
        for i in range(10):
            reply=exchange(a.central,code,a.ip,csr)
            if reply:
                save(pki,validate(pki,a.ip,csr,reply))
                print('Identidad y confianza verificadas. Pendiente control de servicios.')
                break
            time.sleep(3)
        else:
            raise SystemExit('Pendiente de emisión. Reintentar link.')
    kit.check(dest)
    print('Confirmar LAB04, admisión, entrega y mTLS en mantenimiento antes de habilitar jugadores.')


if __name__=='__main__':
    run()
