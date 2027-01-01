"""D12 one-time lab import. No passwords, invitations or player session tokens."""
import os
import socket
import sys
import subprocess
import time
import tempfile
import stat
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from central_portal import Portal,trust,require,one,event
from d9 import digest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

PINS={'server':'bd9820217ea5f95fba4c46656aa187c341b095337332010d32397482a09be55a',
      'player':'3028a232aa1a646854e295309407b0c7d5e0f7afd6cdbdec0ca3457028d5d88d',
      '1':'4f226b8f8a07dc7e4ad3a5b05d963af9cb750741aef2fd79bffdc401836fb19d'}
ADDR=['192.0.2.10',27018,27031]
SOCK=Path('/run/fg-panel/guard.sock')

def cert(name):
    data=trust.read(ROOT/'fixtures'/(name+'.crt'))
    require(digest(data)==PINS[name])
    return data

def migrate(c):
    with c.tx() as db:
        require(db.execute('SELECT count(*) FROM panel_admin').fetchone()[0]==1)
        admin=one(db,"SELECT login FROM panel_admin JOIN account USING(login) WHERE kind='owner' AND blocked=0 AND secret IS NOT NULL")[0]
        require(not db.execute('SELECT 1 FROM identity').fetchone())
        one(db,'SELECT 1 FROM policy WHERE manifest=? AND protocol=9 AND expires>?',trust.RC3,trust.now())
        for name in PINS:
            server=name=='server'
            role='server' if server else 'client'
            login=admin if server else ('lab-d8' if name=='player' else 'lab-original')+'@device.invalid'
            if not server:
                db.execute("INSERT INTO account(login,kind) VALUES(?,'player')",(login,))
            csr=trust.read(ROOT/'fixtures'/(name+'.csr'),4096)
            address=ADDR if server else None
            ident,proof,kh=trust.request(role,csr,address)
            if server: require(ident=='server-dynamic')
            bundle=one(db,'SELECT data FROM trust WHERE role=?',role)[0]
            pem=cert(name)
            serial,fp,until=trust.certificate(c.public,dict(role=role,id=ident,kh=kh,ip=ADDR[0]),pem,bundle)
            require(not db.execute('SELECT 1 FROM denied WHERE role=? AND serial=?',(role,serial)).fetchone())
            db.execute("""INSERT INTO identity(id,role,login,csr,proof,kh,status,ip,game,auth,cert,serial,fp,expires)
                VALUES(?,?,?,?,?,?,'active',?,?,?,?,?,?,?)""",(ident,role,login,csr,proof,kh,
                *(address or (None,None,None)),pem,serial,fp,until))
            c.live(db,ident,role)
            event(db,admin,'lab-import',ident)
            if not server:
                db.execute('INSERT INTO permit VALUES(?,?)',('server-dynamic',login))
                event(db,admin,'lab-permit',login)
    print('D12 imported 1 server, 2 local certificates')

def permissions():
    for i in range(100):
        if SOCK.is_socket(): break
        time.sleep(.1)
    for path,mode in ((SOCK.parent,'x'),(SOCK,'rw')):
        st=path.lstat()
        require(st.st_uid==os.getuid() and (stat.S_ISSOCK(st.st_mode) if path==SOCK else stat.S_ISDIR(st.st_mode)))
        subprocess.run(['/usr/bin/setfacl','-P','-m','u:fronch:'+mode,str(path)],check=True)

def fp(name):
    return digest(x509.load_pem_x509_certificate(cert(name)).public_bytes(Encoding.DER))

def check():
    for client,expected in [(fp('1'),b'OK\n'),(fp('player'),b'OK\n'),('0'*64,b'NO\n')]:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(.35)
            sock.connect(str(SOCK))
            sock.sendall((fp('server')+' '+client+'\n').encode())
            with sock.makefile('rb') as f:
                require(f.read(4)==expected)
    print('D12 socket OK OK NO')

def test():
    with tempfile.TemporaryDirectory() as tmp:
        c=Portal(Path(tmp)/'state',ROOT/'public')
        for role in trust.ROLES:c.sync(role,(c.public/(role+'.bundle')).read_bytes())
        c.update(c.public/'rc3')
        login='admin@example.invalid'
        session=c.login(login,c.bootstrap(login))
        migrate(c)
        try: migrate(c)
        except ValueError: pass
        else: raise ValueError('duplicate migration')
        for player in ('1','player'):
            require(c.policy(fp('server'),fp(player)))
        args=dict(server='server-dynamic',player='lab-d8@device.invalid',allow=False)
        c.action(login,session,'grant',args)
        try:c.policy(fp('server'),fp('player'))
        except ValueError:pass
        else:raise ValueError('withdrawal not enforced')
        require(c.policy(fp('server'),fp('1')))
        c.action(login,session,'grant',dict(args,allow=True))
        require(c.policy(fp('server'),fp('player')))
        print('D12 isolated migration and withdrawal OK')

if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['test']:test()
    elif sys.argv[1:]==['permissions']:permissions()
    elif sys.argv[1:]==['check']:check()
    elif sys.argv[1:]==['apply']:
        require(ROOT==Path('/usr/local/lib/fg-central'))
        migrate(Portal('/var/lib/fg-central',ROOT/'public'))
    else: raise SystemExit('test | permissions | check | apply')
