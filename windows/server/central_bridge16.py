"""Bounded D16 test projection. Execute as fgcentral, never as root.
Only the existing mail service sees SMTP configuration. No private CA access.
"""
import sys
import json
import base64
import time
import socket
import os
import pwd
from pathlib import Path
sys.path.insert(0,'/usr/local/lib/fg-central')
from central_portal import Portal,trust,one,require,event

S='server-dynamic'
FP='2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37'
LAB_FIRST='ab6c022b23393ecbeafaee5439fc04d7141eb711eb94cb6c118b866263c22a21'
LAB_SECOND='396c8b92cdafd464d87d54929d14b63018f7f1fcc2b8bceacfb169a3bc9c66a0'


def rotated(c,db,alias,d):
    require(LAB_SECOND and d['fp']==LAB_SECOND)
    csr=base64.b64decode(d['csr'],validate=True)
    crt=base64.b64decode(d['cert'],validate=True)
    name,proof,kh=trust.request('client',csr)
    row=one(db,"""SELECT * FROM identity WHERE id=? AND role='client' AND login=?
        AND expires<=? AND status IN ('active','crl')""",name,alias,trust.now())
    if row['fp']==LAB_SECOND:
        require(row['cert']==crt and row['kh']==kh)
        return
    require(row['fp']==LAB_FIRST and row['kh']!=kh and row['status']=='crl')
    require(not db.execute('SELECT 1 FROM permit WHERE player=?',(alias,)).fetchone())
    bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
    crl=trust.envelope(c.public,'client',bundle)[4]
    require(crl.get_revoked_certificate_by_serial_number(int(row['serial'],16)) is not None)
    serial,pin,_=trust.certificate(c.public,dict(id=name,kh=kh,role='client'),crt,bundle)
    require(pin==LAB_SECOND)
    db.execute("""UPDATE identity SET csr=?,proof=?,kh=?,cert=?,serial=?,fp=?,status='active'
        WHERE id=?""",(csr,proof,kh,crt,serial,pin,name))
    event(db,'d16-lab','rotated-2',name)


def run():
    require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
    c=Portal('/var/lib/fg-central','/usr/local/lib/fg-central/public')
    approved=None
    deadline=time.monotonic()+1800
    target=None
    sent=0
    print('READY',flush=True)
    try:
        for raw in sys.stdin.buffer:
            require(time.monotonic()<deadline and len(raw)<32768)
            d=json.loads(raw)
            if d['op']=='resume':
                require(target is None and approved is None)
                if d['fp']==LAB_SECOND:
                    c.sync('client',trust.fetch(c.public,'client'))
                with c.tx() as db:
                    one(db,'SELECT 1 FROM panel_admin WHERE login=?',d['login'])
                    require(c.live(db,S,'server')['fp']==FP)
                    alias='pc16-'+LAB_FIRST[:24]+'@device.invalid'
                    if d['fp']!=LAB_FIRST:
                        rotated(c,db,alias,d)
                    row=one(db,"""SELECT i.* FROM identity i JOIN account a USING(login)
                        WHERE i.login=? AND i.fp=? AND i.status='active' AND a.blocked=0
                        AND i.role='client' AND i.expires<=?""",alias,d['fp'],trust.now())
                    bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
                    serial,fp,expires=trust.certificate(c.public,row,row['cert'],bundle)
                    require(fp==d['fp'] and serial==row['serial'])
                    ident=row['id']
                    db.execute('UPDATE identity SET expires=? WHERE id=?',(min(expires,trust.now()+15),ident))
                    c.live(db,ident,'client')
                    db.execute('INSERT OR IGNORE INTO permit VALUES(?,?)',(S,alias))
                    event(db,'d16-lab','temporary-resume',ident)
                approved=d['login']
                target=(alias,ident,fp,expires)
                print('LINKED',flush=True)
                continue
            if d['op']=='mail':
                login=d['login']
                code=d['code']
                require(sent<6 and len(code)==8 and code.isascii() and code.isdecimal())
                with c.tx() as db:
                    one(db,'SELECT 1 FROM panel_admin WHERE login=?',login)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(22)
                    sock.connect('/run/fg-mail.sock')
                    sock.sendall((login+' '+code+'\n').encode('ascii'))
                    require(sock.makefile('rb').readline(8)==b'OK\n')
                approved=login
                sent+=1
                print('SENT',flush=True)
                continue
            require(approved and approved==d['login'])
            if d['op']=='link':
                require(target is None)
                csr=base64.b64decode(d['csr'],validate=True)
                crt=base64.b64decode(d['cert'],validate=True)
                ident,proof,kh=trust.request('client',csr)
                require(ident==d['id'] and proof==d['proof'])
                with c.tx() as db:
                    require(c.live(db,S,'server')['fp']==FP)
                    bundle=one(db,"SELECT data FROM trust WHERE role='client'")[0]
                    serial,fp,expires=trust.certificate(c.public,dict(role='client',id=ident,kh=kh),crt,bundle)
                    require(fp==d['fp'] and not db.execute('SELECT 1 FROM identity WHERE id=? OR fp=?',(ident,fp)).fetchone())
                    alias='pc16-'+fp[:24]+'@device.invalid'
                    db.execute("INSERT INTO account(login,kind) VALUES(?,'player')",(alias,))
                    db.execute("""INSERT INTO identity(id,role,login,csr,proof,kh,status,cert,serial,fp,expires)
                        VALUES(?,'client',?,?,?,?,'active',?,?,?,?)""",
                        (ident,alias,csr,proof,kh,crt,serial,fp,min(expires,trust.now()+15)))
                    c.live(db,ident,'client')
                    db.execute('INSERT INTO permit VALUES(?,?)',(S,alias))
                    event(db,'d16-lab','temporary-link',ident)
                target=(alias,ident,fp,expires)
                print('LINKED',flush=True)
                continue
            require(target and d['op']=='tick' and type(d['allow']) is bool)
            alias,ident,fp,expires=target
            with c.tx() as db:
                require(c.live(db,S,'server')['fp']==FP)
                now=trust.now()
                one(db,"SELECT 1 FROM identity WHERE login=? AND id=? AND fp=? AND status='active'",alias,ident,fp)
                db.execute('UPDATE identity SET expires=? WHERE id=?',(min(expires,now+15) if d['allow'] else now,ident))
                seen=db.execute('SELECT seen FROM panel_activity WHERE server=? AND client=?',(S,ident)).fetchone()
            print('SEEN '+str(seen[0] if seen else 0),flush=True)
    finally:
        if target:
            with c.tx() as db:
                db.execute('DELETE FROM permit WHERE server=? AND player=?',(S,target[0]))
                db.execute('UPDATE identity SET expires=min(expires,?) WHERE id=? AND fp=?',(trust.now(),target[1],target[2]))
                event(db,'d16-lab','temporary-unlink',target[1])


if __name__=='__main__':
    run()
