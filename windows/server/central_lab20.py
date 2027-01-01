"""All identities here are disposable. No live network, user credentials or SMTP."""
import os
import sys
import secrets
import io
import json
import tempfile
import socket
import threading
import contextlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_lab18 import agent,rejected,trust,require,digest,ROOT
from central_public import factors,tag,SITE,ORIGIN,COOKIE
from central_cluster20 import Cluster
from central_service20 import applications,refresh
from central_host20 import validate,save
from central_web import GuardServer,Policy


def trial(tmp,ca,host,devices,d26=False):
    public=tmp/'public'
    public.mkdir()
    for name,encoded in ca('roots').items():
        require(name in ('client-ca.crt','server-ca.crt','updates.pub'))
        data=bytes.fromhex(encoded)
        (public/name).write_bytes(data)
        trust.PINS[name]=digest(data)
    if d26:
        from central_open21 import OpenCentral
        from central_fleet26 import host_cycle
        from central_lab26 import run_dispatch,via_socket
        from central_guard26 import Guard
        from central_players24 import Accounts
        c=OpenCentral(tmp/'state',public)
    else:
        c=Cluster(tmp/'state',public)
    def sync(role):
        c.sync(role,bytes.fromhex(ca('bundle',role)))
    for role in trust.ROLES:
        sync(role)
    c.update(ROOT/'public/rc3')
    login='admin20@example.invalid'
    inbox={}
    panel,web=applications(c,'central.example.invalid',lambda login,code,mode:inbox.update({login:code}))
    secret=c.bootstrap(login)
    with c.tx() as db:
        admin=factors.session_for(db,login,tag(secret),'passkey',b'synthetic')
    require(c.snapshot(login,admin)['hostLink'])
    def link(fields,status):
        data=json.dumps(dict(op='host-link',args=fields)).encode()
        env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=SITE,HTTP_ORIGIN=ORIGIN,
                 HTTP_X_FG_PANEL='1',HTTP_COOKIE=COOKIE+'='+admin,
                 REQUEST_METHOD='POST',CONTENT_TYPE='application/json',
                 CONTENT_LENGTH=str(len(data)),PATH_INFO='/central/api')
        env['wsgi.input']=io.BytesIO(data)
        codes=[]
        response=b''.join(panel(env,lambda s,h:codes.append(int(s[:3]))))
        require(codes==[status])
        return json.loads(response)
    hosts=[]
    for i,name in enumerate(('server-alpha','server-beta')):
        owner=f'owner{i}@example.invalid'
        session=c.login(owner,c.register(owner,c.invite(owner,'owner')))
        address=[f'192.0.2.{10+i}',27018,27031]
        csr=host('request',name)
        proof=c.enroll(session,csr,address)['proof']
        args=(owner,name,proof,address)
        rejected(lambda:c.authorize_host(session,*args))
        rejected(lambda:c.authorize_host(admin,owner,name,'0'*64,address))
        fields=dict(id=name,endpoint=address[0]+':27018/27031',proof=proof)
        rejected(lambda:c.host_link(admin,dict(fields,endpoint='invalid')))
        with c.tx() as db:
            db.execute("UPDATE web_method SET kind='email' WHERE id=?",(tag(admin),))
        link(fields,403)
        with c.tx() as db:
            db.execute("UPDATE web_method SET kind='passkey' WHERE id=?",(tag(admin),))
        code=link(fields,200)['once']
        def collect():
            return c.collect(code,csr.encode(),address)
        require(collect() is None)
        job=next(j for j in c.jobs() if j['id']==name)
        for role in trust.ROLES:
            (public/(role+'.bundle')).write_bytes(bytes.fromhex(ca('bundle',role)))
        if d26:
            sign_host=lambda j:ca('host',j).encode()
            run_dispatch(c,(),None,sign_host,lambda:not any(j['id']==name for j in c.jobs()))
            require(host_cycle(c,sign_host)==0)
        else:
            (public/(proof+'-new.crt')).write_text(ca('host',job))
            require(refresh(c,public)==1 and refresh(c,public)==0)
        rejected(lambda:c.collect(code,csr.encode(),['192.0.2.99',27018,27031]))
        def post(token,status):
            data=address[0].encode()+b'\n'+csr.encode()
            env=dict(REMOTE_ADDR='127.0.0.1',HTTP_HOST=web.site,HTTP_X_FG_INVITE=token,
                     REQUEST_METHOD='POST',CONTENT_TYPE='application/octet-stream',
                     CONTENT_LENGTH=str(len(data)),PATH_INFO='/central/d17/host')
            env['wsgi.input']=io.BytesIO(data)
            codes=[]
            response=b''.join(web(env,lambda s,h:codes.append(int(s[:3]))))
            require(codes==[status])
            return response
        post('0'*64,403)
        result=json.loads(post(code,200))
        post(code,403)
        files=validate(public,address[0],csr.encode(),result)
        rejected(lambda:validate(public,'192.0.2.99',csr.encode(),result))
        target=tmp/name
        target.mkdir()
        save(target,files)
        save(target,files)
        rejected(lambda:save(target,{'server.crt':b'changed'}))
        rejected(collect)
        with c.tx() as db:
            server=c.live(db,name,'server')
            require(server['cert']==result['certificate'].encode())
            hosts.append(server['fp'])
        c.moderate(session,'visibility',dict(server=name,confirm=name,public=True))
    print('D20 two owners, two signed hosts, wrong endpoint and replay denied')
    api=web
    if d26:
        accounts=Accounts(c,lambda l,k,m:inbox.update({l:k}))
    def register(i):
        email=f'player{i}@example.invalid'
        password=secrets.token_hex(24)
        who,mode=email,'new'
        if d26:
            who,mode=f'player{i}','login'
            first=accounts.begin('new',who,email,password)
            _,profile=accounts.finish(first,inbox.pop(email))
        ticket=api.native('begin',(who+'\n'+mode+'\n'+password+'\n').encode(),'0'*64)
        s,gid,_=api.native('finish',inbox.pop(email).encode(),ticket.decode()).decode().split('\n')
        name=api.native('assign',b'-',s).decode()
        if d26:
            require(profile['gid']==gid)
        csr=devices[i]('first',dict(name=name)).encode()
        receipt=api.native('device',csr,s).decode()
        return name,gid,csr,receipt
    with ThreadPoolExecutor(2) as pool:
        players=list(pool.map(register,range(2)))
    require(players[0][1]!=players[1][1])
    def issue(job):
        cert=ca('issue',job).encode()
        if job['prior']:
            sync('client')
        return cert
    if d26:
        for i,p in enumerate(players):
            via_socket(c,p,issue)
            require(ca('counts')==[i+1,0])
    else:
        require(c.cycle(issue)==2 and ca('counts')==[2,0])
    rejected(lambda:c.certificate(players[0][2],players[1][3]))
    def fps():
        with c.tx() as db:
            return [c.live(db,p[0],'client')['fp'] for p in players]
    initial=fps()
    for i,(name,gid,csr,receipt) in enumerate(players):
        crt=c.certificate(csr,receipt)
        raw=devices[i]('rotate',dict(name=name,cert=crt.decode())).encode()
        rejected(lambda:c.rotate(players[1-i][3],raw))
        require(c.rotate(receipt,raw) is None)
        require(c.cycle(issue)==1 and ca('replay')==2)
        require(ca('counts')==[3+i,1+i])
        require(c.rotate(receipt,raw)==c.certificate(raw.split(b'\n',1)[1],receipt))
        if i==0:
            require(fps()[1]==initial[1])
    final=fps()
    require(len(set(initial+final))==4)
    print('D20 concurrent enrollment, 4 issued, 2 revoked, replay OK')
    path=str(tmp/'guard.sock')
    with GuardServer(path,Policy) as guard:
        guard.portal=(Guard if d26 else Cluster)(tmp/'state',public)
        threading.Thread(target=guard.serve_forever,daemon=True).start()
        def ask(pair,endpoint=path):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(1)
                s.connect(endpoint)
                s.sendall((' '.join(pair)+'\n').encode())
                return s.recv(8)
        def matrix(expected):
            with ThreadPoolExecutor(4) as pool:
                got=list(pool.map(ask,[(h,f) for h in hosts for f in final]))
            require(got==[b'OK\n' if x else b'NO\n' for x in expected])
        try:
            matrix([1,1,1,1])
            if d26:
                from central_lab26 import migration
                from central_relay26 import Relay
                scoped=str(tmp/'scoped.sock')
                with Relay(Path(scoped),Path(path),hosts[0]) as relay:
                    threading.Thread(target=relay.serve_forever,daemon=True).start()
                    try:
                        require(ask((hosts[0],final[0]),scoped)==b'OK\n')
                        require(ask((hosts[1],final[0]),scoped)==b'NO\n')
                        require(ask((hosts[0],initial[0]),scoped)==b'NO\n')
                        relay.upstream=tmp/'offline.sock'
                        require(ask((hosts[0],final[0]),scoped)==b'NO\n')
                    finally:
                        relay.shutdown()
                print('D26 scoped relay, wrong host, revoked and offline OK')
                migration(guard.portal,hosts,players,final,matrix)
                guard.portal=Guard(tmp/'state',public)
                matrix([1,1,1,1])
            for h in hosts:
                for f in initial:
                    require(ask((h,f))==b'NO\n')
            gid=players[0][1]
            ban=dict(gid=gid,confirm=gid,hours=1,reason='cheat-confirmed',evidence='synthetic D20 event')
            rejected(lambda:c.moderate(session,'ban',ban))
            rejected(lambda:c.moderate(admin,'ban',dict(ban,reason='incompatible')))
            ref=c.moderate(admin,'ban',ban)
            matrix([0,1,0,1])
            c.moderate(admin,'review',dict(ref=ref,lift=True,decision='synthetic review'))
            matrix([1,1,1,1])
            print('D20 guard 2x2, old certs NO, global suspension and lift OK')
        finally:
            guard.shutdown()


if __name__=='__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as d,contextlib.ExitStack() as stack:
        ca,host,*devices=[stack.enter_context(agent('d20-'+r)) for r in ('ca','host','device','device')]
        trial(Path(d),ca,host,devices,sys.argv[1:]==['--d26'])
