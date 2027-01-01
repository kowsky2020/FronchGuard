"""Temporary fixture generator using unchanged validated enrollment/CRL code."""
import os, sys, shutil
from pathlib import Path
import client_enroll as c, server_enroll as s, lifecycle as l
from crl_consumer import Store
os.umask(0o077)
t=Path(sys.argv[1]).resolve(); assert t.is_dir() and not any(t.iterdir())
ca=t/'authority'; c.init(ca); sc=ca/'server'; cc=ca/'client'
for name,ip in [('server-a','127.0.0.1'),('server-b','192.0.2.11')]:
    p=t/name; s.request(p,name); h=s.submit(sc,name,ip,27016,27030,p/'server.csr'); s.approve(sc,name,h); s.issue(sc,name); s.export(sc,name,p/'server.crt')
ids=[]
for name in ('client-a','client-b'):
    p=t/name; ident=c.request(p); ids.append(ident); h=c.submit(cc,ident,p/'client.csr'); c.approve(cc,ident,h); c.issue(cc,ident); c.export(cc,ident,p/'client.crt')
for role,authority in [('server',sc),('client',cc)]: shutil.copyfile(authority/(role+'-ca.crt'),t/(role+'-ca.crt'))
for label in ('server-a','server-b','client-a','client-b'):
    for ext in ('crt','key'): shutil.copyfile(t/label/(label.split('-')[0]+'.'+ext),t/(label+'.'+ext))
S=l.Lifecycle(sc,'server'); C=l.Lifecycle(cc,'client'); S.initialize(); C.initialize()
for role,L in [('server',S),('client',C)]:
    st=Store(t/(role+'.db'),t/(role+'-ca.crt'),role); st.initialize(1)
    assert L.publish(t/(role+'-1.crl'))==1; st.accept(t/(role+'-1.crl')); assert st.current()
S.revoke('server-a'); C.revoke(ids[0])
for role,L in [('server',S),('client',C)]:
    assert L.publish(t/(role+'-2.crl'))==2
    st=Store(t/(role+'.db'),t/(role+'-ca.crt'),role); st.accept(t/(role+'-2.crl')); assert st.current()
    try: st.accept(t/(role+'-1.crl'))
    except ValueError: pass
    else: raise AssertionError('rollback accepted')
# Deliberately altered CRL signature, for negative tests only.
der,_=s.ssl('crl','-in',t/'server-1.crl','-outform','DER')
pem,_=s.ssl('crl','-inform','DER','-outform','PEM',data=der[:-1]+bytes([der[-1]^1]))
(t/'bad-server.crl').write_bytes(pem)
print('NATIVE TRUST FIXTURES READY')

# Static server loader's filenames; CRL 1 permits both clients.
for source,target in [('server-a.crt','server.crt'),('server-a.key','server.key'),('client-1.crl','client.crl')]:
    shutil.copyfile(t/source,t/target)
# Separate revoked-client snapshot, no modification of the first snapshot.
for name,crl in [('valid','client-1.crl'),('revoked','client-2.crl')]:
    q=t/name; q.mkdir()
    for n in ('server.crt','server.key','client-ca.crt'): shutil.copyfile(t/n,q/n)
    shutil.copyfile(t/crl,q/'client.crl')
