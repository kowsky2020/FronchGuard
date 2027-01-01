"""D40. Render only in memory. Never load these test rules into the host."""
import os, socket, subprocess as sp, time, sys, pathlib, threading

def rules(lab04):
    # The DNAT keeps the peer address and gives replies the DMZ source.
    # The actual fg_perimeter still defaults to drop, so its exceptions must
    # precede established,related and require an original destination match.
    return """table ip fg40_nat {
 chain incoming {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "enp0s3" ip daddr 192.168.100.200 udp dport 27018 dnat to 192.0.2.10
  iifname "enp0s3" ip daddr 192.168.100.200 tcp dport { 27031, 27032 } dnat to 192.0.2.10
 }
}
table inet fg_perimeter {
 chain inbound {
  type filter hook input priority -100; policy drop;
  iifname "enp0s3" ip daddr 192.168.100.200 drop
  ct state invalid drop
  iifname "enp0s3" ip daddr 192.0.2.10 ct original ip daddr 192.168.100.200 ct status dnat udp dport 27018 counter accept
  iifname "enp0s3" ip daddr 192.0.2.10 ct original ip daddr 192.168.100.200 ct status dnat tcp dport { 27031, 27032 } counter accept
  iifname "lo" accept
  ct state established,related accept
  iifname "enp0s3" ip saddr 192.168.100.0/24 accept
 }
}
table inet fg_lab04 {
 chain admission {
  type filter hook input priority -10; policy accept;
  udp dport 27018 """+("accept" if lab04 else "drop")+"""
 }
}
"""

def run(*argv,**kw):
    return sp.run(argv,check=True,timeout=8,**kw)

def peer():
    import socket
    public=int(sys.argv[2])
    for dst,port,expected in [
        ('192.168.100.200',27018,True),('192.168.100.200',27031,True),
        ('192.168.100.200',27032,True),('192.168.100.200',22,False),
        ('192.168.100.200',27445,False),('192.0.2.10',27031,False)]:
        with socket.socket(type=socket.SOCK_DGRAM if port==27018 else socket.SOCK_STREAM) as s:
            s.settimeout(.6)
            try:
                s.connect((dst,public if port==27018 else port))
                s.sendall(b'LAB40')
                data=s.recv(64)
            except TimeoutError:
                assert not expected or (port==27018 and sys.argv[1]=='closed'),(dst,port,sys.argv[1])
            else:
                assert expected and data==b'198.51.100.2'
                assert port!=27018 or sys.argv[1]=='open'
    print('D40 isolated ports and peer OK',sys.argv[1])

def held():
    import socket
    with socket.socket(type=socket.SOCK_DGRAM) as game, socket.socket() as auth, socket.socket() as trust:
        sockets=[game,auth,trust]
        for s,port in zip(sockets,[int(sys.argv[1]),27031,27032]):
            s.settimeout(1)
            s.connect(('192.168.100.200',port))
            s.sendall(b'LAB40')
            assert s.recv(64)==b'198.51.100.2'
        print('ready',flush=True)
        assert input()=='closed'
        for s in sockets:s.sendall(b'LAB40')
        import select
        if select.select(sockets,[],[],1.2)[0]:raise AssertionError('flow survived')
        print('D402 established UDP + both TCP blocked')

def close_test(prefix,public,stop=None):
    # Lab only. Stop inbound packets before destination translation, even
    # when conntrack remembers a prior exchange on the same socket.
    code=__import__('inspect').getsource(held)+'\nimport sys\nheld()'
    with sp.Popen([*prefix,sys.executable,'-IB','-c',code,public],
                  stdin=sp.PIPE,stdout=sp.PIPE,text=True) as p:
        assert p.stdout.readline().strip()=='ready'
        run('nft','-f','-',input=stop or b'''table inet fg401_test {
 chain stop {
  type filter hook prerouting priority -150; policy accept;
  iifname "enp0s3" ip daddr 192.168.100.200 counter drop
 }
}
delete table ip fg40_nat
''')
        out,_=p.communicate('closed\n',timeout=4)
        if p.returncode or 'established UDP + both TCP blocked' not in out:
            raise RuntimeError('rollback test failed')
        print(out.strip())

def serve(s,udp):
    while True:
        if udp:
            data,addr=s.recvfrom(64)
            if data==b'LAB40':s.sendto(addr[0].encode(),addr)
        else:
            sock,addr=s.accept()
            with sock:
                while sock.recv(64)==b'LAB40':sock.sendall(addr[0].encode())

def main():
    # Double isolation: run inside unshare -n; refuse the initial namespace.
    ns=lambda pid:os.readlink(f'/proc/{pid}/ns/net')
    assert sys.flags.isolated and not sys.flags.optimize and ns('self')!=ns(1)
    assert socket.if_nameindex()==[(1,'lo')]
    run('ip','link','set','lo','up')
    child=sp.Popen(['unshare','-n','sleep','45'])
    try:
        for _ in range(100):
            if ns(child.pid)!=ns('self'):break
            time.sleep(.02)
        assert ns(child.pid) not in (ns(1),ns('self'))
        prefix=['nsenter','-t',str(child.pid),'-n']
        run('ip','link','add','enp0s3','type','veth','peer','name','wan40')
        run('ip','link','set','wan40','netns',str(child.pid))
        for addr in ['192.0.2.10/24','192.168.100.200/24']:
            run('ip','addr','add',addr,'dev','enp0s3')
        run('ip','link','set','enp0s3','up')
        run(*prefix,'ip','addr','add','198.51.100.2/24','dev','wan40')
        run(*prefix,'ip','link','set','wan40','up')
        # As in the VM, wildcard UDP replies use the primary LAN address.
        run('ip','route','add','198.51.100.2/32','dev','enp0s3','src','192.0.2.10')
        run(*prefix,'ip','route','add','192.168.100.0/24','dev','wan40')
        for port in (27018,27031,27032,22,27445):
            udp=port==27018
            s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
            s.bind(('192.0.2.10' if port in (27031,27032) else '0.0.0.0',port))
            if not udp:s.listen()
            threading.Thread(target=serve,args=(s,udp),daemon=True).start()
        exact=sys.argv[1:]==['--402']
        public='49946' if exact or sys.argv[1:]==['--alternate'] else '27018'
        stop=None
        candidate=rules(True)
        if public=='49946':
            candidate=candidate.replace('udp dport 27018 dnat to 192.0.2.10',
                'udp dport 49946 dnat to 192.0.2.10:27018')
            assert candidate.count('udp dport 49946')==1
        if exact:
            from hashlib import sha256
            def pinned(name,digest):
                data=pathlib.Path(name).read_bytes()
                if sha256(data).hexdigest()!=digest:raise ValueError(name)
                return data
            before=pinned('before.txt','69012f4eb8a71f6d597c6524523b06155fbf95a5283c8411db0032692b392447')
            stage=pinned('stage.402.review','6f454c9caa085816f3b8dd80cd5432c428f5d43a62ef440534f997ec73d4a12d')
            trial=pinned('trial.402.review','6931350c4905e0c232103d0ffcf1e1dad392c178eecd040823272933a100a765')
            stop=pinned('stop.402.review','a63ef83edfe7ff15ba5c404daff65baf1d5d76f7d556b2709be9edb79b1b01a8')
            run('nft','-f','-',input=before)
            run('nft','-f','-',input=stage)
            run('nft','-f','-',input=b'add element inet fg402_gate trial { 49946 timeout 1s }\n')
            time.sleep(1.5)
            run(*prefix,sys.executable,'-IB','-c',"""import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.settimeout(.6)
s.sendto(b'LAB40',('192.168.100.200',49946))
try:s.recv(64)
except TimeoutError:print('D402 expiry OK')
else:raise AssertionError('expired gate')""")
            run('nft','-f','-',input=trial)
            candidate=candidate[candidate.index('table inet fg_lab04'):]
        run('nft','-c','-f','-',input=candidate.encode())
        run('nft','-f','-',input=candidate.encode())
        for mode in ('open','closed'):
            if mode=='closed':
                run('nft','-f','-',input=b'delete table inet fg_lab04\n'+rules(False)[rules(False).index('table inet fg_lab04'):].encode())
            run(*prefix,sys.executable,'-IB','-c',__import__('inspect').getsource(peer)+'\nimport sys\npeer()',mode,public)
        run('nft','-f','-',input=b'delete table inet fg_lab04\n'+rules(True)[rules(True).index('table inet fg_lab04'):].encode())
        close_test(prefix,public,stop)
        print('D40 NETNS OK',public)
    finally:
        child.terminate()
        child.wait(timeout=3)
if __name__=='__main__':main()
