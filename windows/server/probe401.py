"""Receive-only D40.1 check. BPF matches the test text, never exports packet data."""
import os
import re
import secrets
import subprocess
import sys

def selector(token, local):
    if not re.fullmatch('FG40[A-F0-9]{12}',token): raise ValueError('token')
    source='src host 192.168.100.37' if local else 'not src net 192.168.100.0/24'
    payload=' and '.join('udp[%d:4] = 0x%s'%(8+i,token[i:i+4].encode().hex())
                         for i in range(0,len(token),4))
    return f'ip and dst host 192.168.100.200 and {source} and udp dst port 27018 and {payload}'

def observe(token):
    processes=[]
    try:
        for local in (True,False):
            p=subprocess.Popen(['/usr/bin/timeout','600','/usr/bin/tcpdump','-p','-i','enp0s3',
                                '-nn','-s','80','-c','1',selector(token,local)],
                                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            processes.append(p)
            messages = []
            listening = False
            for line in iter(p.stderr.readline, ''):
                messages.append(line.rstrip())
                if 'listening on enp0s3' in line:
                    listening = True
                    break
            if not listening:
                raise RuntimeError(
                    'tcpdump listener failed: ' + ' | '.join(messages)
                )
        print('D401 LISTENING',token,flush=True)
        for mode,p in zip(('LAN','WAN'),processes):
            print(mode,'MATCH' if p.wait()==0 else 'UNCONFIRMED',flush=True)
    finally:
        for p in processes:
            if p.poll() is None:p.terminate()
            p.wait(timeout=10)

def test():
    token='FG40'+secrets.token_hex(6).upper()
    for local in (True,False):
        text=selector(token,local)
        subprocess.run(['/usr/bin/tcpdump','-y','EN10MB','-ddd',text],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if ('not src net' in text)==local:raise AssertionError
    print('D401 filters OK',token)

if __name__=='__main__':
    if sys.argv[1:]==['test']:test()
    elif os.geteuid()==0 and len(sys.argv)==2:
        os.environ['LC_ALL']='C'
        observe(sys.argv[1])
    else:raise SystemExit('test or operator token')
