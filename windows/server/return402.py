"""One-shot test on the secondary IP. No access to game, auth or trust."""
import hashlib, re, secrets, socket, subprocess as sp, time, sys, os

NFT='/usr/sbin/nft'
TABLE='inet fg_perimeter'
IP='192.168.100.200'
BASE='9956bbad82939ecbb33743b0c3974927c6cff47d79c873f823265b17d22b206e'

def nft(*args, data=None):
    return sp.check_output([NFT,*args],input=data,text=True,timeout=6)

def baseline():
    raw=nft('list','table','inet','fg_perimeter')
    clean=re.sub('counter packets [0-9]+ bytes [0-9]+','counter',raw)
    if hashlib.sha256(clean.encode()).hexdigest()!=BASE:
        raise RuntimeError('perimeter mismatch')
    if 'fg40_nat' in nft('list','tables'):raise RuntimeError('unexpected translation')

def test():
    if not sys.flags.isolated or os.geteuid():raise RuntimeError('operator only')
    baseline()
    token=secrets.token_hex(8).upper()
    tag='fg402_'+token
    batch=f'''add set {TABLE} {tag} {{ type inet_service; flags timeout; timeout 300s; }}
add element {TABLE} {tag} {{ 49946 timeout 300s }}
insert rule {TABLE} inbound iifname "enp0s3" ip daddr {IP} ip saddr != 192.168.100.0/24 udp dport @{tag} udp length 24 @th,64,128 0x{token.encode().hex()} limit rate 2/second counter accept comment "{tag}"
'''
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((IP,49946))
        nft('-c','-f','-',data=batch)
        try:
            nft('-f','-',data=batch)
            deadline=time.monotonic()+285
            print('D402 READY',token,flush=True)
            while time.monotonic()<deadline:
                s.settimeout(max(.01,deadline-time.monotonic()))
                try:data,peer=s.recvfrom(17)
                except TimeoutError:break
                if data==token.encode():
                    s.sendto(b'FG402-OK\n',peer)
                    print('D402 REPLIED',flush=True)
                    break
        finally:
            rules=nft('-a','list','chain','inet','fg_perimeter','inbound')
            handles=re.findall('comment "'+tag+r'"\s+# handle (\d+)',rules)
            if len(handles)==1:
                nft('-f','-',data=f'delete rule {TABLE} inbound handle {handles[0]}\ndelete set {TABLE} {tag}\n')
            baseline()
            print('D402 RESTORED',flush=True)

if __name__=='__main__':test()
