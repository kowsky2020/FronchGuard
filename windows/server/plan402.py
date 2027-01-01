"""Offline D40.2 review batches only. No live nftables commands."""
from pathlib import Path
import runpy
import hashlib

def once(text, old, new):
    if text.count(old)!=1:raise ValueError('unexpected D40 input')
    return text.replace(old,new)

def render(snapshot):
    enable,rollback=runpy.run_path(str(Path(__file__).with_name('plan40.py')))['render'](snapshot)
    enable=once(enable,'udp dport 27018 dnat to 192.0.2.10',
                'udp dport 49946 dnat to 192.0.2.10:27018')
    enable=once(enable,'ct status dnat udp dport 27018',
                'ct status dnat ct original proto-dst 49946 udp dport 27018')
    # The original destination is visible before conntrack applies cached DNAT.
    # Keep this barrier after rollback until the translated flows have expired.
    gate='''create table inet fg402_gate
table inet fg402_gate {
 set trial { type inet_service; flags timeout; timeout 180s; }
 chain guard {
  type filter hook prerouting priority -150; policy accept;
  iifname "enp0s3" ip daddr 192.168.100.200 udp dport 49946 udp dport @trial accept
  iifname "enp0s3" ip daddr 192.168.100.200 tcp dport { 27031, 27032 } tcp dport @trial accept
  iifname "enp0s3" ip daddr 192.168.100.200 counter drop
 }
}
'''
    arm='add element inet fg402_gate trial { 49946, 27031, 27032 }\n'
    return gate+enable,arm,'flush set inet fg402_gate trial\n'+rollback

if __name__=='__main__':
    a=render(Path('before.txt').read_text())
    if a!=render(Path('after.txt').read_text()):raise ValueError('drift')
    for label,data in zip(('stage','trial','stop'),a):
        path=Path(label+'.402.review')
        if path.exists():
            if path.read_bytes()!=data.encode():raise ValueError('drift')
        else:
            with path.open('xb') as f:f.write(data.encode())
        print(label,hashlib.sha256(data.encode()).hexdigest())
