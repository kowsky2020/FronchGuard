"""Reconcile the saved DMZ address on the lab VM without cycling the link."""
import json, os, re, subprocess as sp
from pathlib import Path
DEV='enp0s3'
LAN='192.0.2.10'
DMZ='192.168.100.200'
PROFILE='netplan-enp0s3'
def run(*args):
    return sp.check_output(args,timeout=25,text=True).strip()
def require(test,msg):
    if not test:raise SystemExit(msg)
def addresses():
    return json.loads(run('ip','-j','-4','address','show','dev',DEV))[0]['addr_info']
def primary():
    route=json.loads(run('ip','-j','route','get','203.0.113.11'))[0]
    return route['dev']==DEV and route.get('prefsrc')==LAN and route.get('gateway')=='192.168.100.1'
def check():
    require(primary(),'unexpected default source')
    require(run('systemctl','is-active','fg-perimeter','fronchguard-lab04').split()==['active','active'],'services')
    require(run('nmcli','-g','GENERAL.CONNECTION','dev','show',DEV)==PROFILE,'unexpected profile')
    require(run('netplan','get','ethernets.enp0s3.dhcp4')=='true','DHCP')
    require(run('netplan','get','ethernets.enp0s3.addresses').replace('"','')=='- '+DMZ+'/24','saved addresses')
    guard=run('nft','list','table','inet','fg403_public')
    print(guard,flush=True)
    lines=[re.sub(r'counter packets \d+ bytes \d+','counter',x.strip()) for x in guard.splitlines() if 'ip daddr' in x]
    prefix=f'iifname "{DEV}" ip daddr {DMZ} '
    require(lines==[prefix+x for x in [
        'udp dport 49946 counter accept','tcp dport { 27031, 27032 } counter accept','counter drop',
        'udp dport 49946 dnat ip to 192.0.2.10:27018',
        'tcp dport { 27031, 27032 } dnat ip to 192.0.2.10']],'unexpected guard')
    require('hook prerouting priority mangle;' in guard or 'hook prerouting priority -150;' in guard,'priority')
    per=run('nft','list','table','inet','fg_perimeter')
    require('policy drop;' in per and 'ct original proto-dst 49946 udp dport 27018' in per,'perimeter')
    require('27018' in run('nft','list','table','inet','fg_lab04'),'LAB04')
    run('nft','-c','-f','/etc/fronchguard/firewall/fg-perimeter.nft')
def main():
    require(os.geteuid()==0 and os.isatty(0),'operator only')
    check()
    path=Path('/run/NetworkManager/system-connections')/(PROFILE+'.nmconnection')
    def profile():return run('nmcli','-g','ipv4.addresses','connection','show',PROFILE)
    if profile()!=DMZ+'/24':
        require(not profile(),'other static addresses')
        run('netplan','generate')
        require(path.is_file() and not path.is_symlink(),'missing runtime profile')
        run('nmcli','connection','load',str(path))
        require(profile()==DMZ+'/24','reload failed')
    print('D404 PROFILE OK',flush=True)
    if not any(a['local']==DMZ for a in addresses()):
        run('arping','-D','-I',DEV,'-c','3','-w','5',DMZ)
        require(primary(),'route changed')
        run('ip','address','add',DMZ+'/24','dev',DEV,'noprefixroute')
        try:
            require(primary() and any(a['local']==DMZ and a.get('secondary') for a in addresses()),'not secondary')
        except BaseException:
            run('ip','address','del',DMZ+'/24','dev',DEV)
            raise
    require(primary(),'check source')
    print('D404 NETWORK OK')
if __name__=='__main__':main()
