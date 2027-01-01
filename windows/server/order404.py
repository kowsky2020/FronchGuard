#!/usr/bin/python3 -IB
"""Restore the existing LAN source after NetworkManager brings up the DMZ first."""
import json, os, subprocess, sys
DEV='enp0s3'
LAN='192.0.2.10'
DMZ='192.168.100.200'
def run(*args):
    return subprocess.check_output(args,text=True,timeout=8).strip()
def need(ok):
    if not ok: raise RuntimeError('D404 address guard')
def current():
    a=json.loads(run('/usr/sbin/ip','-j','-4','address','show','dev',DEV))[0]['addr_info']
    need(len(a)==2 and {i['local'] for i in a if i['prefixlen']==24}=={DMZ,LAN})
    return {i['local'] for i in a if i.get('secondary')}
def order():
    current()
    net='192.168.100.0/24'
    # Prefer LAN replies without touching DHCP, addresses or the default route.
    routes=json.loads(run('/usr/sbin/ip','-j','route','show',net))
    existing=[r for r in routes if r.get('metric')==50]
    if existing:
        need(len(existing)==1 and existing[0].get('dev')==DEV and existing[0].get('prefsrc')==LAN and not existing[0].get('gateway'))
    else:
        run('/usr/sbin/ip','route','add',net,'dev',DEV,'scope','link','src',LAN,'metric','50')
    need('src '+LAN in run('/usr/sbin/ip','route','get','192.168.100.37'))
    print('D404 LAN ROUTE OK',flush=True)
if __name__=='__main__' and sys.argv[1:] in ([DEV,'up'],[DEV,'dhcp4-change']):
    if os.environ.get('CONNECTION_ID')=='netplan-enp0s3':
        need(run('/usr/bin/systemctl','is-active','fg-perimeter')=='active')
        guard=run('/usr/sbin/nft','list','table','inet','fg403_public')
        need('dnat ip to '+LAN+':27018' in guard and 'ip daddr '+DMZ in guard)
        order()
