"""Run from a pinned root-owned temporary directory with order404.py."""
import os, subprocess as sp, sys, runpy
from pathlib import Path
script=Path(__file__).resolve().with_name('order404.py')
target=Path('/etc/NetworkManager/dispatcher.d/90-fg404-lan')
def run(*cmd):
    sp.run(cmd,check=True,timeout=30)
if sys.argv[1:]==['test']:
    if os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'): raise RuntimeError()
    run('ip','link','add','enp0s3','type','dummy')
    run('ip','link','set','enp0s3','up')
    for ip in ['192.168.100.200/24','192.0.2.10/24']:
        run('ip','addr','add',ip,'dev','enp0s3','noprefixroute')
    order=runpy.run_path(str(script))['order']
    order()
    order()
    print('D404 ISOLATED OK',flush=True)
elif sys.argv[1:]==['apply']:
    if target.exists() or target.is_symlink(): raise FileExistsError()
    run('unshare','--net','python3','-IB',__file__,'test')
    os.environ['CONNECTION_ID']='netplan-enp0s3'
    if sp.check_output(['nmcli','-g','GENERAL.CONNECTION','dev','show','enp0s3']).strip()!=b'netplan-enp0s3':
        raise RuntimeError('unexpected profile')
    run(script,'enp0s3','up')
    run(script,'enp0s3','dhcp4-change')
    run('ip','route','get','192.168.100.37')
    run('install','-o','root','-g','root','-m','0755',script,target)
    print('D404 ORDER OK')
