"""Unprivileged submission of an already signed laboratory release."""
import os, runpy, sys, tempfile, time
from pathlib import Path

def submit(d, source, sequence):
    package=d['bounded'](source)
    old=d['digest'](d['bounded'](d['MODULE']))
    seq,_,new,_=d['parse'](package,sequence-1,old,int(time.time()))
    inbox=d['INBOX']
    with tempfile.NamedTemporaryFile(dir=inbox.parent) as tmp:
        tmp.write(package)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name,inbox)
    d['sync_dir'](inbox.parent)
    print("D38 QUEUED",seq,new)

if __name__=="__main__":
    if os.geteuid()!=1000 or len(sys.argv)!=3:
        raise SystemExit("Run as fronch: python3 -IB queue38.py SIGNED_PACKAGE NEXT_SEQUENCE")
    submit(runpy.run_path('/usr/local/lib/fg-deploy38/deploy38.py'),Path(sys.argv[1]),int(sys.argv[2]))
