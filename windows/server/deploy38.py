"""D38. Root entry point has no arguments. All player-owned filesystem I/O is unprivileged."""
from pathlib import Path
import fcntl, hashlib, os, re, stat, subprocess, sys, tempfile, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

KEY=bytes.fromhex("74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c")
BASE=Path("/var/lib/fg-deploy38")
INBOX=BASE/"inbox"/"release.fg"
STATE=BASE/"state"
PENDING=BASE/"pending"
SAVE=BASE/"rollback"
LAB=Path("/home/fronchguard-example/account-11")
MODULE=LAB/"cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so"
MANIFEST=Path("/usr/local/lib/fronchguard-d6/lan.sha256")
CONFIG=Path("/etc/fronchguard-lab04/config.json")
PIN=Path("/usr/local/lib/fg-deploy38/deploy38.py")
D6="fronchguard-d6.service"
GUARD="fronchguard-lab04.service"
LIMIT=32*1024*1024
ENV={"PATH":"/usr/bin:/usr/sbin","HOME":"/home/fronchguard-example","LANG":"C","TERM":"xterm"}
def require(ok,reason):
    if not ok:raise ValueError(reason)
def digest(b):
    return hashlib.sha256(b).hexdigest()
def atomic(path,data,mode=0o600):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
        os.replace(tmp,path)
        sync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)
def sync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def bounded(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=LIMIT+512,"file")
        b=f.read(LIMIT+513)
        require(len(b)==st.st_size,"changed")
        return b
def elf(data):
    require(52<=len(data)<=LIMIT and data[:7]==b"\x7fELF\x01\x01\x01" and
            data[16:20]==b"\x03\x00\x03\x00","ELF i386")
def parse(package,sequence,old,now):
    require(64<len(package)<=LIMIT+512,"size")
    sig=package[:64]
    header,sep,data=package[64:].partition(b"\n")
    require(sep and len(header)<=320,"header")
    m=re.fullmatch(rb"FG-METAMOD-38 fg-beta-lan i386 ([1-9][0-9]{0,8}) ([0-9]{10}) ([0-9a-f]{64}) ([0-9a-f]{64}) ([1-9][0-9]{0,7})",header)
    require(m,"format")
    Ed25519PublicKey.from_public_bytes(KEY).verify(sig,header+sep)
    seq,exp,before,after,size=m.groups()
    require(int(seq)==sequence+1 and before.decode()==old and before!=after,"chain")
    require(now<int(exp)<=now+7*86400,"expiry")
    require(len(data)==int(size) and digest(data)==after.decode(),"payload")
    elf(data)
    return int(seq),int(exp),after.decode(),data

def status():
    token="FG38"+os.urandom(8).hex()
    cmd=["/usr/bin/screen","-S","fg-d3-lab","-p","0","-X"]
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        file=Path(d)/"status"
        def action(*args):
            subprocess.run(cmd+list(args),check=True,timeout=4,stdout=subprocess.DEVNULL)
        action("stuff","echo "+token+"\nstatus\n")
        time.sleep(1)
        action("hardcopy","-h",str(file))
        text=file.read_text(errors="replace")
        require(token in text,"status")
        rows=re.findall(r"(?m)^players\s*:\s*(\d+) active",text.rsplit(token,1)[1])
        require(rows and int(rows[-1])==0,"busy or unknown")

def worker(op):
    require(os.getuid()==1000 and os.getgid()==1000,"user")
    if op=="get":
        try:package=bounded(INBOX)
        except FileNotFoundError:return
        sys.stdout.buffer.write(package)
    elif op=="current":sys.stdout.buffer.write(bounded(MODULE))
    elif op=="swap":
        data=sys.stdin.buffer.read(LIMIT+1)
        elf(data)
        atomic(MODULE,data,0o755)
    elif op=="loaded":
        pid=int(sys.stdin.buffer.read(16))
        ino=MODULE.stat().st_ino
        rows=Path(f"/proc/{pid}/maps").read_text().splitlines()
        require(any(line.split()[4:]==[str(ino),str(MODULE)] for line in rows),"mapping")
    elif op=="status":status()
    elif op=="ack":
        if digest(bounded(INBOX))==sys.stdin.buffer.read(65).decode():INBOX.unlink()
    else:raise ValueError("operation")

def run(*cmd,user=False,data=None,timeout=25,cwd="/",codes=(0,)):
    label=Path(cmd[0]).name
    if user:
        if cwd==LAB:
            cmd=("/usr/bin/env","-C",str(LAB),*cmd)
            cwd="/"
        cmd=("/usr/bin/systemd-run","--quiet","--wait","--pipe","--collect",
             "--uid=fronch","--gid=fronch","--property=NoNewPrivileges=yes",
             "--property=RuntimeMaxSec=20","--property=UMask=0077",
             "--",*cmd)
    p=subprocess.run(cmd,env=ENV,cwd=cwd,timeout=timeout,input=data or b"",
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    require(p.returncode in codes,"process "+label+" code "+str(p.returncode))
    return p.stdout
def game(op,data=None):
    try:return run("/usr/bin/python3","-IB",PIN,op,user=True,data=data)
    except Exception as e:raise ValueError("game "+op+" "+(str(e) if type(e)==ValueError else type(e).__name__)) from e
def ctl(action,unit):
    require(unit in (D6,GUARD,"fg-panel.service","fronchguard-d5.service"),"unit")
    return run("/usr/bin/systemctl",action,unit,timeout=70)
def pids():
    return run("/usr/bin/pgrep","-x","hlds_linux",codes=(0,1)).split()
def empty():
    game("status")
    require(not run("/usr/bin/ss","-Hnt","state","established","( sport = :27031 )").strip(),"mTLS busy")
    require(not run("/usr/bin/pgrep","-f","^python3 -IB central_resume16.py",codes=(0,1)),"temporary login")
def root_data(path):
    st=path.lstat()
    require(st.st_uid==0 and not st.st_mode&0o022,"ownership")
    return bounded(path)
def health(expected):
    for u in (D6,GUARD,"fg-panel.service","fronchguard-d5.service"):ctl("is-active",u)
    ids=pids()
    require(len(ids)==1,"HLDS")
    game("loaded",ids[0])
    require(b"0.0.0.0:27018" in run("/usr/bin/ss","-Hlun","sport = :27018"),"UDP")
    require(b"192.0.2.10:27031" in run("/usr/bin/ss","-Hltn","sport = :27031"),"TCP")
    require(digest(game("current"))==expected,"installed")
    run("/usr/bin/sha256sum","-c",MANIFEST,cwd=LAB,user=True)
    run("/usr/bin/python3","-IB","/usr/local/lib/fronchguard-d6/lab04_preflight.py",LAB,user=True)

def pins(old,new,manifest,config):
    a,b=old.encode(),new.encode()
    line=a+b"  cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so"
    require(manifest.count(a)==config.count(a)==1 and line in manifest.splitlines(),"pin mismatch")
    require(b'"module_sha256":"'+a+b'"' in config.replace(b" ",b""),"LAB04 pin")
    return manifest.replace(a,b),config.replace(a,b)
def swap(data,manifest,config):
    game("swap",data)
    require(digest(game("current"))==digest(data),"swap")
    atomic(MANIFEST,manifest,0o644)
    atomic(CONFIG,config,0o644)
    ctl("restart",GUARD)
    for _ in range(40):
        if Path("/run/fronchguard-lab04/health.sock").is_socket():break
        time.sleep(.5)
    else:raise ValueError("guard socket")
    ctl("start",D6)
    time.sleep(12)
    health(digest(data))
def clear():
    PENDING.unlink()
    sync_dir(BASE)
def restore():
    old,seq,tag=root_data(PENDING).decode().split()
    if root_data(STATE).split()[0]==seq.encode():
        clear()
        return
    prior=root_data(SAVE/"prior.so")
    require(digest(prior)==old and root_data(STATE).split()[1]==old.encode(),"saved state")
    if pids():
        empty()
    ctl("stop",D6)
    require(not pids(),"busy rollback")
    swap(prior,root_data(SAVE/"lan.sha256"),root_data(SAVE/"config.json"))
    atomic(BASE/"rejected",tag.encode())
    clear()
    print("D38 RESTORED",old)
def apply(package):
    tag=digest(package)
    if (BASE/"rejected").exists() and root_data(BASE/"rejected")==tag.encode():
        return
    sequence,old=root_data(STATE).decode().split()
    seq,expiry,new,data=parse(package,int(sequence),old,int(time.time()))
    manifest,config=root_data(MANIFEST),root_data(CONFIG)
    updated=pins(old,new,manifest,config)
    health(old)
    empty()
    prior=game("current")
    require(digest(prior)==old,"predecessor")
    atomic(SAVE/"prior.so",prior)
    atomic(SAVE/"config.json",config)
    atomic(SAVE/"lan.sha256",manifest)
    empty()
    require(time.time()<expiry and root_data(MANIFEST)==manifest and root_data(CONFIG)==config,"changed")
    atomic(PENDING,f"{old} {seq} {tag}\n".encode())
    try:
        ctl("stop",D6)
        require(not pids(),"HLDS still running")
        swap(data,*updated)
        atomic(STATE,f"{seq} {new}\n".encode())
    except Exception:
        restore()
        raise
    clear()
    print("D38 DEPLOYED",seq,new,flush=True)
    game("ack",tag.encode())
def main():
    os.umask(0o077)
    if os.geteuid()!=0:
        require(len(sys.argv)==2,"usage")
        worker(sys.argv[1])
        return
    require(len(sys.argv)==1 and Path(__file__)==PIN,"fixed entry")
    with (BASE/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if PENDING.exists():restore()
        elif (package:=game("get")):apply(package)
if __name__=="__main__":
    try:main()
    except Exception as exc:
        import traceback
        line=traceback.extract_tb(exc.__traceback__)[-1].lineno
        print("D38 STOP",type(exc).__name__,line,getattr(exc,"errno",None),
              str(exc)[:64] if type(exc)==ValueError else "",flush=True)
        sys.exit(1)
