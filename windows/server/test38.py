"""VM-only tests. No CA, live writes, private keys or systemctl."""
import runpy,sys,tempfile,os,time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
src=Path(__file__).resolve().parent
d=runpy.run_path(str(src/"deploy38.py"))["apply"].__globals__
digest=d["digest"]
real=d["parse"]
now=int(time.time())
def fail(f,*a):
    try:f(*a)
    except (ValueError,OSError,InvalidSignature):return
    raise AssertionError("accepted invalid operation")
def dummy(v):
    return b"\x7fELF\x01\x01\x01"+bytes(9)+b"\x03\x00\x03\x00"+bytes(32)+v
prior=dummy(b"prior")
data=dummy(b"new")
old=digest(prior)
header=f"FG-METAMOD-38 fg-beta-lan i386 38 {now+3600} {old} {digest(data)} {len(data)}\n".encode()
package=bytes(64)+header+data
fail(real,package,37,old,now)
if len(sys.argv)==2:
    signed=Path(sys.argv[1]).read_bytes()
    start="33b400bf9610dffd96846a6c9295c41e30c631113d6e8274a926574bda9be932"
    seq,exp,new,image=real(signed,37,start,now)
    assert new=="5dadeeb59e9f849f83c38cc4d7d0ed4e529b21c256c2df551427c9811c84370b"
    for i in [0,63,64,74,len(signed)-1]:
        altered=bytearray(signed)
        altered[i]^=1
        fail(real,bytes(altered),37,start,now)
    fail(real,signed,38,start,now)
    fail(real,signed,37,start,exp)
    fail(real,signed,37,"0"*64,now)
    print("D38 PUBLIC SIGNATURE TESTS OK")
    sys.exit(0)

class Fixture:
    @classmethod
    def from_public_bytes(cls,key):return cls()
    def verify(self,sig,h):
        if sig!=bytes(64) or h!=header:raise InvalidSignature()
d["Ed25519PublicKey"]=Fixture
assert real(package,37,old,now)[2]==digest(data)
for bad in [package[:-1],package+b"x",package.replace(b"i386",b"amd6"),package.replace(b"fg-beta-lan",b"other"),b""]:
    fail(real,bad,37,old,now)
for args in [(38,old,now),(37,old,now+3600),(37,"b"*64,now),(37,old,now-700000)]:
    fail(real,package,*args)
fail(d["elf"],bytes(100))
with tempfile.TemporaryDirectory() as folder:
    base=Path(folder)
    for key in ["BASE","STATE","SAVE","CONFIG","MANIFEST","PENDING"]:
        d[key]=base if key=="BASE" else base/key
    d["SAVE"].mkdir()
    link=base/"link"
    link.symlink_to(d["CONFIG"])
    fail(d["bounded"],link)
    link.unlink()
    os.mkfifo(link)
    fail(d["bounded"],link)
    manifest=(old+"  cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so\n").encode()
    config=('{"module_sha256":"'+old+'"}').encode()
    fail(d["pins"],old,digest(data),manifest*2,config)
    fail(d["pins"],old,digest(data),manifest,b"{}")
    d["root_data"]=d["bounded"]
    def empty():
        global checks
        checks+=1
        if checks==busy:raise ValueError("busy")
    def swap(buf,m,c):
        global loaded
        loaded=buf
        d["atomic"](d["MANIFEST"],m)
        d["atomic"](d["CONFIG"],c)
        if buf==data and crash:raise ValueError("start failed")
    d.update(empty=empty,health=lambda h:None,pids=lambda:[],swap=swap,
             ctl=lambda *a:stops.append(a),game=lambda op,*a:loaded if op=="current" else None)
    for busy,crash in [(1,False),(2,False),(0,True),(0,False)]:
        stops=[]
        checks=0
        loaded=prior
        (base/"rejected").unlink(missing_ok=True)
        d["STATE"].write_text("37 "+old+"\n")
        d["CONFIG"].write_bytes(config)
        d["MANIFEST"].write_bytes(manifest)
        if busy or crash:
            fail(d["apply"],package)
            assert loaded==prior and d["MANIFEST"].read_bytes()==manifest
            assert d["CONFIG"].read_bytes()==config and not d["PENDING"].exists()
            if busy:assert not stops
            if crash:
                n=len(stops)
                d["apply"](package)
                assert len(stops)==n
        else:
            d["apply"](package)
            assert loaded==data and d["STATE"].read_text().split()==["38",digest(data)]
            fail(d["apply"],package)
            d["PENDING"].write_text(old+" 38 "+digest(package))
            d["restore"]()
            assert loaded==data and not d["PENDING"].exists()
            d["STATE"].write_text("37 "+old)
            d["PENDING"].write_text(old+" 38 "+digest(package))
            d["restore"]()
            assert loaded==prior and not d["PENDING"].exists()
print("D38 ISOLATED TESTS OK")
