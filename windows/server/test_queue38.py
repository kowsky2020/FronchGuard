"""Test signed queue submission in a temporary directory with a simulated predecessor."""
import runpy,sys,tempfile
from pathlib import Path
from cryptography.exceptions import InvalidSignature
src=Path(__file__).resolve().parent
submit=runpy.run_path(str(src/"queue38.py"))["submit"]
d=runpy.run_path(str(src/"deploy38.py"))
signed=Path(sys.argv[1])
with tempfile.TemporaryDirectory() as tmp:
    dst=Path(tmp)/"release.fg"
    d["MODULE"]=Path(tmp)/"prior"
    d["MODULE"].write_bytes(b"mock")
    d["INBOX"]=dst
    d["digest"]=lambda data:"33b400bf9610dffd96846a6c9295c41e30c631113d6e8274a926574bda9be932"
    bad=Path(tmp)/"bad"
    bad.write_bytes(bytes(64)+signed.read_bytes()[64:])
    for path,seq,err in [(bad,38,InvalidSignature),(signed,39,ValueError)]:
        try:submit(d,path,seq)
        except err:pass
        else:raise AssertionError()
        assert not dst.exists()
    submit(d,signed,38)
    assert d["bounded"](dst)==signed.read_bytes()
    ino=dst.stat().st_ino
    try:submit(d,signed,38)
    except FileExistsError:pass
    else:raise AssertionError()
    assert dst.stat().st_ino==ino and d["bounded"](dst)==signed.read_bytes()
    print("D38 TEMP QUEUE OK")
