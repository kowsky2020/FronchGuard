"""Bounded lab watcher. Run manually as the lab user with a D5 event floor."""
from pathlib import Path
import re,os,runpy,sqlite3,subprocess,sys,time

def main(floor):
    if os.getuid()!=1000 or floor<0:raise ValueError("lab only")
    os.umask(0o077)
    base=Path(__file__).resolve().parent
    probe=runpy.run_path(str(base/"observe39.py"))
    db=sqlite3.connect("file:/var/lib/fronchguard-d5/events.sqlite?mode=ro",uri=True)
    until=time.monotonic()+600
    seen=0
    while time.monotonic()<until and seen<2:
        row=db.execute("SELECT id,decision,windows,disk FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if not row or row[0]<=floor or row[1]!="Ready":
            time.sleep(3)
            continue
        floor=row[0]
        print("D39 Ready",floor,row[2],row[3],flush=True)
        seen+=1
        task=subprocess.Popen(["/bin/bash",str(base/"verify39b.sh"),"1"])
        snapshots=0
        conn=None
        stable=True
        for _ in range(10):
            try:
                data=probe["snapshot"]()
                rows=probe["read"](data)
                if len(rows)!=1:
                    stable=False
                    break
                slot,sample=next(iter(rows.items()))
                if conn is None:conn=(slot,sample["connection"])
                if conn!=(slot,sample["connection"]):
                    stable=False
                    break
                for pattern in [r'D39b slot=\d+ duck_ordered=\d+',r'grouped=\d+ gaps=\d+',r'rti_loaded_image=\w+ profile=\d+']:
                    match=re.search(pattern,data)
                    if match:print(floor,match.group(),flush=True)
                print("D39 sample",floor,slot,sample["connection"][0],sample["signals"],flush=True)
                snapshots+=1
            except (OSError,ValueError,subprocess.SubprocessError):
                stable=False
            time.sleep(6)
        status=task.wait(timeout=90)
        print("D39 series",floor,status,stable,snapshots,flush=True)
if __name__=="__main__":main(int(sys.argv[1]))
