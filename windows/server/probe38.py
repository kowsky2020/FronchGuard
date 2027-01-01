"""Bounded timing probe, same CLOCK_MONOTONIC as HLDS. Export only numeric summaries."""
from collections import deque
from pathlib import Path
import os,re,subprocess,sys,tempfile,time

def clock():
    return time.monotonic_ns()//1000

def overlap(a,b,c,d):
    return max(0,min(b,d)-max(a,c))

def snapshot():
    cmd=["screen","-S","fg-d3-lab","-p","0","-X"]
    with tempfile.TemporaryDirectory(dir='/dev/shm') as d:
        f=Path(d)/'window'
        def action(*args):
            subprocess.run(cmd+list(args),timeout=3,check=True,stdout=subprocess.DEVNULL)
        action("stuff","fg_mm_status\n")
        time.sleep(.5)
        action("hardcopy","-h",str(f))
        data=f.read_text(errors="ignore").split("Native Auth link:")[-1].replace("\n","")
    m=re.search(r"D36_frames=(\d+) span_us=(\d+) peak_us=(\d+) gt10ms=(\d+) gt20ms=(\d+) end_us=(\d+)\s+D37_peak_end_us=(\d+)",data)
    tick=re.search(r"D38_ticks=(\d+) latest_ns=(\d+) peak_ns=(\d+) clock_errors=(\d+)",data)
    if not m or not tick:return None
    players=re.findall(r"slot=\d+ D32_hidden=",data)
    return tuple(map(int,m.groups()))+(len(players),)+tuple(map(int,tick.groups()))

def fresh(end,last):
    return end>last

def run(seconds):
    from threading import Thread,Event,Lock
    stop=Event()
    intervals=deque(maxlen=4096)
    lock=Lock()
    def probe():
        begin=clock()
        while not stop.wait(.01):
            end=clock()
            with lock:intervals.append((begin,end))
            begin=end
    t=Thread(target=probe,daemon=True)
    t.start()
    start=clock()
    last=-1
    try:
        while clock()-start<seconds*1000000:
            s=snapshot()
            if s:
                frames,span,peak,gt10,gt20,end,at,players,*ticks=s
                if fresh(end,last) and end-span>=start and end-span<=at-peak<=at<=end:
                    last=end
                    with lock:rows=list(intervals)
                    common=max((overlap(at-peak,at,a+10000,b) for a,b in rows),default=0)
                    print("D38_TIMING",end,players,frames,span,gt10,gt20,peak,at,common,*ticks,flush=True)
            time.sleep(6)
    finally:
        stop.set()
        t.join(1)

if __name__=="__main__":
    os.umask(0o077)
    if sys.argv[1:]==["test"]:
        assert fresh(11,10) and not fresh(10,10) and not fresh(9,10)
        assert overlap(1,10,3,7)==4 and overlap(3,7,1,10)==4
        assert overlap(0,10,10,20)==0 and overlap(5,15,10,20)==5
        print("D38 timing tests OK")
    else:
        n=int(sys.argv[1])
        if not 25<=n<=900:raise SystemExit("25-900 seconds")
        run(n)
