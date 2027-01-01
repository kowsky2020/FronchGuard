"""Read-only paired wall-clock sampler. Aggregate numeric diagnostics only."""
import os,time,sys
from pathlib import Path

def sample(duration,pid=None):
    target=Path('/proc')/pid/'schedstat' if pid else None
    def stats():
        return tuple(map(int,target.read_text().split()[:2])) if target else (0,0)
    end=time.monotonic()+duration
    rows=[]
    peak=0
    before=stats()
    start=time.monotonic_ns()
    while time.monotonic()<end:
        time.sleep(.01)
        after=stats()
        stop=time.monotonic_ns()
        dt=(stop-start)//1000
        peak=max(peak,dt)
        if dt>=30000:
            rows.append((dt,time.time_ns()//1000,stop//1000,(after[0]-before[0])//1000,(after[1]-before[1])//1000))
        before,start=after,stop
    print("peak_us",peak,"over30ms",len(rows),"top_us_utc_mono_cpu_wait",sorted(rows,reverse=True)[:4])
if __name__=="__main__":
    if len(sys.argv)==1:sample(90)
    elif len(sys.argv)==2 and sys.argv[1].isdigit() and (Path('/proc')/sys.argv[1]/'comm').read_text().strip()=='hlds_linux':
        sample(90,sys.argv[1])
    else:raise SystemExit("expected HLDS pid on Linux or no args on host")
