"""One low frequency probe per vCPU for 45 seconds, lab only. Never set HLDS affinity."""
import os, time, multiprocessing as mp

def measure(cpu,stop,pipe):
    os.sched_setaffinity(0,{cpu})
    intervals=[]
    while time.monotonic_ns()<stop:
        start=time.monotonic_ns()
        time.sleep(.025)
        end=time.monotonic_ns()
        if end-start>45000000:
            intervals.append(((start+25000000)//1000,end//1000))
    pipe.send(intervals)
    pipe.close()

if __name__=="__main__":
    if os.getuid()==0:raise SystemExit("unprivileged only")
    cpus=sorted(os.sched_getaffinity(0))[:6]
    ctx=mp.get_context("spawn")
    stop=time.monotonic_ns()+45000000000
    samples=[]
    for cpu in cpus:
        r,w=ctx.Pipe(False)
        p=ctx.Process(target=measure,args=(cpu,stop,w))
        p.start()
        w.close()
        samples.append((r,p))
    groups=[r.recv() for r,p in samples]
    for r,p in samples:
        p.join()
        if p.exitcode:raise SystemExit("probe failed")
    print("vCPU peaks us",*[max((b-a for a,b in group),default=0) for group in groups])
    shared=[]
    for a,b in (row for group in groups for row in group):
        ends=[next((d for c,d in group if c<=a<d),a) for group in groups]
        if min(ends)>a:shared.append((min(ends)-a,a,min(ends)))
    print("shared lower bound us, start, end",max(shared,default=(0,0,0)))
