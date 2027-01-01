"""Manual lab snapshot. Emit only whitelisted numeric and diagnostic fields."""
import re,subprocess,tempfile,time,os,sys
from pathlib import Path

def snapshot():
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        f=Path(tmp)/'status'
        token='Obs39'+os.urandom(8).hex()
        def screen(*args):
            subprocess.run(['screen','-S','fg-d3-lab','-p','0','-X',*args],check=True,timeout=4,stdout=subprocess.DEVNULL)
        screen('stuff','echo '+token+'\nfg_mm_status\necho '+token+'Z\n')
        time.sleep(1)
        screen('hardcopy','-h',str(f))
        text=f.read_text(errors='replace').replace('\n','')
        sections=text.split(token)
        if len(sections)<3:raise ValueError('incomplete snapshot')
        hits=[s for s in sections if 'Native Auth link:' in s]
        if not hits or 'Z' not in sections[-1]:raise ValueError('unconfirmed snapshot')
        return hits[-1]
def read(data):
    rows={}
    for key,expr in [
        ('connection',r'D37 slot=(\d+) conn=(\d+) '),
        ('pack',r'slot=(\d+) D35_omit=(\d+) include=(\d+) unknown=(\d+) overrides=(\d+) '),
        ('signals',r'D39 slot=(\d+) (snap=[A-Z0-9_:/]+ brief=[A-Z0-9_:/]+ comp=[A-Z0-9_:/]+ jump=[A-Z0-9_:/]+ duck=[A-Z0-9_:/]+) observation_only')]:
        for slot,*values in re.findall(expr,data):
            row=rows.setdefault(slot,{})
            if key in row:raise ValueError('duplicate slot')
            row[key]=values[0] if key=='signals' else tuple(map(int,values))
    if any(len(row)!=3 for row in rows.values()):raise ValueError('missing fields')
    return rows
def delta(a,b):
    if len(a)!=2 or a.keys()!=b.keys():raise ValueError('two observed slots required')
    result={}
    for slot,x in a.items():
        if x['connection']!=b[slot]['connection']:raise ValueError('connection changed')
        counts=tuple(j-i for i,j in zip(x['pack'],b[slot]['pack']))
        if min(counts)<0 or not sum(counts[:2]):raise ValueError('counter reset or no coverage')
        result[slot]=counts
    return result
if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['test']:
        a={i:dict(connection=(i,),pack=(0,0,0,0)) for i in [1,2]}
        b={i:dict(connection=(i,),pack=(20,15,0,1)) for i in [1,2]}
        assert delta(a,b)[1]==(20,15,0,1)
        for case in [a,{1:b[1]},dict(b,**{'3':b[1]}),{1:b[1],2:dict(b[2],connection=(3,))}]:
            try:delta(a,case)
            except ValueError:continue
            raise AssertionError()
        print('pair controls OK')
    elif sys.argv[1:]==['pair']:
        a=read(snapshot())
        time.sleep(15)
        print('omitted included unknown overrides',delta(a,read(snapshot())))
    elif not sys.argv[1:]:print(read(snapshot()))
    else:raise SystemExit('test | pair | no arguments')
