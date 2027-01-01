"""D39b. Keep the Guard hard deadline and require an explicit reply on each call."""
from pathlib import Path
from hashlib import sha256
from shutil import copyfile
import sys

base = Path(sys.argv[1]).resolve(strict=True)
for name in ['Cargo.lock','Cargo.toml','auth/Cargo.toml','protocol/Cargo.toml']:
    p=Path(name)
    p.parent.mkdir(parents=True,exist_ok=True)
    copyfile(base/p,p)
for crate in ['protocol','auth']:
    for file in (base/crate/'src').rglob('*.rs'):
        p=file.relative_to(base)
        p.parent.mkdir(parents=True,exist_ok=True)
        copyfile(file,p)
guard=Path('auth/src/central_guard.rs')
if sha256(guard.read_bytes()).hexdigest()!='a1073d680f0f075daf2d7cf7b06f8221fa2687d2c3592bd80423d97e26fb29c0':
    raise ValueError('Guard source mismatch')
s=guard.read_text()
def edit(a,b):
    global s
    if s.count(a)!=1: raise ValueError(a)
    s=s.replace(a,b)
edit('let (tx,rx)', '''const LIMIT:Duration=Duration::from_millis(350);
        let start=std::time::Instant::now();
        let (tx,rx)''')
edit('let timeout=Some(Duration::from_millis(200));','let timeout=Some(LIMIT.saturating_sub(start.elapsed()));')
edit('let _=tx.send(query().unwrap_or(false));','let _=tx.send(query());')
edit('if rx.recv_timeout(Duration::from_millis(350))? {Ok(())} else {Err("Central denied".into())}', '''let answer=rx.recv_timeout(LIMIT.saturating_sub(start.elapsed()));
        if start.elapsed()>=LIMIT {return Err("Central deadline".into());}
        match answer {
            Ok(Ok(true))=>Ok(()),
            Ok(Ok(false))=>Err("Central denied".into()),
            Ok(Err(_))=>Err("Central transport".into()),
            Err(_)=>Err("Central unavailable".into()),
        }''')
guard.write_text(s+'\n'+Path(__file__).with_name('test_guard39b.rs').read_text())
