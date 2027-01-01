//! Additional D11 check. Only Auth computes the two fingerprints from verified DER.
use std::io::{Read,Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use std::path::Path;
use ring::digest::{digest,SHA256};

fn fp(der:&[u8])->String {
    digest(&SHA256,der).as_ref().iter().map(|b|format!("{b:02x}")).collect()
}

pub struct Guard(String);
impl Guard {
    pub fn new(server:&[u8], client:&[u8])->Self {
        Self(format!("{} {}\n",fp(server),fp(client)))
    }
    pub fn require(&self)->crate::Result<()> {
        self.check(Path::new("/run/fg-panel/guard.sock"))
    }
    pub fn check(&self, path:&Path)->crate::Result<()> {
        // Connect asynchronously so a full listen backlog cannot stall Auth.
        // Cap outstanding requests across all sessions, including abandoned connects.
        use std::sync::{atomic::{AtomicUsize, Ordering},mpsc};
        static BUSY:AtomicUsize=AtomicUsize::new(0);
        const LIMIT:Duration=Duration::from_millis(350);
        let start=std::time::Instant::now();
        let (tx,rx)=mpsc::sync_channel(1);
        let path=path.to_owned();
        let wire=self.0.clone();
        BUSY.fetch_update(Ordering::Relaxed,Ordering::Relaxed,|n|(n<16).then_some(n+1))
            .map_err(|_|"Central busy")?;
        struct Pending;
        impl Drop for Pending {
            fn drop(&mut self){BUSY.fetch_sub(1,Ordering::Relaxed);}
        }
        let pending=Pending;
        std::thread::Builder::new().spawn(move||{
            let _pending=pending;
            let query=||->std::io::Result<bool>{
                let mut s=UnixStream::connect(path)?;
                let timeout=Some(LIMIT.saturating_sub(start.elapsed()));
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)?;
                s.write_all(wire.as_bytes())?;
                let mut reply=Vec::new();
                s.take(4).read_to_end(&mut reply)?;
                Ok(reply==b"OK\n")
            };
            let _=tx.send(query());
        })?;
        let answer=rx.recv_timeout(LIMIT.saturating_sub(start.elapsed()));
        if start.elapsed()>=LIMIT {return Err("Central deadline".into());}
        match answer {
            Ok(Ok(true))=>Ok(()),
            Ok(Ok(false))=>Err("Central denied".into()),
            Ok(Err(_))=>Err("Central transport".into()),
            Err(_)=>Err("Central unavailable".into()),
        }
    }
}

#[cfg(test)]
#[test]
#[ignore="D11 public certificate fixtures"]
fn d11_policy(){
    let read=|name:&str|crate::universal_trust::certificate(&std::fs::read(format!("fixtures/{name}.crt")).unwrap()).unwrap();
    let g=Guard::new(read("server").as_ref(),read("player").as_ref());
    let path=std::env::var_os("FG_TEST_SOCKET").unwrap();
    assert!(g.check(Path::new("absent.sock")).is_err());
    assert_eq!(g.check(Path::new(&path)).is_ok(),std::env::var("FG_TEST_EXPECT").unwrap()=="OK");
}

#[cfg(test)]
#[test]
fn d39b_guard_deadlines() {
    use std::os::unix::net::UnixListener;
    let g=Guard::new(b"synthetic server",b"synthetic player");
    let dir=std::env::current_dir().unwrap().join(format!("guard39b-{}",std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path=dir.join("mock.sock");
    for (delay,reply,allowed) in [(0,"OK\n",true),(260,"OK\n",true),(260,"NO\n",false),
            (0,"OK\nx",false),(0,"OK",false),(0,"",false),(430,"OK\n",false)]{
        let listener=UnixListener::bind(&path).unwrap();
        let worker=std::thread::spawn(move||{
            let (mut sock,_)=listener.accept().unwrap();
            let mut request=[0;130];
            sock.read_exact(&mut request).unwrap();
            std::thread::sleep(Duration::from_millis(delay));
            let _=sock.write_all(reply.as_bytes());
        });
        assert_eq!(g.check(&path).is_ok(),allowed,"delay {delay}, reply {reply:?}");
        worker.join().unwrap();
        std::fs::remove_file(&path).unwrap();
    }
    assert!(g.check(&path).is_err());
    std::fs::remove_dir(dir).unwrap();
}
