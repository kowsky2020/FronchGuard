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
                let timeout=Some(Duration::from_millis(200));
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)?;
                s.write_all(wire.as_bytes())?;
                let mut reply=Vec::new();
                s.take(4).read_to_end(&mut reply)?;
                Ok(reply==b"OK\n")
            };
            let _=tx.send(query().unwrap_or(false));
        })?;
        if rx.recv_timeout(Duration::from_millis(350))? {Ok(())} else {Err("Central denied".into())}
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
