//! LAB signed server trust consumer. The signed envelope is authoritative for
//! freshness and monotonicity; rustls checks issuer CRL signatures on peer use.
//! Independent X.509 metadata/signature validation before persistence is pending.
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Write}, net::{IpAddr, SocketAddr},
    path::{Path, PathBuf}, sync::{Arc, RwLock, atomic::{AtomicBool, Ordering}},
    thread::{self, JoinHandle}, time::{Duration, SystemTime, UNIX_EPOCH}};
use crate::{universal_trust as u, bundle_core::{Bundle, Decision, Role, MAX_BUNDLE}, native_fetch::{self,Object}};
use rustls::{ClientConfig, client::WebPkiServerVerifier, pki_types::{CertificateDer, UnixTime}};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn invalid(s: &'static str)->io::Error { io::Error::new(io::ErrorKind::InvalidData,s) }
fn now()->Result<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
fn read(dir:&Path,name:&str,max:usize)->Result<Vec<u8>> {
    let f=File::open(dir.join(name))?;
    if !f.metadata()?.is_file(){return Err(invalid("not a regular PKI file").into());}
    let mut b=Vec::new(); f.take((max+1) as u64).read_to_end(&mut b)?;
    if b.is_empty()||b.len()>max{return Err(invalid("PKI file size").into());} Ok(b)
}
// A single envelope is the durable floor and CRL source. Never reconstruct a
// missing floor from the network. A leftover temporary file blocks a new commit.
// Windows rename replaces an existing file; directory durability under power loss
// and full-directory rollback resistance are not established by this LAB.
fn persist(dir:&Path,bytes:&[u8])->Result<()> {
    let temp=dir.join("accepted-server.bundle.next");
    let target=dir.join("accepted-server.bundle");
    let mut f=OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let result=(||->io::Result<()>{f.write_all(bytes)?;f.sync_all()?;drop(f);fs::rename(&temp,&target)?;Ok(())})();
    if result.is_err(){let _=fs::remove_file(&temp);} result?; Ok(())
}
struct Inputs {dir:PathBuf,ca:Vec<u8>,pin:Vec<u8>,transport:Vec<u8>,addr:SocketAddr}
impl Inputs {
    fn load(dir:&Path)->Result<Self>{
        let ca=read(dir,"server-ca.crt",65536)?;
        let pin=read(dir,"updates.pub",32)?;if pin.len()!=32{return Err(invalid("update pin length").into());}
        let transport=read(dir,"transport-ca.crt",65536)?;
        let addr=std::str::from_utf8(&read(dir,"delivery.addr",128)?)?.trim().parse()?;
        Ok(Self{dir:dir.to_owned(),ca,pin,transport,addr})
    }
    fn verify<'a>(&self,bytes:&'a[u8])->Result<Bundle<'a>>{Ok(Bundle::verify(bytes,Role::ServerCrl,&self.ca,&self.pin)?)}
    fn build(&self,bytes:Vec<u8>)->Result<Snapshot>{
        let b=self.verify(&bytes)?;let last=b.last();let end=b.end();let number=b.number();
        let cert=read(&self.dir,"client.crt",65536)?;
        #[cfg(not(feature="d16-tpm"))]
        let config=u::client_config(&self.ca,b.crl(),&cert,&read(&self.dir,"client.key",65536)?)?;
        #[cfg(feature="d16-tpm")]
        let config=crate::d16_tls::config(&self.ca,b.crl(),&cert,std::str::from_utf8(&read(&self.dir,"client.tpm",39)?)?)?;
        let verifier=u::server_verifier(&self.ca,b.crl())?;
        Ok(Snapshot{bytes,last,end,number,config,verifier})
    }
    fn successor(&self,old:&[u8])->Result<Option<Snapshot>>{
        let bytes=native_fetch::fetch(self.addr,&self.transport,Object::ServerBundle)?;
        let floor=self.verify(old)?;
        let candidate=self.verify(&bytes)?;
        if candidate.compare_current(&floor,now()?)?==Decision::Unchanged{return Ok(None);}
        let next=self.build(bytes)?;next.current()?;
        persist(&self.dir,&next.bytes)?;
        Ok(Some(next))
    }
}
struct Snapshot {bytes:Vec<u8>,last:u64,end:u64,number:u64,config:Arc<ClientConfig>,verifier:Arc<WebPkiServerVerifier>}
impl Snapshot {fn current(&self)->Result<()>{let t=now()?;if t<self.last||t>=self.end{return Err(invalid("server trust not current").into());}Ok(())}}
pub struct ClientTrust {state:Arc<RwLock<Arc<Snapshot>>>,stop:Arc<AtomicBool>,worker:Option<JoinHandle<()>>}
impl ClientTrust {
    pub fn load(dir:&Path)->std::result::Result<Self,Box<dyn std::error::Error>>{
        Self::start(dir).map_err(|e| -> Box<dyn std::error::Error>{e})
    }
    fn start(dir:&Path)->Result<Self>{
        let i=Inputs::load(dir)?;
        let old=read(dir,"accepted-server.bundle",MAX_BUNDLE)?;
        i.verify(&old)?; // authenticate historical floor before attempting recovery
        let initial=match i.successor(&old){
            Ok(Some(next))=>{println!("TRUST HTTPS STARTUP ACCEPTED number={}",next.number);next},
            Ok(None)=>{let s=i.build(old)?;println!("TRUST HTTPS STARTUP UNCHANGED number={}",s.number);s},
            Err(e)=>{eprintln!("TRUST HTTPS STARTUP unavailable: {e}");i.build(old)?},
        };
        initial.current()?;
        let state=Arc::new(RwLock::new(Arc::new(initial)));
        let stop=Arc::new(AtomicBool::new(false));let shared=state.clone();let flag=stop.clone();
        let worker=thread::Builder::new().name("fg-trust-https".into()).spawn(move||{
            let mut delay=Duration::from_secs(30);
            while !flag.load(Ordering::Acquire){
                thread::park_timeout(delay);
                if flag.load(Ordering::Acquire){break;}
                let old=match shared.read(){Ok(s)=>s.clone(),Err(_)=>break};
                delay=match i.successor(&old.bytes){
                    Ok(Some(next))=>{let n=next.number;match shared.write(){Ok(mut s)=>*s=Arc::new(next),Err(_)=>break};println!("TRUST HTTPS ACCEPTED number={n}");Duration::from_secs(300)},
                    Ok(None)=>{println!("TRUST HTTPS CHECK OK (unchanged)");Duration::from_secs(300)},
                    Err(e)=>{eprintln!("TRUST HTTPS refresh unavailable: {e}");Duration::from_secs(30)},
                };
            }
        })?;
        Ok(Self{state,stop,worker:Some(worker)})
    }
    fn snapshot(&self)->Result<Arc<Snapshot>>{
        let s=self.state.read().map_err(|_|invalid("trust lock poisoned"))?.clone();s.current()?;Ok(s)
    }
    pub fn current_config(&self)->std::result::Result<Arc<ClientConfig>,Box<dyn std::error::Error>>{
        self.snapshot().map(|s|s.config.clone()).map_err(|e| -> Box<dyn std::error::Error>{e})
    }
    pub fn recheck(&self,peer:&CertificateDer<'_>,ip:IpAddr)->std::result::Result<(),Box<dyn std::error::Error>>{
        let s=self.snapshot().map_err(|e| -> Box<dyn std::error::Error>{e})?;
        u::recheck_server(&s.verifier,peer,ip,UnixTime::now()).map_err(|e| -> Box<dyn std::error::Error>{e})
    }
}
impl Drop for ClientTrust {fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(w)=self.worker.take(){w.thread().unpark();let _=w.join();}}}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn persistence_replaces_and_blocks_leftover(){
        let p=std::env::temp_dir().join(format!("fg-trust-persist-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&p).unwrap();
        let result=(||{fs::write(p.join("accepted-server.bundle"),b"old").unwrap();persist(&p,b"new").unwrap();assert_eq!(fs::read(p.join("accepted-server.bundle")).unwrap(),b"new");fs::write(p.join("accepted-server.bundle.next"),b"incomplete").unwrap();assert!(persist(&p,b"other").is_err());assert_eq!(fs::read(p.join("accepted-server.bundle")).unwrap(),b"new");assert_eq!(fs::read(p.join("accepted-server.bundle.next")).unwrap(),b"incomplete");})();let _=fs::remove_dir_all(p);result
    }
}
