use std::{fs::{self, File, OpenOptions}, io::{self, Read, Write}, path::{Path,PathBuf}, sync::{Arc,Mutex,RwLock}};
use crate::universal_trust as u;
use ring::{digest,signature};
use rustls::{ServerConfig, server::danger::ClientCertVerifier, pki_types::{CertificateDer, UnixTime}};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn err(e: Box<dyn std::error::Error + Send + Sync>) -> Box<dyn std::error::Error> { e }
fn invalid(msg:&str)->Box<dyn std::error::Error>{io::Error::new(io::ErrorKind::InvalidData,msg.to_owned()).into()}
fn read(dir: &Path, name: &str, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let f = File::open(dir.join(name))?;
    if !f.metadata()?.is_file() { return Err(invalid("not a regular PKI file")); }
    f.take((max + 1) as u64).read_to_end(&mut data)?;
    if data.is_empty() || data.len() > max { return Err(invalid("PKI file size")); }
    Ok(data)
}
const MAX_CRL:usize=4*1024*1024;
const HEADER:usize=69;
const MAX_BUNDLE:usize=HEADER+MAX_CRL+64;
struct Material{ca:Vec<u8>,cert:Vec<u8>,key:Vec<u8>}
impl Material{
    fn load(dir:&Path)->Result<Self>{Ok(Self{ca:read(dir,"client-ca.crt",65536)?,cert:read(dir,"server.crt",65536)?,key:read(dir,"server.key",65536)?})}
    fn snapshot(&self,crl:&[u8])->Result<Snapshot>{Ok(Snapshot{config:u::server_config(&self.ca,crl,&self.cert,&self.key).map_err(err)?,verifier:u::client_verifier(&self.ca,crl).map_err(err)?})}
}
struct Snapshot{config:Arc<ServerConfig>,verifier:Arc<dyn ClientCertVerifier>}
struct Bundle{number:u64,last:u64,end:u64,bytes:Vec<u8>}
impl Bundle{
    fn parse(bytes:Vec<u8>,ca:&[u8],pin:&[u8],now:u64)->Result<Self>{
        let b=Self::checkpoint(bytes,ca,pin)?;
        b.require_current(now)?;Ok(b)
    }
    // Authenticate the persisted floor even when it is no longer current.
    // Never use a historical checkpoint to construct an active TLS snapshot.
    fn checkpoint(bytes:Vec<u8>,ca:&[u8],pin:&[u8])->Result<Self>{
        if bytes.len()<HEADER+65||bytes.len()>MAX_BUNDLE||&bytes[..8]!=b"FGCRL001"||bytes[8]!=1||pin.len()!=32{return Err(invalid("update envelope"));}
        let split=bytes.len()-64;
        signature::UnparsedPublicKey::new(&signature::ED25519,pin).verify(&bytes[..split],&bytes[split..]).map_err(|_|invalid("update signature"))?;
        let n=|start:usize|u64::from_be_bytes(bytes[start..start+8].try_into().unwrap());
        let (number,last,end)=(n(9),n(17),n(25));
        let len=u32::from_be_bytes(bytes[33..37].try_into().unwrap()) as usize;
        if len==0||len>MAX_CRL||HEADER+len!=split||&bytes[37..69]!=digest::digest(&digest::SHA256,ca).as_ref(){return Err(invalid("update issuer/length"));}
        if number==0||number>i64::MAX as u64||end<=last||end-last>86400{return Err(invalid("update number/time"));}
        Ok(Self{number,last,end,bytes})
    }
    fn require_current(&self,now:u64)->Result<()>{
        if now<self.last||now>=self.end{return Err(invalid("CRL not current"));}Ok(())
    }
    fn is_successor(&self,old:&Self)->Result<bool>{
        if self.number<old.number||self.last<old.last{return Err(invalid("update rollback"));}
        if self.number==old.number{return if self.bytes==old.bytes{Ok(false)}else{Err(invalid("update conflict"))};}
        Ok(true)
    }
    fn crl(&self)->&[u8]{&self.bytes[HEADER..self.bytes.len()-64]}
}
// Optional provisioning for the LAB01 migration. Both files must be present
// together. This is not a network bootstrap of a missing trust checkpoint.
struct Delivery{addr:std::net::SocketAddr,ca:Vec<u8>}
impl Delivery{
    fn load(dir:&Path)->Result<Option<Self>>{
        fn present(path:&Path)->io::Result<bool>{
            match fs::symlink_metadata(path){
                Ok(m) if m.is_file()=>Ok(true),
                Ok(_)=>Err(io::Error::new(io::ErrorKind::InvalidData,"delivery configuration must be a regular file")),
                Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),
                Err(e)=>Err(e),
            }
        }
        match (present(&dir.join("delivery.addr"))?,present(&dir.join("transport-ca.crt"))?){
            (false,false)=>Ok(None),
            (true,true)=>{
                let text=read(dir,"delivery.addr",128)?;
                let addr:std::net::SocketAddr=std::str::from_utf8(&text)?.trim().parse()?;
                if addr.port()==0||addr.ip().is_unspecified()||addr.ip().is_multicast(){return Err(invalid("delivery address"));}
                let ca=read(dir,"transport-ca.crt",65536)?;
                Ok(Some(Self{addr,ca}))
            },
            _=>Err(invalid("incomplete delivery configuration")),
        }
    }
    fn fetch(&self)->io::Result<Vec<u8>>{
        crate::native_fetch::fetch(self.addr,&self.ca,crate::native_fetch::Object::ClientBundle)
    }
}
struct Accepted{bundle:Bundle,snapshot:Arc<Snapshot>}
struct Dynamic{
    dir:PathBuf, material:Material,pin:Vec<u8>,delivery:Option<Delivery>,
    current:RwLock<Option<Arc<Accepted>>>, update:Mutex<()>,clock:Mutex<u64>,
}
fn now()->u64{UnixTime::now().as_secs()}
impl Dynamic{
    fn load(dir:&Path)->Result<Self>{
        let material=Material::load(dir)?;let pin=read(dir,"updates.pub",32)?;let t=now();
        let mut bundle=Bundle::checkpoint(read(dir,"accepted.bundle",MAX_BUNDLE)?,&material.ca,&pin)?;
        if t<bundle.last{return Err(invalid("clock before accepted checkpoint"));}
        let delivery=Delivery::load(dir)?;
        let mut selected:Option<Arc<Snapshot>>=None;
        let mut seen=t;
        // A local publication and an HTTPS publication use the same validation
        // and commit path. Choose a current successor of the authenticated floor.
        // A missing/invalid floor is never repaired by downloading arbitrary state.
        let mut consider=|bytes:Vec<u8>|->Result<()>{
            let t=now();if t<seen{return Err(invalid("clock rollback"));}seen=t;
            let candidate=Bundle::parse(bytes,&material.ca,&pin,t)?;
            if candidate.is_successor(&bundle)?{
                let snapshot=Arc::new(material.snapshot(candidate.crl())?);
                bundle=candidate;selected=Some(snapshot);
            }
            Ok(())
        };
        match fs::symlink_metadata(dir.join("incoming.bundle")){
            Ok(m) if m.is_file()=>{
                if let Err(e)=read(dir,"incoming.bundle",MAX_BUNDLE).and_then(&mut consider){
                    eprintln!("[FG-AUTH] STARTUP LOCAL CRL REFUSED: {e}");
                }
            },
            Ok(_)=>eprintln!("[FG-AUTH] STARTUP LOCAL CRL REFUSED: not a regular file"),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>eprintln!("[FG-AUTH] STARTUP LOCAL CRL REFUSED: {e}"),
        }
        if let Some(d)=&delivery{
            match d.fetch(){
                Ok(bytes)=>match consider(bytes){
                    Ok(())=>println!("[FG-AUTH] STARTUP HTTPS BUNDLE VERIFIED"),
                    Err(e)=>eprintln!("[FG-AUTH] STARTUP HTTPS BUNDLE REFUSED: {e}"),
                },
                Err(e)=>eprintln!("[FG-AUTH] STARTUP HTTPS UNAVAILABLE: {e}"),
            }
        }
        // Re-evaluate freshness after the bounded network operation.
        let t=now();if t<seen{return Err(invalid("clock rollback"));}
        bundle.require_current(t)?;
        let snapshot=match selected{
            Some(s)=>{
                Self::commit(dir,&bundle)?;
                println!("[FG-AUTH] STARTUP CRL UPDATE ACCEPTED number={}",bundle.number);
                s
            },
            None=>Arc::new(material.snapshot(bundle.crl())?),
        };
        Ok(Self{dir:dir.to_owned(),material,pin,delivery,current:RwLock::new(Some(Arc::new(Accepted{bundle,snapshot}))),update:Mutex::new(()),clock:Mutex::new(t)})
    }
    fn commit(dir:&Path,b:&Bundle)->io::Result<()>{
        use std::os::unix::fs::OpenOptionsExt;
        let temp=dir.join("accepted.bundle.next");
        let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        f.write_all(&b.bytes)?;f.sync_all()?;drop(f);
        fs::rename(&temp,dir.join("accepted.bundle"))?;File::open(dir)?.sync_all()?;Ok(())
    }
    fn time(&self)->Result<u64>{let mut seen=self.clock.lock().map_err(|_|invalid("clock lock poisoned"))?;let t=now();if t<*seen{return Err(invalid("clock rollback"));}*seen=t;Ok(t)}
    fn accepted(&self)->Result<Arc<Accepted>>{
        self.current.read().map_err(|_|invalid("trust lock poisoned"))?.as_ref().cloned().ok_or_else(||invalid("trust state unavailable"))
    }
    fn snapshot(&self)->Result<Arc<Snapshot>>{
        let a=self.accepted()?;let t=self.time()?;
        if t<a.bundle.last||t>=a.bundle.end{return Err(invalid("CRL not current"));}Ok(a.snapshot.clone())
    }
    // Only updater threads call this; no engine-thread work.
    fn refresh(&self,path:&Path)->Result<bool>{
        let parent=path.parent().ok_or_else(||invalid("candidate path"))?;
        let name=path.file_name().and_then(|s|s.to_str()).ok_or_else(||invalid("candidate filename"))?;
        self.refresh_bytes(read(parent,name,MAX_BUNDLE)?)
    }
    fn refresh_bytes(&self,bytes:Vec<u8>)->Result<bool>{
        let _update=self.update.lock().map_err(|_|invalid("update lock poisoned"))?;
        let b=Bundle::parse(bytes,&self.material.ca,&self.pin,self.time()?)?;
        let old=self.accepted()?;
        if !b.is_successor(&old.bundle)?{return Ok(false);}
        let snapshot=Arc::new(self.material.snapshot(b.crl())?);
        // Publish disk before memory. A failed disk commit fails closed, never
        // resumes old trust after an ambiguous commit. Trusted single writer dir.
        let result=Self::commit(&self.dir,&b);
        let mut current=self.current.write().map_err(|_|invalid("trust lock poisoned"))?;
        if let Err(e)=result{*current=None;return Err(e.into());}
        *current=Some(Arc::new(Accepted{bundle:b,snapshot}));Ok(true)
    }
}
enum Mode{Static(Arc<Snapshot>),Dynamic(Dynamic)}
pub struct ServerTrust{mode:Mode}
impl ServerTrust{
    pub fn load(dir:&Path)->Result<Self>{let material=Material::load(dir)?;let crl=read(dir,"client.crl",MAX_CRL)?;Ok(Self{mode:Mode::Static(Arc::new(material.snapshot(&crl)?))})}
    // Native embedded start requires this constructor. No fallback to static.
    pub fn load_dynamic(dir:&Path)->Result<Self>{Ok(Self{mode:Mode::Dynamic(Dynamic::load(dir)?)})}
    pub fn refresh(&self,path:&Path)->Result<bool>{match &self.mode{Mode::Dynamic(d)=>d.refresh(path),_=>Err(invalid("not dynamic"))}}
    pub(crate) fn delivery_enabled(&self)->bool{matches!(&self.mode,Mode::Dynamic(d) if d.delivery.is_some())}
    pub(crate) fn refresh_delivery(&self)->Result<bool>{
        match &self.mode{
            Mode::Dynamic(d)=>{
                let source=d.delivery.as_ref().ok_or_else(||invalid("delivery not configured"))?;
                // No update/Gate lock is held during network I/O.
                d.refresh_bytes(source.fetch()?)
            },
            _=>Err(invalid("not dynamic")),
        }
    }
    fn snapshot(&self)->Result<Arc<Snapshot>>{match &self.mode{Mode::Static(s)=>Ok(s.clone()),Mode::Dynamic(d)=>d.snapshot()}}
    pub fn tls_config(&self)->Result<Arc<ServerConfig>>{Ok(self.snapshot()?.config.clone())}
    pub fn recheck(&self,peer:&CertificateDer<'_>)->Result<()>{let s=self.snapshot()?;u::recheck_client(&*s.verifier,peer,UnixTime::now()).map_err(err)}
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair,KeyPair};
    fn signed(n:u64,last:u64,end:u64,tag:u8)->(Vec<u8>,Vec<u8>){
        let k=Ed25519KeyPair::from_seed_unchecked(&[37;32]).unwrap();
        let mut b=b"FGCRL001".to_vec();b.push(1);
        for v in [n,last,end]{b.extend_from_slice(&v.to_be_bytes());}
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(digest::digest(&digest::SHA256,b"test-ca").as_ref());
        b.push(tag);let sig=k.sign(&b);b.extend_from_slice(sig.as_ref());
        (b,k.public_key().as_ref().to_vec())
    }
    #[test] fn delivery_configuration_pair(){
        let d=std::env::temp_dir().join(format!("fg-delivery-config-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&d).unwrap();
        struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(d.clone());
        assert!(Delivery::load(&d).unwrap().is_none());
        fs::write(d.join("delivery.addr"),b"127.0.0.1:27032\n").unwrap();
        assert!(Delivery::load(&d).is_err());
        fs::write(d.join("transport-ca.crt"),b"test placeholder; PEM validated by fetch").unwrap();
        assert_eq!(Delivery::load(&d).unwrap().unwrap().addr.port(),27032);
        fs::write(d.join("delivery.addr"),b"0.0.0.0:27032").unwrap();
        assert!(Delivery::load(&d).is_err());
    }
    #[test] fn expired_checkpoint_is_only_a_floor(){
        let (b,p)=signed(2,10,20,1);
        assert!(Bundle::parse(b.clone(),b"test-ca",&p,20).is_err());
        let old=Bundle::checkpoint(b,b"test-ca",&p).unwrap();
        assert!(old.require_current(20).is_err());
        let (b,_)=signed(3,30,40,2);
        let new=Bundle::parse(b,b"test-ca",&p,31).unwrap();
        assert!(new.is_successor(&old).unwrap());
        assert!(old.is_successor(&new).is_err());
    }
    #[test] fn invalid_candidates_are_not_successors(){
        let (b,p)=signed(2,10,20,1);
        let old=Bundle::checkpoint(b.clone(),b"test-ca",&p).unwrap();
        assert!(!Bundle::checkpoint(b,b"test-ca",&p).unwrap().is_successor(&old).unwrap());
        let (b,_)=signed(2,10,20,2);
        assert!(Bundle::checkpoint(b,b"test-ca",&p).unwrap().is_successor(&old).is_err());
        let (mut b,_)=signed(3,30,40,1);b[69]^=1;
        assert!(Bundle::checkpoint(b,b"test-ca",&p).is_err());
        let (b,_)=signed(3,9,40,1);
        assert!(Bundle::checkpoint(b,b"test-ca",&p).unwrap().is_successor(&old).is_err());
        let (b,_)=signed(3,30,40,1);
        assert!(Bundle::parse(b,b"test-ca",&p,29).is_err());
    }
}

impl ServerTrust {
    pub fn central_guard(&self, peer:&[u8])->Result<crate::central_guard::Guard> {
        let Mode::Dynamic(d)=&self.mode else {return Err(invalid("D11 requires dynamic trust"));};
        let cert=u::certificate(&d.material.cert).map_err(err)?;
        Ok(crate::central_guard::Guard::new(cert.as_ref(),peer))
    }
}
