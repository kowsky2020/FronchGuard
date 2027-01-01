use fronchguard_protocol as fg;
use std::{fs::File, io::{self, Read, Seek, SeekFrom}, net::{Ipv4Addr, SocketAddr, SocketAddrV4}, path::{Path, PathBuf}, time::{Duration, SystemTime}};
const PREFIX: &[u8] = b"[FG] Discovery v1 auth_port=";
const ACCEPTED: &[u8] = b"Connection accepted by ";
const WINDOW: u64 = 65536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery { pub auth: SocketAddr, pub code: String }
fn port(s:&str)->Option<u16>{
    if s.is_empty() || s.len()>5 || s.starts_with('0') || !s.bytes().all(|b|b.is_ascii_digit()){return None;}
    s.parse::<u16>().ok().filter(|&p|p!=0)
}
fn accepted(line:&[u8])->Option<SocketAddrV4>{
    let s=std::str::from_utf8(line.strip_prefix(ACCEPTED)?).ok()?;
    let (ip,p)=s.split_once(':')?;
    let ip:Ipv4Addr=ip.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast(){return None;}
    Some(SocketAddrV4::new(ip,port(p)?))
}
fn announce(line:&[u8],game:SocketAddrV4)->Option<Discovery>{
    let text=std::str::from_utf8(line.strip_prefix(PREFIX)?).ok()?;
    let (p,code)=text.split_once(" code=")?;
    let p=port(p)?;
    if !fg::valid_code(code){return None;}
    Some(Discovery{auth:SocketAddr::V4(SocketAddrV4::new(*game.ip(),p)),code:code.to_owned()})
}
#[derive(Default)]
struct Hint{game:Option<SocketAddrV4>,auth_port:Option<u16>,last_code:Option<String>,disconnected:bool}
impl Hint{
    fn invalidate(&mut self){self.game=None;self.auth_port=None;self.last_code=None;self.disconnected=true;}
    fn line(&mut self,line:&[u8],recent:bool,candidate:&mut Option<Discovery>){
        if line.starts_with(ACCEPTED){self.invalidate();self.game=accepted(line);*candidate=None;}
        else if line.starts_with(b"Connecting to ") || line.starts_with(b"Kicked") || line.starts_with(b"Disconnected"){
            self.invalidate();*candidate=None;
        }else if recent {
            if let Some(event)=self.game.and_then(|g|announce(line,g)){
                // An Auth listener is fixed for this accepted game connection.
                // Ignore contradictory advertisements until a new accepted endpoint.
                if self.auth_port.is_some_and(|p|p!=event.auth.port()){return;}
                if self.last_code.as_ref()!=Some(&event.code){
                    self.auth_port=Some(event.auth.port());self.last_code=Some(event.code.clone());*candidate=Some(event);
                }
            }
        }
    }
}
// Console text is a local discovery hint, NOT proof of remote endpoint ownership.
// A candidate does not grant access; Session::connect must verify TLS IP identity.
pub struct Tail{
    #[cfg(windows)] identity:Option<(u64,[u8;16])>,
    path:PathBuf,offset:u64,hint:Hint,created:Option<SystemTime>,initialized:bool,skip_partial:bool,read_failed:bool,
}
impl Tail{
    pub fn open(path:&Path)->io::Result<Self>{
        let _file=File::open(path)?;
        Ok(Self{#[cfg(windows)] identity:Some(crate::game::file_id(&_file)?),
            path:path.to_owned(),offset:0,hint:Hint::default(),created:None,initialized:false,skip_partial:false,read_failed:false})
    }
    pub fn take_disconnect_notice(&mut self)->bool{std::mem::take(&mut self.hint.disconnected)}
    pub fn poll(&mut self)->io::Result<Option<Discovery>>{
        // On I/O failure, require a new acceptance; do not keep a stale hint.
        let result=self.read();
        if result.is_err(){
            self.hint.invalidate();
            if self.read_failed{self.hint.disconnected=false;return Ok(None);}
            self.read_failed=true;
        }else{self.read_failed=false;}
        result
    }
    fn read(&mut self)->io::Result<Option<Discovery>>{
        self.hint.disconnected=false;
        let mut file=File::open(&self.path)?;let meta=file.metadata()?;let len=meta.len();let created=meta.created().ok();
        let recent=meta.modified().ok().and_then(|t|t.elapsed().ok()).is_some_and(|d|d<Duration::from_secs(45));
        #[cfg(windows)]
        let replaced={
            let id=crate::game::file_id(&file)?;
            self.identity.replace(id).is_some_and(|old|old!=id)
        };
        #[cfg(not(windows))]
        let replaced=false;
        let lost=replaced || self.read_failed || (self.initialized && self.created.is_some() && created.is_some() && self.created!=created)
            || len<self.offset || len.saturating_sub(self.offset)>WINDOW || (!self.initialized && !recent);
        self.created=created;self.initialized=true;
        if lost{self.hint.invalidate();self.offset=len;self.skip_partial=false;
            if len>0{file.seek(SeekFrom::Start(len-1))?;let mut b=[0];file.read_exact(&mut b)?;self.skip_partial=b[0]!=b'\n';}return Ok(None);}
        file.seek(SeekFrom::Start(self.offset))?;
        let mut bytes=Vec::new();file.take(len-self.offset).read_to_end(&mut bytes)?;
        if bytes.len() as u64!=len-self.offset{return Err(io::Error::other("incomplete console snapshot"));}
        let mut candidate=None;
        for raw in bytes.split_inclusive(|&b|b==b'\n'){
            let Some(line)=raw.strip_suffix(b"\n")else{break;};self.offset+=raw.len() as u64;
            if self.skip_partial{self.skip_partial=false;continue;}
            self.hint.line(line.strip_suffix(b"\r").unwrap_or(line),recent,&mut candidate);
        }
        Ok(candidate)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const A:&str="0123456789abcdef0123456789abcdef";
    const B:&str="abcdef0123456789abcdef0123456789";
    #[test] fn d402_distinct_game_and_auth_ports(){
        for (host, game) in [("192.0.2.10",27018),("198.51.100.2",49946)] {
            let start=accept(&format!("{host}:{game}"));
            let event=scan(&format!("{start}{}",ad("27031",A))).unwrap();
            assert_eq!(event.auth.to_string(),format!("{host}:27031"));
            assert_eq!(event.code,A);
        }
    }
    #[test] fn a6_gap_needs_new_acceptance(){
        use std::io::Write;
        let path=std::env::temp_dir().join(format!("fg-gap-{}.log",std::process::id()));
        let line=format!("{}{}",accept("192.168.1.1:27015"),ad("27031",A));
        let mut file=std::fs::File::create_new(&path).unwrap();
        file.write_all(line.as_bytes()).unwrap();drop(file);
        let mut t=Tail::open(&path).unwrap();
        assert!(t.poll().unwrap().is_some());
        std::fs::remove_file(&path).unwrap();
        assert!(t.poll().is_err());assert!(t.take_disconnect_notice());
        let mut file=std::fs::File::create_new(&path).unwrap();
        file.write_all(line.repeat(2).as_bytes()).unwrap();
        assert!(t.poll().unwrap().is_none());
        file.write_all(ad("27031",B).as_bytes()).unwrap();
        assert!(t.poll().unwrap().is_none());
        write!(file,"{}{}",accept("192.168.1.1:27015"),ad("27031",B)).unwrap();
        assert_eq!(t.poll().unwrap().unwrap().code,B);
        drop(file);std::fs::remove_file(path).unwrap();
    }
    #[test] fn a6_map_transition_and_reconnect(){
        let start=accept("192.168.1.1:27015");
        let old=ad("27031",A);
        assert!(scan(&format!("{start}{old}Disconnected\n{old}")).is_none());
        assert_eq!(scan(&format!("{start}{old}Connecting to 192.168.1.1:27015...\n{start}{}",ad("27031",B))).unwrap().code,B);
        assert_eq!(scan(&format!("{start}{old}Server # 2\n{}",ad("27031",B))).unwrap().code,B);
    }
    fn accept(ip:&str)->String{format!("Connection accepted by {ip}\r\n")}
    fn ad(p:&str,c:&str)->String{format!("[FG] Discovery v1 auth_port={p} code={c}\r\n")}
    fn scan(text:&str)->Option<Discovery>{let mut h=Hint::default();let mut event=None;for raw in text.as_bytes().split_inclusive(|&b|b==b'\n'){let Some(l)=raw.strip_suffix(b"\n")else{break;};h.line(l.strip_suffix(b"\r").unwrap_or(l),true,&mut event);}event}
    #[test]fn dynamic_endpoints(){for (g,p,a) in [("192.0.2.10:27020","27021","192.0.2.10:27021"),("192.168.100.80:27015","31001","192.168.100.80:31001")]{let e=scan(&format!("{}{}",accept(g),ad(p,A))).unwrap();assert_eq!(e.auth,a.parse::<SocketAddr>().unwrap());assert_eq!(e.code,A);}}
    #[test]fn conventional_and_legacy(){assert!(scan(&accept("192.0.2.10:27020")).is_none());assert!(scan(&format!("{}[FG] Pair code: {A}\n",accept("192.0.2.10:27020"))).is_none());assert!(scan(&ad("27021",A)).is_none());}
    #[test]fn switch_same_batch(){let s=format!("{}{}{}{}",accept("192.0.2.10:27020"),ad("27021",A),accept("192.168.100.80:27015"),ad("31001",B));let e=scan(&s).unwrap();assert_eq!(e.auth,"192.168.100.80:31001".parse::<SocketAddr>().unwrap());assert_eq!(e.code,B);}
    #[test]fn transition_clears_pending(){for line in ["Connecting to 192.168.100.80:27015\n","Disconnected\n","Kicked by Console\n","Connection accepted by invalid\n"]{assert!(scan(&format!("{}{}{line}",accept("192.0.2.10:27020"),ad("27021",A))).is_none());}}
    #[test]fn malformed_no_redirect(){for p in ["0","65536","-1","+1","027021","192.168.100.80:27021","27021 extra"]{assert!(scan(&format!("{}{}",accept("192.0.2.10:27020"),ad(p,A))).is_none());}for g in ["0.0.0.0:27020","224.0.0.1:27020","255.255.255.255:27020","localhost:27020","[::1]:27020","192.0.2.10:0"]{assert!(scan(&format!("{}{}",accept(g),ad("27021",A))).is_none());}assert!(scan(&format!("{}player: {}",accept("192.0.2.10:27020"),ad("27021",A))).is_none());assert!(scan(&format!("{}{}",accept("192.0.2.10:27020"),ad("27021","short"))).is_none());}
    #[test]fn conflicting_port_ignored(){let e=scan(&format!("{}{}{}",accept("192.0.2.10:27020"),ad("27021",A),ad("31001",B))).unwrap();assert_eq!(e.code,A);}
    #[test]fn complete_lines_only(){assert!(scan(&format!("{}[FG] Discovery v1 auth_port=27021 code={A}",accept("192.0.2.10:27020"))).is_none());}
    #[test]fn repeated_and_new_challenges(){let mut h=Hint::default();let mut e=None;h.line(b"Connection accepted by 192.0.2.10:27020",true,&mut e);h.line(ad("27021",A).trim_end().as_bytes(),true,&mut e);assert_eq!(e.take().unwrap().code,A);h.line(ad("27021",A).trim_end().as_bytes(),true,&mut e);assert!(e.is_none());h.line(ad("27021",B).trim_end().as_bytes(),true,&mut e);assert_eq!(e.unwrap().code,B);}
    #[test]fn stale_ad_ignored(){let mut h=Hint::default();let mut e=None;h.line(b"Connection accepted by 192.0.2.10:27020",true,&mut e);h.line(ad("27021",A).trim_end().as_bytes(),false,&mut e);assert!(e.is_none());}
    #[test]fn tail_partial_disconnect_and_reset(){use std::io::Write;let d=std::env::temp_dir().join(format!("fg-discovery-{}",std::process::id()));std::fs::create_dir_all(&d).unwrap();let p=d.join("qconsole.log");std::fs::write(&p,format!("{}{}",accept("192.0.2.10:27020"),ad("27021",A).trim_end())).unwrap();let mut t=Tail::open(&p).unwrap();assert!(t.poll().unwrap().is_none());assert!(t.take_disconnect_notice());std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"\r\n").unwrap();assert_eq!(t.poll().unwrap().unwrap().code,A);assert!(t.poll().unwrap().is_none());std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"Disconnected\n").unwrap();assert!(t.poll().unwrap().is_none());assert!(t.take_disconnect_notice());std::fs::write(&p,ad("27021",B)).unwrap();assert!(t.poll().unwrap().is_none());assert!(t.take_disconnect_notice());std::fs::remove_dir_all(d).unwrap();}
}
