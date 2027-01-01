//! Multi-session authorization LAB. Endpoint telemetry is diagnostic only.
use fronchguard_protocol as fg;
use fg::integrity_report as ir;
use fg::resource_report as rr;
use fg::loaded_report as lr;
use fg::admission::{self as d3, Decision as D};
use ring::rand::{SecureRandom, SystemRandom};
use std::{collections::{HashMap, HashSet}, net::{IpAddr, UdpSocket}, sync::{Arc, Mutex}, time::{Duration, Instant}};
const CHALLENGE_TTL: Duration = Duration::from_secs(45);
const CONNECTION_TTL: Duration = Duration::from_secs(8);
const OBS_TTL: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 64;
pub const MAX_SESSIONS: usize = 10;
pub type SessionId = u64;
struct Pending { ip: IpAddr, code: String, created: Instant, last_seen: Instant }
struct Session { runtime33:Runtime33, decision:D, paired_at:Option<Instant>, ip: IpAddr, last: Instant, bound: Option<String>, bound_seen: Option<Instant>, ports: Option<Vec<u16>>, integrity:Option<StoredReport>, resource:Option<rr::Report>, loaded:Option<lr::Report> }
struct StoredReport { report:ir::Report, #[cfg(test)] received:Instant }
pub type Approved=HashSet<(u8,[u8;32])>;
pub fn parse_approved(text:&str)->std::io::Result<Approved>{
    fn bad()->std::io::Error{std::io::Error::new(std::io::ErrorKind::InvalidData,"invalid approved manifest registry")}
    if text.len()>16384{return Err(bad());}
    let mut out=Approved::new();
    for line in text.lines(){
        let line=line.trim();if line.is_empty()||line.starts_with('#'){continue;}
        let mut f=line.split_ascii_whitespace();
        let p=match f.next(){Some("steam")=>ir::STEAM,Some("goldclient")=>ir::GOLD,_=>return Err(bad())};
        let h=f.next().and_then(ir::parse_hex).filter(|h|*h!=[0;32]).ok_or_else(bad)?;
        if f.next().is_some()||out.len()>=64||!out.insert((p,h)){return Err(bad());}
    }Ok(out)
}
#[derive(Default)]
pub struct Gate {
    pending: HashMap<String, Pending>, sessions: HashMap<SessionId, Session>,
    observed: HashMap<String,(IpAddr,u16,Instant)>, next: SessionId, approved:Approved,
}
impl Gate {
    pub fn with_approved(approved:Approved)->Self{Self{approved,..Self::default()}}
    pub fn decide(&mut self,sid:SessionId,e:d3::Evidence,invalid:bool)->D {
        let Some(s)=self.sessions.get_mut(&sid) else{return D::Invalid;};
        let next=evaluate(s,&self.approved,e,invalid);
        if !s.decision.denied() && next!=D::Pending {
            s.runtime33.observe(e.runtime);
        }
        if next==D::Ready && s.runtime33.pin.is_none() {
            s.runtime33.pin=s.integrity.as_ref().map(|i|(i.report.profile,i.report.manifest,i.report.reference));
        }
        s.decision=next;
        next
    }
    pub fn record_integrity(&mut self,sid:SessionId,frame:ir::Frame)->u8{
        let r=match frame{ir::Frame::Empty=>return ir::ACK_NONE,ir::Frame::Invalid=>return ir::ACK_REJECTED,ir::Frame::Report(r)=>r};
        if !ir::valid(&r){return ir::ACK_REJECTED;}
        let Some(s)=self.sessions.get_mut(&sid) else{return ir::ACK_REJECTED;};
        if s.bound.is_none()||!Self::heartbeat_fresh(s)||!Self::connection_fresh(s)||s.integrity.as_ref().is_some_and(|old|r.sample<=old.report.sample){return ir::ACK_REJECTED;}
        // Do not replace the identity of an already admitted report, even
        // when a second manifest is also approved for other connections.
        if s.runtime33.pin.is_some_and(|v|v!=(r.profile,r.manifest,r.reference)){
            return ir::ACK_REJECTED;
        }
        s.integrity=Some(StoredReport{report:r,#[cfg(test)] received:Instant::now()});
        ir::ACK_RECORDED
    }
    fn report_status(&self,s:&Session)->&'static str{
        if !Self::heartbeat_fresh(s)||!Self::connection_fresh(s){return "EXPIRED";}
        let Some(v)=&s.integrity else{return "NO_REPORT";};
        // Historical snapshot for this binding only, never a fresh integrity assertion.
        let r=&v.report;
        if r.reference==ir::UNAVAILABLE{return "UNAVAILABLE";}
        if r.reference==ir::OBSERVED{return "OBSERVED";}
        if !self.approved.contains(&(r.profile,r.manifest)){return "UNAPPROVED";}
        if r.counts[1]>0||r.counts[2]>0{return "REPORTED_DIFFERENT";}
        if r.counts[3]>0{return "REPORTED_INCOMPLETE";}
        "REPORTED_MATCH"
    }
    fn integrity_status(&self,id:&str)->&'static str{
        self.owner(id).map_or("NOT_BOUND",|s|self.report_status(s))
    }
    pub fn session_integrity_status(&self,sid:SessionId)->&'static str{
        self.sessions.get(&sid).map_or("NOT_BOUND",|s|if s.bound.is_none(){"NOT_BOUND"}else{self.report_status(s)})
    }
    pub fn resource_bound(&self,sid:SessionId)->bool {
        self.sessions.get(&sid).is_some_and(|s|s.bound.is_some()&&Self::heartbeat_fresh(s)&&Self::connection_fresh(s))
    }
    pub fn record_loaded(&mut self,sid:SessionId,frame:lr::Frame)->u8{
        let r=match frame{lr::Frame::Empty=>return lr::ACK_NONE,lr::Frame::Invalid=>return lr::ACK_REJECTED,lr::Frame::Report(r)=>r};
        if !r.valid()||!self.resource_bound(sid){return lr::ACK_REJECTED;}
        let Some(s)=self.sessions.get_mut(&sid)else{return lr::ACK_REJECTED;};
        if s.loaded.is_some(){return lr::ACK_REJECTED;}
        if r.stage==lr::OBSERVED&&!s.integrity.as_ref().is_some_and(|i|i.report.reference==ir::SIGNED&&i.report.profile==r.profile&&i.report.manifest==r.manifest){return lr::ACK_REJECTED;}
        s.loaded=Some(r);lr::ACK_RECORDED
    }
    // Separate read-only status ABI; never consumed by access control.
    pub(crate) fn loaded_snapshot(&self,id:&str)->[u8;16]{
        let mut out=[0;16];
        let Some(s)=self.owner(id)else{out[0]=1;return out;};
        if !Self::heartbeat_fresh(s)||!Self::connection_fresh(s){out[0]=2;return out;}
        let Some(r)=s.loaded else{out[0]=3;return out;};
        out[0]=if r.stage==lr::OBSERVED&&!s.integrity.as_ref().is_some_and(|i|i.report.reference==ir::SIGNED&&i.report.profile==r.profile&&i.report.manifest==r.manifest){9}else{r.status_code(self.approved.contains(&(r.profile,r.manifest)))};
        out[1]=r.profile;
        for (i,c) in r.counts.iter().enumerate(){out[2+i*2..4+i*2].copy_from_slice(&c.to_be_bytes());}
        out
    }
    pub fn record_resource(&mut self,sid:SessionId,frame:rr::Frame)->u8 {
        let r=match frame{rr::Frame::Empty=>return rr::ACK_NONE,rr::Frame::Invalid=>return rr::ACK_REJECTED,rr::Frame::Report(r)=>r};
        if !self.resource_bound(sid){return rr::ACK_REJECTED;}
        let Some(s)=self.sessions.get_mut(&sid) else{return rr::ACK_REJECTED;};
        if !rr::advances(s.resource,r){return rr::ACK_REJECTED;}
        s.resource=Some(r);rr::ACK_RECORDED
    }
    fn resource_status(&self,id:&str)->&'static str {
        match self.owner(id){None=>"NOT_BOUND",Some(s) if !Self::heartbeat_fresh(s)||!Self::connection_fresh(s)=>"EXPIRED",Some(s)=>s.resource.map_or("NO_REPORT",|r|r.status())}
    }
    pub fn begin(&mut self, ip: IpAddr) -> Option<SessionId> {
        if self.sessions.len() >= MAX_SESSIONS { return None; }
        self.next = self.next.checked_add(1)?;
        let id = self.next;
        self.sessions.insert(id, Session { runtime33:Runtime33::default(), decision:D::Pending, paired_at:None, ip, last: Instant::now(), bound: None, bound_seen: None, ports: None, integrity:None, resource:None, loaded:None });
        Some(id)
    }
    pub fn end(&mut self, sid: SessionId) { self.sessions.remove(&sid); }
    fn connection_fresh(s: &Session) -> bool { s.bound_seen.is_some_and(|t| t.elapsed() < CONNECTION_TTL) }
    fn heartbeat_fresh(s: &Session) -> bool { fg::heartbeat_is_fresh(s.last.elapsed()) }
    fn pending_fresh(p: &Pending) -> bool { p.created.elapsed() < CHALLENGE_TTL && p.last_seen.elapsed() < CONNECTION_TTL }
    fn prune(&mut self) {
        self.pending.retain(|_,p| Self::pending_fresh(p));
        self.observed.retain(|_,(_,_,t)| t.elapsed() < OBS_TTL);
    }
    fn owner(&self, id: &str) -> Option<&Session> { self.sessions.values().find(|s| s.bound.as_deref()==Some(id)) }
    fn refresh_connection(&mut self, id: &str, ip: IpAddr) {
        self.prune();
        if let Some(p)=self.pending.get_mut(id) { if p.ip==ip { p.last_seen=Instant::now(); } }
        for s in self.sessions.values_mut() {
            if s.ip==ip && s.bound.as_deref()==Some(id) && Self::heartbeat_fresh(s) && Self::connection_fresh(s) {
                s.bound_seen=Some(Instant::now());
            }
        }
    }
    fn challenge(&mut self, id: &str, ip: IpAddr) -> Option<String> {
        self.prune();
        if self.owner(id).is_some() { return None; }
        if let Some(p)=self.pending.get_mut(id) {
            if p.ip!=ip { return None; }
            p.last_seen=Instant::now(); return Some(p.code.clone());
        }
        if self.pending.len()>=MAX_PENDING { return None; }
        let mut bytes=[0u8;16]; SystemRandom::new().fill(&mut bytes).ok()?;
        let code=fg::hex16(bytes);
        if self.pending.values().any(|p|p.code==code) { return None; }
        self.pending.insert(id.to_owned(),Pending{ip,code:code.clone(),created:Instant::now(),last_seen:Instant::now()});
        Some(code)
    }
    pub fn beat(&mut self, sid: SessionId, code: Option<&str>, ports: Option<Vec<u16>>) -> Option<u8> {
        self.prune();
        let s=self.sessions.get_mut(&sid)?;
        if !Self::heartbeat_fresh(s) { return None; }
        s.last=Instant::now(); s.ports=ports;
        let Some(code)=code else { return Some(fg::PAIR_NONE); };
        if s.bound.is_some() { return Some(fg::PAIR_DENIED); }
        let ip=s.ip;
        let id=self.pending.iter().find(|(_,p)|p.code==code && p.ip==ip).map(|(id,_)|id.clone());
        let Some(id)=id else { return Some(fg::PAIR_DENIED); };
        if self.owner(&id).is_some() { return Some(fg::PAIR_DENIED); }
        let p=self.pending.remove(&id)?;
        let s=self.sessions.get_mut(&sid)?;
        s.paired_at=Some(Instant::now()); s.bound_seen=Some(p.last_seen); s.bound=Some(id);
        Some(fg::PAIR_OK)
    }
    fn check(&self, id: &str, ip: IpAddr) -> bool {
        self.owner(id).is_some_and(|s| s.ip==ip && s.decision==D::Ready && Self::heartbeat_fresh(s) && Self::connection_fresh(s))
    }
    fn player_status(&self, id: &str) -> &'static str {
        match self.owner(id) {
            Some(s) if Self::heartbeat_fresh(s) && Self::connection_fresh(s)=>"BOUND",
            Some(_)=>"EXPIRED", None=>"NOT_BOUND",
        }
    }
    // Global status is aggregate only. Never used as a per-player grant.
    fn status(&self) -> &'static str {
        if self.sessions.is_empty() { "IDLE" }
        else if self.sessions.values().any(|s|Self::heartbeat_fresh(s) && s.bound.is_some() && Self::connection_fresh(s)) { "TLS_BOUND" }
        else if self.sessions.values().any(Self::heartbeat_fresh) { "TLS_UNBOUND" }
        else { "TLS_EXPIRED" }
    }
    fn observe_endpoint(&mut self,id:&str,ip:IpAddr,port:u16) {
        self.prune();
        if self.observed.len()<MAX_PENDING || self.observed.contains_key(id) { self.observed.insert(id.to_owned(),(ip,port,Instant::now())); }
    }
    fn native_status(&self,id:&str)->&'static str {
        if self.sessions.is_empty(){return "NO_TLS";}
        let candidates:Vec<_>=match self.owner(id) {
            Some(s)=>vec![s], None=>self.sessions.values().collect(),
        };
        let fresh:Vec<_>=candidates.into_iter().filter(|s|Self::heartbeat_fresh(s)).collect();
        if fresh.is_empty(){return "EXPIRED";}
        if fresh.iter().all(|s|s.ports.is_none()){return "NO_REPORT";}
        let Some((ip,port,t))=self.observed.get(id) else{return "NO_ENDPOINT";};
        if t.elapsed()>=OBS_TTL{return "NO_ENDPOINT";}
        let matches:Vec<_>=fresh.into_iter().filter(|s|s.ip==*ip && s.ports.as_ref().is_some_and(|p|p.contains(port))).collect();
        if matches.is_empty(){return "NO_MATCH";}
        if matches.len()!=1{return "AMBIGUOUS";}
        let s=matches[0];
        let count=self.observed.values().filter(|(a,p,t)|*a==s.ip && s.ports.as_ref().is_some_and(|ports|ports.contains(p)) && t.elapsed()<OBS_TTL).count();
        if count==1 {"ENDPOINT_MATCH"}else{"AMBIGUOUS"}
    }
    // Typed, read-only snapshot ABI. Codes are 1-based and domain-specific;
    // zero is reserved for unavailable/absent. Keep order synchronized with fg_auth_abi.h.
    pub(crate) fn snapshot(&self,id:Option<&str>)->Option<[u8;6]> {
        fn code(state:&str, states:&[&str])->Option<u8>{states.iter().position(|s|*s==state).map(|i|(i+1) as u8)}
        let global=code(self.status(), &["IDLE","TLS_UNBOUND","TLS_BOUND","TLS_EXPIRED"])?;
        let Some(id)=id else{return Some([global,0,0,0,0,0]);};
        if !fg::valid_code(id){return None;}
        Some([global,
            code(self.player_status(id), &["BOUND","NOT_BOUND","EXPIRED"])?,
            code(self.native_status(id), &["NO_TLS","EXPIRED","NO_REPORT","NO_ENDPOINT","NO_MATCH","ENDPOINT_MATCH","AMBIGUOUS"])?,
            1, // proof DISABLED, unchanged from status_reply
            code(self.integrity_status(id), &["NOT_BOUND","EXPIRED","NO_REPORT","STALE","UNAVAILABLE","OBSERVED","UNAPPROVED","REPORTED_MATCH","REPORTED_DIFFERENT","REPORTED_INCOMPLETE"])?,
            code(self.resource_status(id), &["NOT_BOUND","EXPIRED","NO_REPORT","SCANNING","UNAVAILABLE","OBSERVED","OBSERVED_DIFFERENT","INCOMPLETE"])?])
    }
    // Native Gate transport: same challenge/lease policy as NEW/CHECK, no text protocol.
    // 1=challenge, 2=bound, 3=not bound, 4=expired. The caller owns a unique
    // connection ID and must retire it on disconnect/map reset. Endpoint is telemetry.
    pub(crate) fn native_step(&mut self,id:&str,ip:IpAddr,port:u16,create:bool)->Option<[u8;33]> {
        if !fg::valid_code(id)||!ip.is_ipv4(){return None;}
        let mut out=[0u8;33];
        if self.owner(id).is_some_and(|s|s.ip!=ip)||self.pending.get(id).is_some_and(|p|p.ip!=ip){return None;}
        self.refresh_connection(id,ip);
        if let Some(s)=self.owner(id) {
            out[0]=if !Self::heartbeat_fresh(s)||!Self::connection_fresh(s)||s.decision.denied(){4}else if s.decision==D::Ready{2}else{3};
        }else if create {
            if let Some(code)=self.challenge(id,ip){out[0]=1;out[1..].copy_from_slice(code.as_bytes());}
            else {out[0]=3;}
        }else {out[0]=3;}
        if port!=0 && (self.pending.contains_key(id)||self.owner(id).is_some()){self.observe_endpoint(id,ip,port);}
        Some(out)
    }
    // Immediate logical invalidation; the TLS worker notices missing session on its
    // next heartbeat. No socket shutdown or engine call on the caller's thread.
    pub(crate) fn native_revoke(&mut self,id:&str){
        self.pending.remove(id);self.observed.remove(id);
        self.sessions.retain(|_,s|s.bound.as_deref()!=Some(id));
    }
    pub(crate) fn handle(&mut self,request:&str)->Option<String> {
        let mut fields=request.trim_end_matches('\0').split_ascii_whitespace();
        let op=fields.next()?; let id=fields.next()?; let ip:IpAddr=fields.next()?.parse().ok()?; let nonce=fields.next()?;
        let port=match fields.next(){Some(p)=>{let p:u16=p.parse().ok()?; if p==0{return None;} Some(p)},None=>None};
        if fields.next().is_some() || !fg::valid_code(id) || !fg::valid_code(nonce) || !ip.is_ipv4(){return None;}
        if !matches!(op,"NEW"|"CHECK"){return None;}
        self.refresh_connection(id,ip);
        if let Some(p)=port{self.observe_endpoint(id,ip,p);}
        match op {
            "NEW"=>Some(match self.challenge(id,ip){Some(code)=>format!("CODE {id} {nonce} {code}"),None=>format!("NO {id} {nonce}")}),
            "CHECK"=>Some(format!("{} {id} {nonce}",if self.check(id,ip){"OK"}else{"NO"})), _=>None,
        }
    }
}
pub fn run(socket:UdpSocket,gate:Arc<Mutex<Gate>>) {
    let mut buf=[0u8;256];
    loop {
        let (n,peer)=match socket.recv_from(&mut buf){Ok(v)=>v,Err(e)=>{eprintln!("GATE socket error: {e}");break;}};
        if !peer.ip().is_loopback() || n==buf.len(){continue;}
        let Ok(msg)=std::str::from_utf8(&buf[..n]) else{continue;};
        let reply=match gate.lock(){Ok(mut g)=>g.handle(msg),Err(_)=>break};
        if let Some(reply)=reply{let _=socket.send_to(reply.as_bytes(),peer);}
    }
}
pub fn run_status(socket:UdpSocket,gate:Arc<Mutex<Gate>>) {
    let mut buf=[0u8;128];
    loop {
        let (n,peer)=match socket.recv_from(&mut buf){Ok(v)=>v,Err(e)=>{eprintln!("STATUS socket error: {e}");break;}};
        if !peer.ip().is_loopback() || n==buf.len(){continue;}
        let Ok(msg)=std::str::from_utf8(&buf[..n]) else{continue;};
        let reply=match gate.lock(){Ok(g)=>status_reply(&g,msg),Err(_)=>break};
        if let Some(reply)=reply{let _=socket.send_to(reply.as_bytes(),peer);}
    }
}
pub(crate) fn status_reply(g: &Gate, msg: &str) -> Option<String> {
        let mut f=msg.split_ascii_whitespace();
        let Some(op)=f.next() else{return None;}; let Some(seq)=f.next() else{return None;};
        if seq.parse::<u64>().ok().is_none_or(|n|n.to_string()!=seq){return None;}
        let id=f.next(); if f.next().is_some(){return None;}
        match (op,id){
                ("FGSTATUS",None)=>Some(format!("FGSTATUS {seq} {}",g.status())),
                ("FGPLAYER",Some(id)) if fg::valid_code(id)=>Some(format!("FGPLAYER {seq} {id} {}",g.player_status(id))),
                ("FGNATIVE",Some(id)) if fg::valid_code(id)=>Some(format!("FGNATIVE {seq} {id} {}",g.native_status(id))),
                ("FGPROOF",Some(id)) if fg::valid_code(id)=>Some(format!("FGPROOF {seq} {id} DISABLED")),
                ("FGINTEGRITY",Some(id)) if fg::valid_code(id)=>Some(format!("FGINTEGRITY {seq} {id} {}",g.integrity_status(id))),
                ("FGRESOURCE",Some(id)) if fg::valid_code(id)=>Some(format!("FGRESOURCE {seq} {id} {}",g.resource_status(id))),
                _=>None,
        }
}
#[cfg(test)]
mod tests {
    use super::*;
    const A:&str="11111111111111111111111111111111";
    const B:&str="22222222222222222222222222222222";
    #[test] fn native_snapshot_is_read_only_and_scoped(){
        let mut g=Gate::default();
        assert_eq!(g.snapshot(None),Some([1,0,0,0,0,0]));
        assert_eq!(g.snapshot(Some(A)),Some([1,2,1,1,1,1]));
        assert_eq!(g.snapshot(Some("invalid")),None);
        let a=pair(&mut g,A,ip());
        assert_eq!(g.snapshot(Some(A)),Some([3,1,3,1,3,3]));
        assert_eq!(g.snapshot(Some(B)).unwrap()[1],2);
        let old=g.sessions[&a].bound_seen;
        for _ in 0..10{assert_eq!(g.snapshot(Some(A)).unwrap()[1],1);}
        assert_eq!(g.sessions[&a].bound_seen,old);
        g.sessions.get_mut(&a).unwrap().last=Instant::now()-fg::SESSION_TIMEOUT;
        assert_eq!(g.snapshot(Some(A)).unwrap()[1],3);
        g.end(a);assert_eq!(g.snapshot(Some(A)),Some([1,2,1,1,1,1]));
    }

    #[test] fn native_gate_challenge_and_check(){
        let mut g=Gate::default();
        let p=g.native_step(A,ip(),27005,true).unwrap();assert_eq!(p[0],1);
        assert_eq!(g.native_step(A,ip(),27005,true),Some(p));
        assert_eq!(g.native_step(A,ip(),27005,false).unwrap()[0],3);
        assert!(g.native_step(A,other(),27005,true).is_none());
        let code=std::str::from_utf8(&p[1..]).unwrap();
        let a=g.begin(ip()).unwrap();assert_eq!(g.beat(a,Some(code),Some(vec![27005])),Some(fg::PAIR_OK));
        let b=g.begin(ip()).unwrap();assert_eq!(g.beat(b,Some(code),None),Some(fg::PAIR_DENIED));
        assert_eq!(g.native_step(A,ip(),27005,false).unwrap()[0],3);
        assert_eq!(g.native_status(A),"ENDPOINT_MATCH");
        assert!(g.native_step(A,other(),27005,false).is_none());
        assert_eq!(g.player_status(B),"NOT_BOUND");
    }
    #[test] fn native_gate_expiry_and_revoke(){
        let mut g=approved_gate();let a=pair(&mut g,A,ip());let b=pair(&mut g,B,ip());
        g.record_integrity(a,ir::Frame::Report(sample(1)));
        g.sessions.get_mut(&a).unwrap().bound_seen=Some(Instant::now()-CONNECTION_TTL);
        assert_eq!(g.native_step(A,ip(),27005,false).unwrap()[0],4);
        assert!(!g.check(A,ip()));g.native_revoke(A);g.native_revoke(A);
        assert_eq!(g.snapshot(Some(A)).unwrap()[1],2);assert_eq!(g.beat(a,None,None),None);
        assert_eq!(g.integrity_status(A),"NOT_BOUND");assert!(g.check(B,ip()));
        let code=g.native_step(C,ip(),27005,true).unwrap();g.native_revoke(C);
        let c=g.begin(ip()).unwrap();assert_eq!(g.beat(c,Some(std::str::from_utf8(&code[1..]).unwrap()),None),Some(fg::PAIR_DENIED));
        let new=g.native_step(C,ip(),27005,false).unwrap();assert_eq!(new[0],3);
    }
    const C:&str="33333333333333333333333333333333";
    fn ip()->IpAddr{"192.168.100.37".parse().unwrap()}
    fn other()->IpAddr{"192.168.100.38".parse().unwrap()}
    fn pair(g:&mut Gate,id:&str,ip:IpAddr)->SessionId {let s=g.begin(ip).unwrap(); let c=g.challenge(id,ip).unwrap(); assert_eq!(g.beat(s,Some(&c),None),Some(fg::PAIR_OK));g.sessions.get_mut(&s).unwrap().decision=D::Ready;s}
    #[test] fn two_players_same_ip(){let mut g=Gate::default();let a=pair(&mut g,A,ip());let b=pair(&mut g,B,ip());assert_ne!(a,b);assert!(g.check(A,ip())&&g.check(B,ip()));assert_eq!(g.status(),"TLS_BOUND");}
    #[test] fn separate_disconnect(){let mut g=Gate::default();let a=pair(&mut g,A,ip());let b=pair(&mut g,B,other());g.end(a);assert!(!g.check(A,ip()));assert!(g.check(B,other()));assert_eq!(g.beat(b,None,None),Some(fg::PAIR_NONE));assert_eq!(g.beat(a,None,None),None);}
    #[test] fn one_code_one_owner(){let mut g=Gate::default();let c=g.challenge(A,ip()).unwrap();let a=g.begin(ip()).unwrap();let b=g.begin(ip()).unwrap();assert_eq!(g.beat(a,Some(&c),None),Some(fg::PAIR_OK));assert_eq!(g.beat(b,Some(&c),None),Some(fg::PAIR_DENIED));assert!(g.challenge(A,ip()).is_none());assert_eq!(g.player_status(B),"NOT_BOUND");}
    #[test] fn wrong_ip(){let mut g=Gate::default();let c=g.challenge(A,ip()).unwrap();let b=g.begin(other()).unwrap();assert_eq!(g.beat(b,Some(&c),None),Some(fg::PAIR_DENIED));let a=g.begin(ip()).unwrap();assert_eq!(g.beat(a,Some(&c),None),Some(fg::PAIR_OK));assert!(!g.check(A,other()));}
    #[test] fn one_binding_per_session(){let mut g=Gate::default();let a=pair(&mut g,A,ip());let c=g.challenge(B,ip()).unwrap();assert_eq!(g.beat(a,Some(&c),None),Some(fg::PAIR_DENIED));assert!(!g.check(B,ip()));}
    #[test] fn expired_heartbeat_isolated(){let mut g=Gate::default();let a=pair(&mut g,A,ip());pair(&mut g,B,ip());g.sessions.get_mut(&a).unwrap().last=Instant::now()-fg::SESSION_TIMEOUT;assert_eq!(g.player_status(A),"EXPIRED");assert_eq!(g.beat(a,None,None),None);assert!(g.check(B,ip()));}
    #[test] fn connection_expiry_not_revived(){let mut g=Gate::default();let a=pair(&mut g,A,ip());g.sessions.get_mut(&a).unwrap().bound_seen=Some(Instant::now()-CONNECTION_TTL);assert_eq!(g.beat(a,None,None),Some(fg::PAIR_NONE));g.refresh_connection(A,ip());assert!(!g.check(A,ip()));assert_eq!(g.player_status(A),"EXPIRED");}
    #[test] fn stale_challenge_rejected(){let mut g=Gate::default();let c=g.challenge(A,ip()).unwrap();g.pending.get_mut(A).unwrap().created=Instant::now()-CHALLENGE_TTL;let a=g.begin(ip()).unwrap();assert_eq!(g.beat(a,Some(&c),None),Some(fg::PAIR_DENIED));}
    #[test] fn fresh_reconnect_not_old_worker(){let mut g=Gate::default();let a=pair(&mut g,A,ip());g.end(a);let b=pair(&mut g,B,ip());g.end(a);assert!(g.check(B,ip()));assert!(!g.check(A,ip()));assert_ne!(a,b);}
    #[test] fn limit_and_release(){let mut g=Gate::default();let ids:Vec<_>=(0..MAX_SESSIONS).map(|_|g.begin(ip()).unwrap()).collect();assert!(g.begin(ip()).is_none());g.end(ids[0]);assert!(g.begin(ip()).is_some());}
    #[test] fn telemetry_never_authorizes(){let mut g=Gate::default();let a=g.begin(ip()).unwrap();g.observe_endpoint(A,ip(),27005);g.beat(a,None,Some(vec![27005]));assert_eq!(g.native_status(A),"ENDPOINT_MATCH");assert!(!g.check(A,ip()));assert_eq!(g.player_status(A),"NOT_BOUND");let b=g.begin(ip()).unwrap();g.beat(b,None,Some(vec![27005]));assert_eq!(g.native_status(A),"AMBIGUOUS");}
    #[test] fn loopback_wire_shape(){let mut g=Gate::default();let reply=g.handle(&format!("NEW {A} {} {C}",ip())).unwrap();let code=reply.split_whitespace().last().unwrap();let a=g.begin(ip()).unwrap();assert_eq!(g.beat(a,Some(code),None),Some(fg::PAIR_OK));assert_eq!(g.handle(&format!("CHECK {A} {} {C}",ip())).unwrap(),format!("NO {A} {C}"));g.end(a);assert_eq!(g.handle(&format!("CHECK {A} {} {C}",ip())).unwrap(),format!("NO {A} {C}"));assert!(g.handle("CHECK invalid 127.0.0.1 bad").is_none());}
    #[test] fn valid_check_renews_only_its_owner(){let mut g=Gate::default();let a=pair(&mut g,A,ip());let b=pair(&mut g,B,ip());let earlier=Instant::now()-Duration::from_secs(4);g.sessions.get_mut(&a).unwrap().bound_seen=Some(earlier);g.sessions.get_mut(&b).unwrap().bound_seen=Some(earlier);g.refresh_connection(A,other());assert_eq!(g.sessions[&a].bound_seen,Some(earlier));g.refresh_connection(A,ip());assert!(g.sessions[&a].bound_seen.unwrap()>earlier);assert_eq!(g.sessions[&b].bound_seen,Some(earlier));}
    #[test] fn concurrent_pair_consumes_once(){let mut g=Gate::default();let code=g.challenge(A,ip()).unwrap();let a=g.begin(ip()).unwrap();let b=g.begin(ip()).unwrap();let g=Arc::new(Mutex::new(g));let barrier=Arc::new(std::sync::Barrier::new(2));let handles:Vec<_>=[a,b].into_iter().map(|sid|{let g=g.clone();let code=code.clone();let barrier=barrier.clone();std::thread::spawn(move||{barrier.wait();g.lock().unwrap().beat(sid,Some(&code),None).unwrap()})}).collect();let results:Vec<_>=handles.into_iter().map(|h|h.join().unwrap()).collect();assert_eq!(results.iter().filter(|&&r|r==fg::PAIR_OK).count(),1);assert_eq!(results.iter().filter(|&&r|r==fg::PAIR_DENIED).count(),1);assert_eq!(g.lock().unwrap().sessions.values().filter(|s|s.bound.as_deref()==Some(A)).count(),1);}

    #[test]fn lab08_bound_once_and_correlated(){
        let mut g=approved_gate();let sid=g.begin(ip()).unwrap();
        let r=lr::Report{stage:lr::OBSERVED,profile:ir::STEAM,age_secs:0,manifest:[42;32],counts:[13,13,13,0,0,0,0]};
        assert_eq!(g.record_loaded(sid,lr::Frame::Report(r)),lr::ACK_REJECTED);
        let code=g.challenge(A,ip()).unwrap();assert_eq!(g.beat(sid,Some(&code),None),Some(fg::PAIR_OK));
        let b=pair(&mut g,B,ip());assert_eq!(g.record_loaded(sid,lr::Frame::Report(r)),lr::ACK_REJECTED);
        assert_eq!(g.record_integrity(sid,ir::Frame::Report(sample(1))),ir::ACK_RECORDED);
        let mut wrong=r;wrong.manifest=[99;32];assert_eq!(g.record_loaded(sid,lr::Frame::Report(wrong)),lr::ACK_REJECTED);
        assert_eq!(g.record_loaded(sid,lr::Frame::Report(r)),lr::ACK_RECORDED);
        assert_eq!(g.loaded_snapshot(A),[8,1,0,13,0,13,0,13,0,0,0,0,0,0,0,0]);
        assert_eq!(g.record_loaded(sid,lr::Frame::Report(r)),lr::ACK_REJECTED);assert_eq!(g.loaded_snapshot(B)[0],3);
        assert!(!g.check(A,ip())&&g.check(B,ip()));g.end(sid);assert_eq!(g.loaded_snapshot(A)[0],1);
        let c=pair(&mut g,C,ip());assert_eq!(g.loaded_snapshot(C)[0],3);assert_eq!(g.record_loaded(sid,lr::Frame::Report(r)),lr::ACK_REJECTED);
        assert_eq!(g.record_loaded(c,lr::Frame::Report(lr::Report::unavailable(ir::STEAM))),lr::ACK_RECORDED);assert_eq!(g.loaded_snapshot(C)[0],4);assert!(g.check(C,ip()));g.end(b);
    }
    #[test]fn lab08_incomplete_and_expiry(){let mut g=approved_gate();let a=pair(&mut g,A,ip());g.record_integrity(a,ir::Frame::Report(sample(1)));let r=lr::Report{stage:lr::OBSERVED,profile:ir::STEAM,age_secs:0,manifest:[42;32],counts:[13,12,12,0,0,1,0]};assert_eq!(g.record_loaded(a,lr::Frame::Report(r)),lr::ACK_RECORDED);assert_eq!(g.loaded_snapshot(A)[0],6);assert!(g.check(A,ip()));g.sessions.get_mut(&a).unwrap().bound_seen=Some(Instant::now()-CONNECTION_TTL);assert_eq!(g.loaded_snapshot(A)[0],2);}
    #[test]fn resource_once_and_isolation(){let mut g=Gate::default();let a=g.begin(ip()).unwrap();let r=rr::Report::marker(rr::SCANNING,1);assert_eq!(g.record_resource(a,rr::Frame::Report(r)),rr::ACK_REJECTED);let code=g.challenge(A,ip()).unwrap();assert_eq!(g.beat(a,Some(&code),None),Some(fg::PAIR_OK));let b=pair(&mut g,B,ip());assert_eq!(g.record_resource(a,rr::Frame::Report(r)),rr::ACK_RECORDED);assert_eq!(g.resource_status(A),"SCANNING");assert_eq!(g.resource_status(B),"NO_REPORT");assert_eq!(g.record_resource(a,rr::Frame::Report(rr::Report::marker(rr::UNAVAILABLE,1))),rr::ACK_RECORDED);assert_eq!(g.record_resource(a,rr::Frame::Report(r)),rr::ACK_REJECTED);assert!(!g.check(A,ip())&&g.check(B,ip()));g.end(a);let c=pair(&mut g,C,ip());assert_eq!(g.resource_status(C),"NO_REPORT");assert_eq!(g.record_resource(a,rr::Frame::Report(r)),rr::ACK_REJECTED);assert!(g.check(C,ip()));assert_ne!(a,c);}
    #[test]fn resource_expiry_and_invalid_no_policy(){let mut g=Gate::default();let a=pair(&mut g,A,ip());assert_eq!(g.record_resource(a,rr::Frame::Invalid),rr::ACK_REJECTED);assert!(g.check(A,ip()));g.sessions.get_mut(&a).unwrap().bound_seen=Some(Instant::now()-CONNECTION_TTL);assert!(!g.resource_bound(a));assert_eq!(g.record_resource(a,rr::Frame::Report(rr::Report::marker(rr::SCANNING,1))),rr::ACK_REJECTED);assert_eq!(g.resource_status(A),"EXPIRED");assert!(!g.check(A,ip()));}

    fn sample(n:u64)->ir::Report{ir::Report{sample:n,age_secs:0,profile:ir::STEAM,reference:ir::SIGNED,manifest:[42;32],counts:[13,0,0,0]}}
    fn approved_gate()->Gate{Gate::with_approved([(ir::STEAM,[42;32])].into_iter().collect())}
    #[test]fn report_registry(){let h=ir::hex(&[42;32]);let line=format!("steam {h}");assert!(parse_approved(&line).unwrap().contains(&(ir::STEAM,[42;32])));assert!(parse_approved(&format!("{line}\n{line}")).is_err());assert!(parse_approved("steam bad").is_err());}
    #[test]fn report_before_pair_denied(){let mut g=approved_gate();let a=g.begin(ip()).unwrap();assert_eq!(g.record_integrity(a,ir::Frame::Report(sample(1))),ir::ACK_REJECTED);assert_eq!(g.integrity_status(A),"NOT_BOUND");assert!(!g.check(A,ip()));}
    #[test]fn report_duplicate_and_old(){let mut g=approved_gate();let a=pair(&mut g,A,ip());assert_eq!(g.record_integrity(a,ir::Frame::Report(sample(2))),ir::ACK_RECORDED);let t=g.sessions[&a].integrity.as_ref().unwrap().received;for n in [1,2]{assert_eq!(g.record_integrity(a,ir::Frame::Report(sample(n))),ir::ACK_REJECTED);}assert_eq!(g.sessions[&a].integrity.as_ref().unwrap().received,t);assert_eq!(g.integrity_status(A),"REPORTED_MATCH");}
    #[test]fn report_isolation_reconnect(){let mut g=approved_gate();let a=pair(&mut g,A,ip());let b=pair(&mut g,B,ip());g.record_integrity(a,ir::Frame::Report(sample(1)));assert_eq!(g.integrity_status(A),"REPORTED_MATCH");assert_eq!(g.integrity_status(B),"NO_REPORT");g.end(a);let c=pair(&mut g,C,ip());assert_eq!(g.integrity_status(A),"NOT_BOUND");assert_eq!(g.integrity_status(C),"NO_REPORT");assert_eq!(g.record_integrity(a,ir::Frame::Report(sample(2))),ir::ACK_REJECTED);assert!(g.check(B,ip())&&g.check(C,ip()));g.record_integrity(b,ir::Frame::Report(sample(1)));assert_eq!(g.integrity_status(B),"REPORTED_MATCH");}
    #[test]fn report_snapshot_retained_not_renewed(){let mut g=approved_gate();let a=pair(&mut g,A,ip());let mut r=sample(1);r.age_secs=80;g.record_integrity(a,ir::Frame::Report(r));g.sessions.get_mut(&a).unwrap().integrity.as_mut().unwrap().received=Instant::now()-Duration::from_secs(10);g.beat(a,None,None);assert_eq!(g.integrity_status(A),"REPORTED_MATCH");assert_eq!(g.record_integrity(a,ir::Frame::Report(r)),ir::ACK_REJECTED);assert!(g.check(A,ip()));}
    #[test]fn snapshot_does_not_accept_old_arrival(){let mut g=approved_gate();let a=pair(&mut g,A,ip());let mut r=sample(1);r.age_secs=ir::MAX_AGE_SECS;assert_eq!(g.record_integrity(a,ir::Frame::Report(r)),ir::ACK_REJECTED);assert_eq!(g.integrity_status(A),"NO_REPORT");assert!(g.check(A,ip()));}
    #[test]fn report_classification(){let mut g=approved_gate();let a=pair(&mut g,A,ip());let mut r=sample(1);r.manifest=[99;32];g.record_integrity(a,ir::Frame::Report(r));assert_eq!(g.integrity_status(A),"UNAPPROVED");r.sample=2;r.reference=ir::OBSERVED;g.record_integrity(a,ir::Frame::Report(r));assert_eq!(g.integrity_status(A),"OBSERVED");r=sample(3);r.counts=[12,1,0,0];g.record_integrity(a,ir::Frame::Report(r));assert_eq!(g.integrity_status(A),"REPORTED_DIFFERENT");r.sample=4;r.counts=[12,0,0,1];g.record_integrity(a,ir::Frame::Report(r));assert_eq!(g.integrity_status(A),"REPORTED_INCOMPLETE");r.sample=5;r.reference=ir::UNAVAILABLE;r.manifest=[0;32];r.counts=[0;4];g.record_integrity(a,ir::Frame::Report(r));assert_eq!(g.integrity_status(A),"UNAVAILABLE");assert!(g.check(A,ip()));}
    #[test]fn report_invalid_does_not_change_access(){let mut g=approved_gate();let a=pair(&mut g,A,ip());assert_eq!(g.record_integrity(a,ir::Frame::Invalid),ir::ACK_REJECTED);assert_eq!(g.record_integrity(a,ir::Frame::Empty),ir::ACK_NONE);let mut r=sample(1);r.counts=[0;4];assert_eq!(g.record_integrity(a,ir::Frame::Report(r)),ir::ACK_REJECTED);assert_eq!(g.integrity_status(A),"NO_REPORT");assert!(g.check(A,ip()));}
    #[test]fn report_expired_connection_not_renewed(){let mut g=approved_gate();let a=pair(&mut g,A,ip());g.sessions.get_mut(&a).unwrap().bound_seen=Some(Instant::now()-CONNECTION_TTL);assert_eq!(g.record_integrity(a,ir::Frame::Report(sample(1))),ir::ACK_REJECTED);assert_eq!(g.integrity_status(A),"EXPIRED");assert!(!g.check(A,ip()));}

}

#[cfg(all(test,unix))]
#[path="tls_lab.rs"] mod tls_lab;

fn evaluate(s:&Session,approved:&Approved,e:d3::Evidence,invalid:bool)->D{
    if s.decision.denied(){return s.decision;}
    if invalid{return D::Invalid;}
    if e.windows!=d3::WINDOWS{return D::Windows;}
    if e.runtime==d3::MEMORY{return D::Memory;}
    if e.runtime==d3::MODULE{return D::Module;}
    let Some(start)=s.paired_at else{return D::Pending;};
    if !Gate::heartbeat_fresh(s)||!Gate::connection_fresh(s){return D::Timeout;}
    if s.decision==D::Pending && start.elapsed()>=Duration::from_secs(30){return D::Timeout;}
    let waiting=if s.decision==D::Ready{D::Continuity}else{D::Pending};
    let Some(i)=s.integrity.as_ref().map(|v|v.report) else{return waiting;};
    if i.reference!=ir::SIGNED||!approved.contains(&(i.profile,i.manifest))||
       i.counts[1..]!=[0,0,0]||!ir::valid(&i){return D::Profile;}
    let Some(l)=s.loaded else{return waiting;};
    if !l.valid()||l.stage!=lr::OBSERVED||l.profile!=i.profile||l.manifest!=i.manifest||
       l.counts[3..]!=[0,0,0,0]{return D::Loaded;}
    match e.runtime{
        d3::CURRENT|d3::PARTIAL=>D::Ready,
        d3::STARTING|d3::STALE=>waiting,
        _=>D::Invalid,
    }
}

#[cfg(test)]
mod d3_tests {
    use super::*;
    #[cfg(target_os = "linux")]
    include!("d4_revocation.rs");
    include!("central_gate.rs");
    include!("tests34.rs");
    const OK:d3::Evidence=d3::Evidence{windows:255,runtime:d3::CURRENT};
    fn setup(profile:u8)->(Gate,u64,IpAddr,String){
        let ip="127.0.0.1".parse().unwrap();
        let id="a".repeat(32);
        let mut g=Gate::with_approved([(profile,[7;32])].into());
        let sid=g.begin(ip).unwrap();
        let code=g.challenge(&id,ip).unwrap();
        assert_eq!(g.beat(sid,Some(&code),None),Some(fg::PAIR_OK));
        assert!(!g.check(&id,ip));
        assert_eq!(g.native_step(&id,ip,1234,true).unwrap()[0],3);
        assert_eq!(g.decide(sid,OK,false),D::Pending);
        let n=ir::total(profile).unwrap();
        let disk=ir::Report{sample:1,age_secs:1,profile,reference:ir::SIGNED,manifest:[7;32],counts:[n as u8,0,0,0]};
        assert_eq!(g.record_integrity(sid,ir::Frame::Report(disk)),ir::ACK_RECORDED);
        assert_eq!(g.decide(sid,OK,false),D::Pending);
        let loaded=lr::Report{profile,stage:lr::OBSERVED,age_secs:1,manifest:[7;32],counts:[n,n,n,0,0,0,0]};
        assert_eq!(g.record_loaded(sid,lr::Frame::Report(loaded)),lr::ACK_RECORDED);
        (g,sid,ip,id)
    }
    #[test]fn both_profiles_and_revocation(){
        for p in [ir::STEAM,ir::GOLD]{
            let (mut g,s,ip,id)=setup(p);
            assert_eq!(g.decide(s,d3::Evidence{runtime:d3::PARTIAL,..OK},false),D::Ready);
            assert!(g.check(&id,ip));
            assert_eq!(g.native_step(&id,ip,1234,true).unwrap()[0],2);
            g.native_revoke(&id);
            assert!(!g.check(&id,ip));
            assert_eq!(g.decide(s,OK,false),D::Invalid);
        }
    }
    #[test]
    fn d7_lease_loss_and_replacement_do_not_cross_profiles() {
        for (first, second) in [(ir::STEAM, ir::GOLD), (ir::GOLD, ir::STEAM)] {
            let (mut g, keep, ip, other) = setup(first);
            g.approved.insert((second, [8;32]));
            assert_eq!(g.decide(keep, OK, false), D::Ready);
            let id = "b".repeat(32);
            let sid = g.begin(ip).unwrap();
            let challenge = g.challenge(&id, ip).unwrap();
            assert_eq!(g.beat(sid, Some(&challenge), None), Some(fg::PAIR_OK));
            let n = ir::total(second).unwrap();
            let disk = ir::Report { sample:1, age_secs:1, profile:second, reference:ir::SIGNED,
                manifest:[8;32], counts:[n as u8,0,0,0] };
            let modules = lr::Report { profile:second, stage:lr::OBSERVED, age_secs:1,
                manifest:[8;32], counts:[n,n,n,0,0,0,0] };
            assert_eq!(g.record_integrity(sid, ir::Frame::Report(disk)), ir::ACK_RECORDED);
            assert_eq!(g.record_loaded(sid, lr::Frame::Report(modules)), lr::ACK_RECORDED);
            assert_eq!(g.decide(sid, OK, false), D::Ready);
            assert!(g.check(&id, ip) && g.check(&other, ip));
            // Same cleanup that server::Lease performs after a failed certificate recheck.
            g.end(sid);
            assert_eq!(g.native_step(&id, ip, 1235, false).unwrap()[0], 3);
            assert_eq!(g.beat(sid, None, None), None);
            assert_eq!(g.decide(sid, OK, false), D::Invalid);
            let replacement = g.begin(ip).unwrap();
            assert_eq!(g.beat(replacement, Some(&challenge), None), Some(fg::PAIR_DENIED));
            let fresh = g.challenge(&id, ip).unwrap();
            assert_eq!(g.beat(replacement, Some(&fresh), None), Some(fg::PAIR_OK));
            assert_eq!(g.decide(replacement, OK, false), D::Pending);
            assert!(!g.check(&id, ip));
            assert_eq!(g.native_step(&other, ip, 1234, false).unwrap()[0], 2);
            assert_eq!(g.decide(keep, OK, false), D::Ready);
        }
    }
    #[test]fn denial_cannot_recover_in_place(){
        for (runtime,d) in [(d3::MEMORY,D::Memory),(d3::MODULE,D::Module),(d3::STALE,D::Continuity),(d3::STARTING,D::Continuity)]{
            let (mut g,s,ip,id)=setup(ir::GOLD);
            assert_eq!(g.decide(s,OK,false),D::Ready);
            assert_eq!(g.decide(s,d3::Evidence{runtime,..OK},false),d);
            assert_eq!(g.decide(s,OK,false),d);
            assert!(!g.check(&id,ip));
            assert_eq!(g.native_step(&id,ip,1234,true).unwrap()[0],4);
        }
    }
    #[test]fn no_unknown_windows_or_invalid_reports(){
        for i in 0..8{
            let (mut g,s,_,_)=setup(ir::STEAM);
            assert_eq!(g.decide(s,d3::Evidence{windows:255^(1<<i),..OK},false),D::Windows);
        }
        let (mut g,s,_,_)=setup(ir::STEAM);
        assert_eq!(g.decide(s,OK,true),D::Invalid);
    }
    #[test]fn missing_timeout_and_mismatch(){
        let (mut g,s,_,_)=setup(ir::GOLD);
        g.sessions.get_mut(&s).unwrap().paired_at=Some(Instant::now()-Duration::from_secs(31));
        assert_eq!(g.decide(s,OK,false),D::Timeout);
        let (mut g,s,_,_)=setup(ir::STEAM);
        g.approved.clear();
        assert_eq!(g.decide(s,OK,false),D::Profile);
        let (mut g,s,_,_)=setup(ir::STEAM);
        g.sessions.get_mut(&s).unwrap().loaded.as_mut().unwrap().counts[6]=1;
        assert_eq!(g.decide(s,OK,false),D::Loaded);
    }
}

include!("evidence34.rs");
