mod gate;
mod embedded;
mod universal_trust;
mod trust;
mod central_guard;
mod native_fetch;
use trust::ServerTrust;
use fronchguard_protocol as fg;
use fg::integrity_report as ir;
use fg::resource_report as rr;
use fg::loaded_report as lr;
use fg::admission as d3;
use rustls::{ServerConnection, StreamOwned};
use std::{error::Error, fs::File, io::Read, net::{TcpListener, TcpStream, UdpSocket}, path::Path, sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, thread, time::Instant};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_WORKERS: usize = 16;
struct Worker(Arc<AtomicUsize>);
impl Drop for Worker { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }
struct Lease(gate::SessionId, Arc<Mutex<gate::Gate>>);
impl Drop for Lease { fn drop(&mut self) { if let Ok(mut g)=self.1.lock(){g.end(self.0);} } }
fn config(dir: &Path) -> Result<ServerTrust> { ServerTrust::load(dir) }
fn serve(mut sock: TcpStream, cfg: Arc<ServerTrust>, gate: Arc<Mutex<gate::Gate>>) -> Result<()> {
    sock.set_read_timeout(Some(fg::AUTH_GRACE_PERIOD))?;
    sock.set_write_timeout(Some(fg::AUTH_GRACE_PERIOD))?;
    let mut tls = ServerConnection::new(cfg.tls_config()?)?;
    while tls.is_handshaking() { tls.complete_io(&mut sock)?; }
    let peer = tls.peer_certificates().and_then(|v|v.first()).ok_or("missing TLS client certificate")?.clone();
    cfg.recheck(&peer)?;
    let central=cfg.central_guard(peer.as_ref())?; central.require()?;
    let mut stream=StreamOwned::new(tls,sock);
    let version=fg::read_version(&mut stream)?;
    if version!=d3::VERSION{fg::write_status(&mut stream,fg::REJECTED)?;return Err("D3 required".into());}
    let mut previous=None;
    let ip=stream.sock.peer_addr()?.ip();
    let sid=gate.lock().map_err(|_|"gate lock poisoned")?.begin(ip);
    let Some(sid)=sid else {fg::write_status(&mut stream,fg::BUSY)?;return Err("lab session capacity reached".into());};
    let _lease=Lease(sid,gate.clone());
    stream.sock.set_read_timeout(Some(fg::SESSION_TIMEOUT))?;
    stream.sock.set_write_timeout(Some(fg::HEARTBEAT_INTERVAL))?;
    fg::write_status(&mut stream,fg::ACCEPTED)?;
    println!("AUTHENTICATED session={sid}; waiting for pairing");
    let mut last=0; let mut last_seen=Instant::now();
    loop {
        let remaining=fg::SESSION_TIMEOUT.saturating_sub(last_seen.elapsed());
        if remaining.is_zero(){return Err("session timeout".into());}
        stream.sock.set_read_timeout(Some(remaining))?;
        let seq=fg::read_sequence(&mut stream)?;
        let pair=fg::read_pair(&mut stream)?;
        let ports=Some(fg::read_udp_ports(&mut stream)?);
        let report=ir::read(&mut stream)?;
        let resource=rr::read(&mut stream)?;
        let loaded=lr::read(&mut stream)?;
        let evidence=d3::Evidence::read(&mut stream)?;
        cfg.recheck(&peer)?;
        central.require()?;
        if !fg::heartbeat_is_fresh(last_seen.elapsed()){return Err("late heartbeat".into());}
        if !fg::sequence_is_next(last,seq){return Err("invalid heartbeat sequence".into());}
        let detail=if let ir::Frame::Report(r)=&report{Some(*r)}else{None};
        let (outcome,ack,diag,resource_ack,bound,loaded_ack,decision)={
            let mut g=gate.lock().map_err(|_|"gate lock poisoned")?;
            let outcome=g.beat(sid,pair.as_deref(),ports).ok_or("expired gate session")?;
            // A report can never establish a binding or refresh the connection lease.
            let ack=if pair.is_some() && !matches!(&report,ir::Frame::Empty){ir::ACK_REJECTED}else{g.record_integrity(sid,report)};
            let resource_ack=if pair.is_some() && resource!=rr::Frame::Empty{rr::ACK_REJECTED}else{g.record_resource(sid,resource)};
            let loaded_ack=if pair.is_some()&&loaded!=lr::Frame::Empty{lr::ACK_REJECTED}else{g.record_loaded(sid,loaded)};
            let decision=g.decide(sid,evidence,ack==ir::ACK_REJECTED||loaded_ack==lr::ACK_REJECTED);
            (outcome,ack,g.session_integrity_status(sid),resource_ack,g.resource_bound(sid),loaded_ack,decision)
        };
        last=seq;last_seen=Instant::now();
        fg::write_sequence(&mut stream,seq)?;fg::write_status(&mut stream,outcome)?;
        if previous!=Some((decision,evidence.runtime)){
            println!("FG_D3 session={sid} seq={seq} decision={decision:?} runtime={} windows={} disk={diag} loaded_ack={loaded_ack} resources_ack={resource_ack}",evidence.runtime,evidence.windows);
            previous=Some((decision,evidence.runtime));
        }
        for byte in [ack,resource_ack,u8::from(bound),loaded_ack,decision as u8]{fg::write_status(&mut stream,byte)?;}
        if decision.denied(){return Err("D3 authorization refused".into());}
        if loaded_ack==lr::ACK_RECORDED{if let lr::Frame::Report(r)=loaded{println!("RTI02 LAB08 RECORDED session={sid} seq={seq} profile={} manifest={} counts={:?} GAME_RUNTIME=UNAVAILABLE (client assertion only)",r.profile,ir::hex(&r.manifest),r.counts);}}
        if loaded_ack==lr::ACK_REJECTED{println!("RTI02 LAB08 REJECTED session={sid} seq={seq} (authorization unchanged)");}
        if resource_ack==rr::ACK_RECORDED{if let rr::Frame::Report(r)=resource{println!("RESOURCE REPORT RECORDED session={sid} seq={seq} profile={} state={} manifest={} counts={:?} bytes={} elapsed_ms={} (client assertion only)",r.profile,r.status(),ir::hex(&r.manifest),r.counts,r.bytes,r.elapsed_ms);}}
        if resource_ack==rr::ACK_REJECTED{println!("RESOURCE REPORT REJECTED session={sid} seq={seq} (authorization unchanged)");}
        if ack==ir::ACK_RECORDED{if let Some(r)=detail{println!("INTEGRITY REPORT RECORDED session={sid} seq={seq} sample={} profile={} reference={} manifest={} counts={:?} state={diag} (connection snapshot; client assertion only)",r.sample,r.profile,r.reference,ir::hex(&r.manifest),r.counts);}}
        if ack==ir::ACK_REJECTED{println!("INTEGRITY REPORT REJECTED session={sid} seq={seq} (authorization unchanged)");}
        if outcome==fg::PAIR_OK{println!("GAME PAIR accepted session={sid} (not integrity)");}
        if outcome==fg::PAIR_DENIED{println!("GAME PAIR rejected session={sid}");}
        // Routine heartbeats are silent. D3 appends a decision after the report acknowledgements.
    }
}
pub fn standalone_main()->Result<()> {
    let args:Vec<String>=std::env::args().collect();
    if !matches!(args.len(),3|4){return Err("usage: fronchguard-auth IP:PORT PKI_DIRECTORY [APPROVED_REGISTRY]".into());}
    let approved=if let Some(path)=args.get(3){let mut text=String::new();File::open(path)?.take(16385).read_to_string(&mut text)?;gate::parse_approved(&text)?}else{gate::Approved::new()};
    let approved_count=approved.len();
    let cfg=Arc::new(config(Path::new(&args[2]))?);
    let listener=TcpListener::bind(&args[1])?;
    let gate=Arc::new(Mutex::new(gate::Gate::with_approved(approved)));
    let local=UdpSocket::bind(("127.0.0.1",fg::GATE_PORT))?;
    let status=UdpSocket::bind(("127.0.0.1",27023))?;
    let g=gate.clone();thread::Builder::new().name("fg-native-status".into()).spawn(move||gate::run_status(status,g))?;
    let g=gate.clone();thread::Builder::new().name("fg-gate".into()).spawn(move||gate::run(local,g))?;
    let workers=Arc::new(AtomicUsize::new(0));
    println!("FronchGuard Auth 0.3.0d.2 RESOURCE REPORTING LAB listening {}; capacity={}; v2/v3/v6/v7; approved={approved_count}",listener.local_addr()?,gate::MAX_SESSIONS);
    for incoming in listener.incoming(){
        let sock=match incoming{Ok(s)=>s,Err(e)=>{eprintln!("accept error: {e}");continue;}};
        if workers.fetch_update(Ordering::SeqCst,Ordering::SeqCst,|n|(n<MAX_WORKERS).then_some(n+1)).is_err(){continue;}
        let worker=Worker(workers.clone());let cfg=cfg.clone();let g=gate.clone();
        let res=thread::Builder::new().spawn(move||{let _worker=worker;if let Err(e)=serve(sock,cfg,g){println!("CONNECTION CLOSED: {e}");}});
        if let Err(e)=res{eprintln!("thread error: {e}");}
    }
    Ok(())
}
