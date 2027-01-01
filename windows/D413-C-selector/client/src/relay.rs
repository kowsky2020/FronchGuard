// LAB only: explicit loopback relay. No injection, no game memory, no packet decoding.
use crate::game::Game;
use fronchguard_protocol as fg;
use rustls::{ClientConfig,ClientConnection,StreamOwned,pki_types::ServerName};
use std::{error::Error, io, net::{IpAddr,Ipv4Addr,SocketAddr,TcpStream,UdpSocket}, sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}, thread,time::{Duration,Instant}};
type Result<T>=std::result::Result<T,Box<dyn Error>>;
struct Relay {
    port:u16, stop:Arc<AtomicBool>, worker:Option<thread::JoinHandle<io::Result<()>>>,
    latest:Arc<Mutex<Option<Vec<u8>>>>,
    probe_socket:UdpSocket, proof_source:SocketAddr,
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true,Ordering::Relaxed);
        if let Some(t)=self.worker.take(){ match t.join() { Ok(Err(e))=>eprintln!("RELAY error: {e}"), Err(_)=>eprintln!("RELAY worker panicked"), _=>{} } }
    }
}
fn challenge_context(bytes:&[u8])->Option<Vec<u8>> {
    let text=std::str::from_utf8(bytes).ok()?;
    let mut parts=text.split(' ');
    if parts.next()? != "FGD2" { return None; }
    let context=fg::proof_context(parts.next()?,parts.next()?)?;
    if parts.next().is_some() { return None; }
    Some(context)
}
impl Relay {
    fn start(pid:u32,auth:SocketAddr)->io::Result<Self> {
        if !auth.is_ipv4() { return Err(io::Error::other("IPv4 LAB only")); }
        let local=UdpSocket::bind((Ipv4Addr::LOCALHOST,fg::PROOF_RELAY_PORT))?;
        let upstream=UdpSocket::bind((Ipv4Addr::UNSPECIFIED,0))?;
        let port=upstream.local_addr()?.port();
        local.set_nonblocking(true)?; upstream.set_nonblocking(true)?;
        // Clone shares the same bound UDP endpoint; only the worker reads it.
        let probe_socket=upstream.try_clone()?;
        let server=SocketAddr::new(auth.ip(),fg::GAME_PORT);
        let proof_source=SocketAddr::new(auth.ip(),fg::PROOF_UDP_PORT);
        let stop=Arc::new(AtomicBool::new(false)); let flag=stop.clone();
        let latest=Arc::new(Mutex::new(None)); let inbox=latest.clone();
        let worker=thread::Builder::new().name("fg-lab-relay".into()).spawn(move || {
            let mut peer:Option<SocketAddr>=None; let mut buf=[0u8;65536];
            let mut checked=Instant::now();
            while !flag.load(Ordering::Relaxed) {
                // Pin a single local endpoint belonging to the supervised PID; recheck ownership.
                if checked.elapsed()>=Duration::from_secs(1) {
                    if let Some(p)=peer {
                        let ports=crate::udp_ports::owned_ports(pid,IpAddr::V4(Ipv4Addr::LOCALHOST))?;
                        if !ports.contains(&p.port()) { return Err(io::Error::other("local game socket ownership lost")); }
                    }
                    checked=Instant::now();
                }
                let mut activity=false;
                for _ in 0..64 {
                    match local.recv_from(&mut buf) {
                        Ok((n,src)) => {
                            activity=true;
                            if !src.ip().is_loopback() { continue; }
                            if peer.is_none() {
                                let ports=crate::udp_ports::owned_ports(pid,IpAddr::V4(Ipv4Addr::LOCALHOST))?;
                                if !ports.contains(&src.port()) { continue; }
                                peer=Some(src);
                                println!("RELAY local game socket accepted: {src}");
                            }
                            if peer==Some(src) { let _=upstream.send_to(&buf[..n],server); }
                        }
                        Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
                        Err(e)=>return Err(e),
                    }
                }
                for _ in 0..64 {
                    match upstream.recv_from(&mut buf) {
                        Ok((n,src)) => {
                            activity=true;
                            if src==server { if let Some(p)=peer { let _=local.send_to(&buf[..n],p); } }
                            else if src==proof_source && peer.is_some() {
                                if let Some(context)=challenge_context(&buf[..n]) {
                                    if let Ok(mut value)=inbox.lock() { *value=Some(context); }
                                    println!("PATH challenge received (UDP)");
                                }
                            }
                        }
                        Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
                        Err(e)=>return Err(e),
                    }
                }
                if !activity { thread::sleep(Duration::from_millis(1)); }
            }
            Ok(())
        })?;
        Ok(Self{port,stop,worker:Some(worker),latest,probe_socket,proof_source})
    }
    fn request(&self,tag:[u8;16])->io::Result<()> {
        let packet=fg::probe_packet(tag);
        let n=self.probe_socket.send_to(&packet,self.proof_source)?;
        if n!=packet.len() { return Err(io::Error::new(io::ErrorKind::WriteZero,"partial UDP request")); }
        Ok(())
    }
    fn take(&self)->Option<Vec<u8>> { self.latest.lock().ok()?.take() }
    fn alive(&self)->bool { self.worker.as_ref().is_some_and(|w| !w.is_finished()) }
}
fn connect(addr:SocketAddr,cfg:Arc<ClientConfig>)->Result<StreamOwned<ClientConnection,TcpStream>> {
    let mut sock=TcpStream::connect_timeout(&addr,Duration::from_secs(3))?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(fg::HEARTBEAT_INTERVAL))?;
    sock.set_write_timeout(Some(fg::HEARTBEAT_INTERVAL))?;
    let mut tls=ClientConnection::new(cfg,ServerName::IpAddress(addr.ip().into()))?;
    while tls.is_handshaking(){ tls.complete_io(&mut sock)?; }
    let mut stream=StreamOwned::new(tls,sock);
    fg::write_version(&mut stream,fg::PROOF_REQUEST_VERSION)?;
    if fg::read_status(&mut stream)?!=fg::ACCEPTED { return Err("proof LAB session rejected or busy".into()); }
    Ok(stream)
}
pub fn run(game:&Game,addr:SocketAddr,cfg:Arc<ClientConfig>)->Result<()> {
    let relay=Relay::start(game.pid,addr)?;
    println!("PATH PROOF LAB: relay 127.0.0.1:{} -> {}:{}; upstream UDP {}",fg::PROOF_RELAY_PORT,addr.ip(),fg::GAME_PORT,relay.port);
    println!("LAB ONLY: connect 127.0.0.1:{}; no log; Gate will still deny access",fg::PROOF_RELAY_PORT);
    let mut session=None; let mut seq=0u64; let mut next=Instant::now(); let mut check=Instant::now();
    while game.alive() && relay.alive() {
        if check.elapsed()>=Duration::from_secs(1) {
            if !matches!(Game::find(),Ok(Some(g)) if g.pid==game.pid && g.created==game.created){ return Err("supervision lost".into()); }
            check=Instant::now();
        }
        if Instant::now()>=next {
            if session.is_none() {
                let _=relay.take();
                match connect(addr,cfg.clone()) {
                    Ok(s)=>{ session=Some(s); seq=0; println!("AUTHENTICATED (mTLS v5; requested path proof only)"); },
                    Err(e)=>{ eprintln!("AUTH unavailable: {e}"); next=Instant::now()+Duration::from_secs(2); continue; }
                }
            }
            let s=session.as_mut().unwrap();
            let result=(||->Result<()> {
                let answer=if let Some(context)=relay.take() {
                    let data=s.conn.export_keying_material([0u8;16],fg::PROOF_LABEL,Some(&context))?;
                    Some(fg::hex16(data))
                } else { None };
                seq=seq.checked_add(1).ok_or("sequence exhausted")?;
                // Send from the game relay socket before the matching TLS heartbeat.
                let tag=s.conn.export_keying_material([0u8;16],fg::PROBE_LABEL,Some(&seq.to_be_bytes()))?;
                match relay.request(tag) {
                    Ok(())=>println!("PATH UDP request sent; heartbeat {seq}"),
                    Err(e)=>eprintln!("PATH UDP request failed; heartbeat {seq}: {e}"),
                }
                fg::write_sequence(s,seq)?; fg::write_pair(s,answer.as_deref())?; fg::write_udp_ports(s,&[relay.port])?;
                if fg::read_sequence(s)?!=seq { return Err("invalid ACK sequence".into()); }
                match (fg::read_status(s)?,answer.is_some()) {
                    (fg::PAIR_NONE,false)=>println!("PATH PROOF waiting; heartbeat {seq}"),
                    (fg::PAIR_OK,true)=>println!("PATH PROOF accepted (diagnostic only); heartbeat {seq}"),
                    (fg::PAIR_DENIED,true)=>println!("PATH PROOF rejected; heartbeat {seq}"),
                    _=>return Err("invalid proof ACK".into()),
                }
                Ok(())
            })();
            if let Err(e)=result { eprintln!("PATH session lost: {e}"); session=None; next=Instant::now()+Duration::from_secs(2); }
            else { next=Instant::now()+fg::HEARTBEAT_INTERVAL; }
        }
        thread::sleep(Duration::from_millis(100));
    }
    drop(session);
    if game.alive() && !relay.alive() { return Err("relay stopped; session released".into()); }
    Ok(())
}
