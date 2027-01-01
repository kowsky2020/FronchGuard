use crate::security_events::{record, Event};
use crate::{auto_pair::{Tail,Discovery}, game::{Game, GameJob, SingleInstance}};
use fronchguard_protocol as fg;
use fg::integrity_report as ir;
use fg::resource_report as rr;
use fg::loaded_report as lr;
use fg::admission as d3;
use crate::{resource_job as rj,resource_scan,trust::ClientTrust};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{error::Error, fs::{self}, net::{SocketAddr, TcpStream}, path::Path, sync::{Arc, atomic::{AtomicBool, Ordering}}, thread, time::{Duration, Instant}};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const POLL: Duration = Duration::from_millis(200);
const RETRY: Duration = Duration::from_secs(2);
fn config(dir: &Path) -> Result<ClientTrust> { ClientTrust::load(dir) }
fn worker_intact()->bool {
    if crate::native_protection::continuous(){return true;}
    record(Event::WORKER_PROTECTION_LOST);
    eprintln!("SUPERVISION LOST: Worker policy no longer confirmed");
    false
}

// Local validation only. Never take a credential location from launch arguments.
fn worker_trust(root:&Path) -> Result<ClientTrust> {
    #[cfg(feature="a4-local")]
    if let Some(installation)=option_env!("FG_A4_INSTALLATION"){
        let installed=Path::new(installation);
        if !installed.is_absolute(){return Err("absolute A4 installation required".into());}
        return config(&installed.join("pki/client"));
    }
    config(&root.join("pki/client"))
}
#[path="session_ack.rs"]
mod session_ack;
struct Session { ready:bool, last_ack: Instant, trust: Arc<ClientTrust>, peer: rustls::pki_types::CertificateDer<'static>, ip: std::net::IpAddr, stream: StreamOwned<ClientConnection, TcpStream>, seq: u64, next: Instant, paired: bool, last_report:u64, resource_started:bool, resource_marker_sent:bool, loaded_sent:bool }
impl Session {
    fn connect(addr: SocketAddr, cfg: Arc<ClientTrust>) -> Result<Self> {
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        sock.set_nodelay(true)?;
        sock.set_read_timeout(Some(fg::HEARTBEAT_INTERVAL))?;
        sock.set_write_timeout(Some(fg::HEARTBEAT_INTERVAL))?;
        let mut tls = ClientConnection::new(cfg.current_config()?, ServerName::IpAddress(addr.ip().into()))?;
        while tls.is_handshaking() { tls.complete_io(&mut sock)?; }
        let peer = tls.peer_certificates().and_then(|v|v.first()).ok_or("missing TLS server certificate")?.clone();
        cfg.recheck(&peer, addr.ip())?;
        let mut stream = StreamOwned::new(tls, sock);
        fg::write_version(&mut stream, if cfg!(feature="d3"){d3::VERSION}else{lr::VERSION})?;
        match fg::read_status(&mut stream)? {
            fg::ACCEPTED => println!("AUTHENTICATED (mTLS; NOT game integrity)"),
            fg::BUSY => return Err("lab session busy; retrying".into()),
            _ => return Err("session rejected".into()),
        }
        Ok(Self { ready:false, last_ack: Instant::now(), trust: cfg, peer, ip: addr.ip(), stream, seq: 0, next: Instant::now(), paired: false, last_report:0,resource_started:false,resource_marker_sent:false,loaded_sent:false })
    }
    fn beat(&mut self, code: Option<&str>, ports: &[u16], report:Option<ir::Report>,resource:Option<rr::Report>,loaded:Option<lr::Report>,evidence:d3::Evidence) -> Result<(bool,bool,u8)> {
        session_ack::fresh(self.last_ack.elapsed())?;
        self.trust.recheck(&self.peer, self.ip)?;
        self.seq = self.seq.checked_add(1).ok_or("sequence exhausted")?;
        fg::write_sequence(&mut self.stream, self.seq)?;
        fg::write_pair(&mut self.stream, code)?;
        fg::write_udp_ports(&mut self.stream, ports)?;
        ir::write(&mut self.stream,report.as_ref())?;
        rr::write(&mut self.stream,resource.as_ref())?;
        lr::write(&mut self.stream,loaded.as_ref())?;
        if cfg!(feature="d3"){evidence.write(&mut self.stream)?;}
        let response=session_ack::Request{seq:self.seq,pairing:code.is_some(),paired:self.paired,
            integrity:report.is_some(),resources:resource.is_some(),loaded:loaded.is_some()}.read(&mut self.stream)?;
        let decision=if cfg!(feature="d3"){
            d3::Decision::read(&mut self.stream,response.bound)?
        }else if response.bound{d3::Decision::Ready}else{d3::Decision::Pending};
        session_ack::fresh(self.last_ack.elapsed())?;
        if decision.denied() || (self.ready && response.bound && decision!=d3::Decision::Ready){
            eprintln!("FG D3 DENIED {decision:?}");
            record(Event::D3_ADMISSION_DENIED);
            return Err("server declined admission".into());
        }
        self.last_ack=Instant::now();
        let status=response.pair;
        match status {
            fg::PAIR_NONE if code.is_none() => {},
            fg::PAIR_OK if code.is_some() => { self.paired = true; if response.bound && decision==d3::Decision::Pending{println!("FG D3 PENDING");} },
            fg::PAIR_DENIED if code.is_some() => println!("GAME PAIR rejected; bounded retry pending"),
            _ => return Err("invalid pairing ACK".into()),
        }
        let ack=response.integrity;
        match (report,ack){
            (None,ir::ACK_NONE)=>{},
            (Some(r),ir::ACK_RECORDED|ir::ACK_REJECTED)=>{self.last_report=r.sample;println!("INTEGRITY REPORT {} sample={}",if ack==ir::ACK_RECORDED{"RECORDED"}else{"REJECTED"},r.sample);},
            _=>return Err("invalid integrity report ACK".into()),
        }
        let resource_ack=response.resources;
        let bound=response.bound;
        let loaded_ack=response.loaded;
        match (loaded,loaded_ack){
            (None,lr::ACK_NONE)=>{},
            (Some(r),lr::ACK_RECORDED|lr::ACK_REJECTED)=>{self.loaded_sent=true;println!("RTI02 LAB08 REPORT {} counts={:?}",if loaded_ack==lr::ACK_RECORDED{"RECORDED"}else{"REJECTED"},r.counts);},
            _=>return Err("invalid loaded report ACK".into()),
        }
        if bound && decision==d3::Decision::Ready {
            if !self.ready {
                self.ready=true;
                if cfg!(feature="d3"){record(Event::D3_READY);}
                println!("GAME PAIR accepted; server binding confirmed");
            }
            println!("HEARTBEAT ACK seq={}", self.seq);
        }
        self.next = Instant::now() + fg::HEARTBEAT_INTERVAL;
        Ok((status == fg::PAIR_OK,bound,resource_ack))
    }
}
fn play(windows:u8,scans:crate::module_audit::ScanState,game: &Game, job:&GameJob, mut tail: Option<Tail>, cfg: Arc<ClientTrust>, stop: &AtomicBool, root:&Path,mode:crate::launcher::Mode) -> Result<()> {
    let mut session: Option<Session> = None;
    let mut resources=rj::ResourceJob::default();let mut generation=0u64;
    let _observer=match crate::module_audit::Audit::start(game,root,scans.clone()){
        Ok(a)=>Some(a),Err(_)=>{eprintln!("MODULE OBSERVATION UNAVAILABLE; authorization unchanged");None}
    };
    let profile=if matches!(mode,crate::launcher::Mode::Steam){rj::Profile::Steam}else{rj::Profile::GoldClient};
    let resource_dir=root.join("resources");
    fn cancel_job(job:&mut rj::ResourceJob,scans:&crate::module_audit::ScanState){scans.clear();if let Some(c)=job.snapshot().0{job.disconnect(c.generation);println!("RESOURCE CONNECTION RELEASED generation={}",c.generation);println!("MODULE LAB ENDED; connection released");}}

    let mut retry = Instant::now();
    let mut pending: Option<(Discovery, Instant)> = None;
    
    let mut pair_retry = Instant::now();
    let mut next_process_check = Instant::now();
    while game.alive() && !stop.load(Ordering::Acquire) {
        if Instant::now() >= next_process_check {
            next_process_check = Instant::now() + Duration::from_secs(1);
            if !job.supervises(game) || !matches!(Game::find(), Ok(Some(g)) if g.pid == game.pid && g.created == game.created) {
                record(Event::SUPERVISION_LOST);
                eprintln!("SUPERVISION LOST: process missing, ambiguous or inaccessible; releasing session");
                break;
            }
        }
        resources.poll();
        let pair_event=tail.as_mut().map(|t|t.poll()).unwrap_or(Ok(None));
        if tail.as_mut().is_some_and(|t|t.take_disconnect_notice()) {
            if session.as_ref().is_some_and(|s|s.paired) {record(Event::BINDING_RELEASED);}
            cancel_job(&mut resources,&scans);session=None;pending=None;
            println!("TLS session released; waiting for new game challenge");
        }
        match pair_event {
            Ok(Some(event)) => {
                println!("AUTO PAIR: discovery candidate {} (untrusted until TLS)",event.auth);
                if session.is_some(){cancel_job(&mut resources,&scans);session=None;println!("New challenge; renewing TLS session");}
                pending = Some((event, Instant::now()));
                pair_retry = Instant::now();
            },
            Ok(None) => {},
            Err(e) => {
                // A missing/replaced console log cannot establish the current endpoint.
                cancel_job(&mut resources,&scans);pending=None;session=None;
                eprintln!("AUTH lost: discovery log unavailable: {e}");
            }
        }
        if pending.as_ref().is_some_and(|p| p.1.elapsed() >= Duration::from_secs(40)) {
            println!("TLS session released; pair retry expired; waiting for new challenge"); pending = None; session=None;
        }
        if session.as_ref().is_some_and(|s|session_ack::fresh(s.last_ack.elapsed()).is_err()){
            cancel_job(&mut resources,&scans);session=None;pending=None;
            record(Event::SESSION_ERROR);
            eprintln!("AUTH lost: session expired; waiting for fresh challenge");
        }
        if pending.is_some() && session.is_none() && Instant::now() >= retry {
            if !worker_intact(){break;}
            let addr=pending.as_ref().expect("pending checked").0.auth;
            retry = Instant::now() + RETRY;
            if !job.supervises(game) {
                record(Event::SUPERVISION_LOST);
                eprintln!("SUPERVISION LOST: cannot establish session");
                break;
            }
            match Session::connect(addr, cfg.clone()) {
                Ok(s) => session = Some(s),
                Err(e) => { eprintln!("AUTH unavailable: {e}"); retry = Instant::now() + RETRY; }
            }
            // Re-read connection hints before sending the pairing code.
            thread::sleep(POLL);continue;
        }
        if !game.alive() || stop.load(Ordering::Acquire) { break; }
        if let Some(s) = session.as_mut() {
            let send_pair = pending.is_some() && Instant::now() >= pair_retry;
            if send_pair || Instant::now() >= s.next {
                if !worker_intact(){break;}
                if send_pair { println!("PAIR sending challenge to Auth"); }
                let code = if send_pair { pending.as_ref().map(|p| p.0.code.as_str()) } else { None };
                let ports = match s.stream.sock.local_addr().and_then(|a| crate::udp_ports::owned_ports(game.pid, a.ip())) {
                    Ok(p) => p,
                    Err(e) => { eprintln!("UDP telemetry unavailable: {e}"); Vec::new() }
                };
                println!("UDP TELEMETRY (local assertion only): {:?}", ports);
                let report=if code.is_none(){resources.snapshot().0.and_then(|c|scans.report(c.generation,s.last_report))}else{None};
                let resource=if code.is_none() && s.paired {
                    if let Some((_,state))=resources.pending(){resource_scan::frame(profile,state)}
                    else if !s.resource_marker_sent && matches!(resources.snapshot().1,rj::State::Queued|rj::State::Scanning){Some(rr::Report::marker(rr::SCANNING,resource_scan::profile(profile)))}else{None}
                }else{None};
                let mut binding_lost=false;
                let loaded=if code.is_none() && s.paired && !s.loaded_sent {resources.snapshot().0.and_then(|c|scans.loaded_report(c.generation)).filter(|r|r.stage==lr::UNAVAILABLE||s.last_report!=0||report.is_some())}else{None};
                if stop.load(Ordering::Acquire) {break;}
                if !job.supervises(game) {
                    record(Event::SUPERVISION_LOST);
                    eprintln!("SUPERVISION LOST: releasing session before heartbeat");
                    break;
                }
                match s.beat(code, &ports,report,resource,loaded,d3::Evidence{windows,runtime:scans.runtime(generation)}) {
                    Ok((paired,bound,ack)) => {
                        if paired {pending=None;} else if send_pair {pair_retry=Instant::now()+RETRY;}
                        if !bound {cancel_job(&mut resources,&scans);binding_lost=s.paired;}
                        else if s.paired && !s.resource_started {
                            s.resource_started=true;
                            record(Event::SERVER_BIND_REPORTED);
                            if let Some(next)=generation.checked_add(1){
                                generation=next;let exe=game.exe.clone();let dir=resource_dir.clone();let audit_root=root.to_owned();
                                let pid=game.pid;let created=game.created;let state=scans.clone();scans.activate(generation);
                                resources.activate(rj::Connection{generation,profile},move|c|{
                                    crate::module_audit::initial_scan(pid,created,&exe,&audit_root,next,&c,&state);
                                    c.checkpoint()?;
                                    println!("RESOURCE SCAN START generation={next}");
                                    let result=resource_scan::scan(&exe,&dir,profile,c);
                                    println!("RESOURCE SCAN END generation={next}");result
                                });
                                println!("INITIAL SCANS REQUESTED generation={generation}");
                            }
                        }
                        if let Some(r)=resource {
                            if r.stage==rr::SCANNING {s.resource_marker_sent=true;}else if let Some((c,_))=resources.pending(){resources.ack(c.generation);}
                            // A diagnostic rejection must not tear down the existing TLS session.
                            println!("RESOURCE REPORT {} state={} counts={:?} bytes={} elapsed_ms={} (diagnostic only)",if ack==rr::ACK_RECORDED{"RECORDED"}else{"NOT_RECORDED"},r.status(),r.counts,r.bytes,r.elapsed_ms);
                        }
                        // Opt-in fault injection for the private A9 lab build only.
                        // Close only this Worker's own socket and exercise normal error handling.
                        #[cfg(feature="a4-local")]
                        if option_env!("FG_A9_LOSS_TEST")==Some("1") && generation==1 && bound && s.seq==14 &&
                            option_env!("FG_A4_GAME_SERVER").and_then(|v|v.parse::<std::net::SocketAddrV4>().ok())
                                .is_some_and(|a|a.ip().is_private() && std::net::IpAddr::V4(*a.ip())==s.ip) {
                            println!("A9 LOCAL TLS DISCONNECT generation=1");
                            s.stream.sock.shutdown(std::net::Shutdown::Both)?;
                            s.next=Instant::now();
                        }
                    },
                    Err(e) => { if s.paired {record(Event::SESSION_ERROR);} eprintln!("AUTH lost: {e}");cancel_job(&mut resources,&scans);session = None; retry = Instant::now() + RETRY; }
                }
                if binding_lost {record(Event::BINDING_RELEASED);session=None;pending=None;println!("AUTH lost: game binding expired; waiting for new challenge");}
            }
        }
        thread::sleep(POLL);
    }
    cancel_job(&mut resources,&scans);
    drop(session);
    println!("TLS session released");
    Ok(())
}
fn wait_clean() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Game::find() {
            Ok(None) => return Ok(()),
            Ok(Some(_)) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(Some(_)) => return Err("game still running; logs preserved for recovery".into()),
            Err(e) => return Err(e.into()),
        }
    }
}
fn launch_session(allowed: &Path, game_root: &Path, root: &Path, mode: crate::launcher::Mode, cfg: Arc<ClientTrust>, stop: &AtomicBool) -> Result<()> {
    use crate::{launch_logs, launcher::Launch};
    if Game::find()?.is_some() { return Err("START ORDER REJECTED: close CS before launching".into()); }
    if stop.load(Ordering::Acquire) { return Ok(()); }
    // LAB10-C runs once before the game launch, not inside the game loop.
    let source = if matches!(mode,crate::launcher::Mode::Steam) {
        crate::security_events::Source::Steam
    } else {
        crate::security_events::Source::GoldClient
    };
    let results=crate::windows_diagnostics(source,||stop.load(Ordering::Acquire));
    if stop.load(Ordering::Acquire){return Ok(());}
    let windows=if cfg!(feature="d3"){
        crate::admission::windows(results).map_err(|why|{
            record(Event::D3_WINDOWS_DENIED);
            eprintln!("FG D3 DENIED Windows {why}");
            "Windows security requirements unavailable"
        })?
    }else{0};
    if stop.load(Ordering::Acquire) { return Ok(()); }
    let profile=if matches!(mode,crate::launcher::Mode::Steam){crate::integrity::Profile::Steam}else{crate::integrity::Profile::Gold};
    println!("FG LAB10-C PREFLIGHT CHECKING; disk only");
    let (image,pins)=match crate::integrity::preflight(allowed,&root.join("integrity"),profile,&||stop.load(Ordering::Acquire)) {
        Ok((image,pins))=>{
            let n=1+pins.len();
            record(if matches!(mode,crate::launcher::Mode::Steam){Event::PREFLIGHT_STEAM_OK}else{Event::PREFLIGHT_GOLDCLIENT_OK});
            println!("FG LAB10-C PREFLIGHT VERIFIED profile={} matched={n}; disk only",profile.name());
            (image,pins)
        },
        Err(_) if stop.load(Ordering::Acquire)=>return Ok(()),
        Err(e)=>{record(Event::PREFLIGHT_REJECTED);eprintln!("FG LAB10-C PREFLIGHT FAILED; technical error; no sanctions");return Err(e.into());}
    };
    if stop.load(Ordering::Acquire){return Ok(());}
    if let Err(e)=crate::game::verify_image(&image,allowed,allowed) {
        record(Event::A2_IDENTITY_REJECTED);
        eprintln!("FG A2 IDENTITY UNAVAILABLE");
        return Err(e.into());
    }
    record(Event::A2_IMAGE_PINNED);
    let scans=crate::module_audit::ScanState::new(pins);
    if Game::find()?.is_some(){return Err("START ORDER REJECTED: game started during preflight".into());}
    if !worker_intact(){return Err("Worker policy verification failed".into());}
    launch_logs::prepare(game_root)?;
    if Game::find()?.is_some() { return Err("unexpected game started; log backup preserved".into()); }
    // If Steam launch fails or times out, a late launch remains possible. Do not
    // touch the logs until the operator confirms there is no pending launch.
    if stop.load(Ordering::Acquire) { launch_logs::restore(game_root)?; return Ok(()); }
    let mut launched = Launch::start(mode, allowed)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let detected = (|| -> Result<Game> {
        loop {
            if stop.load(Ordering::Acquire) || launched.direct_exited()? || Instant::now() >= deadline {
                return Err("launch exited or timed out; close any pending launch and recover logs".into());
            }
            if let Some(g) = Game::find()? {
                if !launched.accepts(&g)? {
                    record(Event::A2_IDENTITY_REJECTED);
                    eprintln!("FG A2 IDENTITY UNAVAILABLE");
                    return Err("unexpected direct game identity".into());
                }
                return Ok(g);
            }
            thread::sleep(POLL);
        }
    })();
    let game = match detected { Ok(g)=>g, Err(e)=>{ launched.abort_direct(); return Err(e); } };
    println!("GAME DETECTED pid={} path={}", game.pid, game.exe.display());
    let job = match GameJob::attach(&game, allowed, launched.armed, image) {
        Ok(j)=>j, Err(e)=>{
            record(Event::A2_IDENTITY_REJECTED);
            eprintln!("FG A2 IDENTITY UNAVAILABLE");
            launched.abort_direct();
            return Err(e.into());
        }
    };
    record(Event::A2_JOB_CONFIRMED);
    launch_logs::mark_supervised(game_root)?;
    record(Event::GAME_SUPERVISED);
    println!("GAME SUPERVISED: pid={} (Job Object; NOT game integrity)",game.pid);
    println!("WAITING FOR FRESH CONSOLE LOG (discovery hints only)");
    let log_deadline = Instant::now()+Duration::from_secs(120);
    let mut found = false;
    while game.alive() && !stop.load(Ordering::Acquire) && Instant::now()<log_deadline {
        if !job.supervises(&game) || !matches!(Game::find(), Ok(Some(g)) if g.pid == game.pid && g.created == game.created) {
            record(Event::SUPERVISION_LOST);
            eprintln!("SUPERVISION LOST: releasing supervised game"); break;
        }
        if let Some(path)=game.log_path() {
            match Tail::open(&path) {
                Ok(tail)=>{
                    found=true;
                    println!("AUTO PAIR ready: {}",path.display());
                    if let Err(e)=play(windows,scans.clone(),&game,&job,Some(tail),cfg.clone(),stop,root,mode) { record(Event::SESSION_ERROR); eprintln!("SESSION error: {e}"); }
                    break;
                },
                Err(e)=>eprintln!("LOG open: {e}"),
            }
        }
        thread::sleep(POLL);
    }
    let log_failed = !found && game.alive() && !stop.load(Ordering::Acquire);
    if log_failed { eprintln!("LOG NOT READY; closing supervised game; authorization unavailable"); }
    drop(job);
    drop(scans);
    wait_clean()?;
    let archive=launch_logs::restore(game_root)?;
    println!("LOCAL LOG ARCHIVE: {} (may contain private console data; do not share unredacted)",archive.display());
    record(Event::GAME_SUPERVISION_ENDED);
    println!("GAME SUPERVISION ENDED; session released");
    if log_failed { return Err("fresh console log unavailable".into()); }
    Ok(())
}
pub fn run() -> Result<()> {
    use crate::{launch_logs, launcher::Mode};
    let _instance=SingleInstance::acquire()?;
    let args: Vec<String>=std::env::args().skip(1).collect();
    let exe=std::env::current_exe()?;
    let root=exe.parent().ok_or("missing executable directory")?;
    #[cfg(feature="d3")]
    let _signed_files=crate::release_integrity::verify_worker(root).map_err(|err|{
        record(Event::D3_RELEASE_DENIED);
        eprintln!("FG D3 DENIED Release");
        err
    })?;
    #[cfg(feature="d3")]
    let data=crate::release_integrity::data_root(root)?;
    #[cfg(feature="d3")]
    let root=data.as_path();
    #[cfg(feature="a4-local")]
    if args.as_slice()==["--a4-check-trust"] {
        let _trust=worker_trust(root)?;
        println!("A4 TRUST CURRENT; no game or server session");
        return Ok(());
    }
    // GUI requests are per-session; game.txt is never rewritten.
    let gui = matches!(args.first().map(String::as_str), Some("--gui-session"));
    let recover_path = matches!(args.first().map(String::as_str), Some("--recover-path"));
    let game_config = match args.as_slice() {
        [a, mode, path] if a=="--gui-session" && (mode=="steam" || mode=="nosteam") => path.clone(),
        [a,path] if a=="--recover-path" => path.clone(),
        _ if gui || recover_path => return Err("invalid GUI/recovery arguments".into()),
        _ => fs::read_to_string(root.join("game.txt"))?,
    };
    let configured_game=Path::new(game_config.trim());
    if !configured_game.is_absolute() { return Err("game.txt must contain an absolute game path".into()); }
    let allowed=configured_game.canonicalize()?;
    if !allowed.is_file() || !allowed.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case("hl.exe")) {
        return Err("game.txt must identify the approved hl.exe".into());
    }
    let game_root=allowed.parent().ok_or("missing game directory")?;
    let mode=match args.as_slice() {
        []=>Mode::detect(&allowed),
        [a] if a=="--steam"=>Mode::Steam,
        [a] if a=="--nosteam"=>Mode::Direct,
        [a,m,_] if a=="--gui-session" => {
            let is_steam = matches!(Mode::detect(&allowed), Mode::Steam);
            if (m=="steam") != is_steam { return Err("selected profile does not match game path".into()); }
            Mode::detect(&allowed)
        },
        [a] | [a,_] if (a=="--recover-logs" && args.len()==1) || (a=="--recover-path" && recover_path)=>{
            if Game::find()?.is_some() { return Err("close all CS instances before recovery".into()); }
            if launch_logs::pending(game_root)? {
                println!("Confirm no pending Steam/game launch. Type RECOVER to restore saved logs:");
                let mut answer=String::new(); std::io::stdin().read_line(&mut answer)?;
                if answer.trim()!="RECOVER" { return Err("recovery cancelled; files preserved".into()); }
                if Game::find()?.is_some() { return Err("game started during recovery; files preserved".into()); }
                let archive=launch_logs::restore(game_root)?;
                println!("LOCAL LOG ARCHIVE: {}",archive.display());
            } else { println!("NO PENDING LOG RECOVERY"); }
            return Ok(());
        },
        _=>return Err("usage: FronchGuardLauncherLab.exe [--steam | --nosteam | --recover-logs]".into()),
    };
    let cfg=Arc::new(worker_trust(root)?);
    println!("FronchGuard 0.3.1f.2e.2 STATIC UNIVERSAL TRUST LAB | NOT game integrity");
    println!("APPROVED GAME: {}",allowed.display());
    println!("NOTICE: closing FronchGuard closes only its supervised hl.exe; save your game first.");
    println!("NOTICE: prior console logs are preserved; session logs are archived locally; do not share unredacted.");
    let stop=Arc::new(AtomicBool::new(false));
    if gui {
        let flag=stop.clone();
        // A STOP line or EOF (including GUI crash) requests ordinary teardown.
        thread::spawn(move || {
            use std::io::BufRead;
            let mut input=std::io::stdin().lock();
            let mut line=String::new();
            loop {
                line.clear();
                match input.read_line(&mut line) {
                    Ok(0)|Err(_) => break,
                    Ok(_) if line.trim()=="STOP" => break,
                    Ok(_) => {},
                }
            }
            flag.store(true,Ordering::Release);
        });
    }
    loop {
        if launch_logs::pending(game_root)? {
            if !launch_logs::auto_recoverable(game_root)? {return Err("pending log backup; uncertain launch; close CS and cancel pending Steam launch, then use --recover-logs".into());}
            if Game::find()?.is_some(){return Err("pending log backup; game still open; files preserved".into());}
            println!("LOG AUTO RECOVERY START");
            launch_logs::restore(game_root)?;
        }
        if let Err(e)=launch_session(&allowed,game_root,root,mode,cfg.clone(),&stop) {
            eprintln!("LAUNCH SESSION FAILED: {e}");
            if launch_logs::pending(game_root)? { eprintln!("LOG BACKUP PRESERVED; use --recover-logs once no game or pending launch remains"); }
            return Err(e);
        }
        if gui { return Ok(()); }
        println!("READY (local; not authenticated): Enter to launch again, Q to exit");
        let mut line=String::new();
        if std::io::stdin().read_line(&mut line)?==0 || !line.trim().is_empty() { return Ok(()); }
    }
}
