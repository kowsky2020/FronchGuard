//! LAB-only in-process Auth lifecycle. No game-engine APIs on Rust threads.
use super::{config, gate, serve, fg, MAX_WORKERS, Result};
use std::{ffi::{CStr, c_char, c_int}, fs::File, io::{self, Read}, net::{Shutdown, TcpListener, TcpStream, UdpSocket}, path::Path, sync::{Arc, Mutex, TryLockError, atomic::{AtomicBool, Ordering}}, thread::{self, JoinHandle}, time::{Duration, Instant}};

// LAB04: only the completed game-frame path advances this monotonic marker.
// No file, socket or mutex operations on the game thread.
static FRAME_HEALTH: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
pub extern "C" fn fg_auth_frame_health(second:u32) {
    FRAME_HEALTH.store(second, Ordering::Release);
}
fn health_message(second:u32, previous:u32, ready:bool)->Option<String>{
    if !ready || second==0 || second==previous {return None;}
    Some(format!("FG04 {second}\n"))
}
fn health_pulse(second:u32, previous:&mut u32, ready:bool){
    let message=health_message(second,*previous,ready);
    // Never retry an old frame marker. The independent lease expires on failure.
    *previous=second;
    if let Some(message)=message {
        if let Ok(sock)=std::os::unix::net::UnixDatagram::unbound(){
            if sock.set_nonblocking(true).is_ok(){
                let _=sock.send_to(message.as_bytes(),"/run/fronchguard-lab04/health.sock");
            }
        }
    }
}
#[cfg(test)]
#[test]
fn lab04_health_requires_new_frame_and_ready(){
    assert!(health_message(0,0,true).is_none());
    assert!(health_message(7,7,true).is_none());
    assert!(health_message(8,7,false).is_none());
    assert_eq!(health_message(8,7,true).as_deref(),Some("FG04 8\n"));
}

struct Worker { socket: TcpStream, join: JoinHandle<()> }
#[derive(Default)]
struct Workers(Vec<Worker>);
impl Drop for Workers {
    fn drop(&mut self) {
        // Wake blocked TLS handshake/read/write before waiting for any thread.
        for w in &self.0 { let _ = w.socket.shutdown(Shutdown::Both); }
        for w in self.0.drain(..) { let _ = w.join.join(); }
    }
}
impl Workers {
    fn reap(&mut self) -> io::Result<()> {
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].join.is_finished() {
                let w = self.0.swap_remove(i);
                if w.join.join().is_err() { return Err(io::Error::other("Auth worker panic")); }
            } else { i += 1; }
        }
        Ok(())
    }
}
// Isolate HTTPS from the Auth supervisor, Gate and engine thread. On teardown
// the worker is joined; the native fetch has a bounded 10-second deadline.
struct DeliveryWorker{stop:Arc<AtomicBool>,join:Option<JoinHandle<()>>}
impl DeliveryWorker{
    fn start(cfg:Arc<super::ServerTrust>)->io::Result<Option<Self>>{
        if !cfg.delivery_enabled(){return Ok(None);}
        let stop=Arc::new(AtomicBool::new(false));let flag=stop.clone();
        let join=thread::Builder::new().name("fg-trust-https".into()).spawn(move||{
            let mut last_error:Option<String>=None;let mut first=true;
            while !flag.load(Ordering::Acquire){
                let interval=match cfg.refresh_delivery(){
                    Ok(changed)=>{
                        if changed{println!("[FG-AUTH] HTTPS CRL UPDATE ACCEPTED");}
                        else if first||last_error.is_some(){println!("[FG-AUTH] HTTPS CRL CHECK OK (unchanged)");}
                        first=false;last_error=None;Duration::from_secs(300)
                    },
                    Err(e)=>{
                        let e=e.to_string();if last_error.as_ref()!=Some(&e){eprintln!("[FG-AUTH] HTTPS CRL CHECK FAILED: {e}");}
                        last_error=Some(e);Duration::from_secs(30)
                    }
                };
                if !flag.load(Ordering::Acquire){thread::park_timeout(interval);}
            }
        })?;
        Ok(Some(Self{stop,join:Some(join)}))
    }
}
impl Drop for DeliveryWorker{
    fn drop(&mut self){
        self.stop.store(true,Ordering::Release);
        if let Some(j)=self.join.take(){j.thread().unpark();let _=j.join();}
    }
}
pub(crate) struct Runtime {
    stop: Arc<AtomicBool>,
    gate: Arc<Mutex<gate::Gate>>,
    native_gate: bool,
    join: Option<JoinHandle<io::Result<()>>>,
    #[cfg(test)]
    pub(crate) addresses: (std::net::SocketAddr,Option<std::net::SocketAddr>),
}
impl Runtime {
    pub(crate) fn stop(mut self) -> bool { self.shutdown() }
    fn shutdown(&mut self) -> bool {
        self.stop.store(true, Ordering::Release);
        match self.join.take() {None=>true,Some(j)=>matches!(j.join(),Ok(Ok(())))}
    }
}
impl Drop for Runtime {
    fn drop(&mut self) { let _ = self.shutdown(); }
}
static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);

fn poll_udp(socket: &UdpSocket, g: &Mutex<gate::Gate>) -> io::Result<()> {
    // Bound each batch so TCP and shutdown get service.
    let mut buf = [0u8; 256];
    let limit = buf.len();
    for _ in 0..64 {
        let (n, peer) = match socket.recv_from(&mut buf[..limit]) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if !peer.ip().is_loopback() || n == limit { continue; }
        let Ok(msg) = std::str::from_utf8(&buf[..n]) else {continue};
        let reply = {
            let mut g = g.lock().map_err(|_| io::Error::other("gate poisoned"))?;
            g.handle(msg)
        };
        if let Some(reply) = reply { let _ = socket.send_to(reply.as_bytes(),peer); }
    }
    Ok(())
}
pub(crate) fn launch(bind: &str, pki: &Path, approved: &Path, gate_port: u16) -> Result<Runtime> {
    launch_mode(bind,pki,approved,Some(gate_port),false)
}
fn launch_mode(bind: &str,pki:&Path,approved:&Path,gate_port:Option<u16>,dynamic:bool)->Result<Runtime>{
    let mut text = String::new();
    File::open(approved)?.take(16385).read_to_string(&mut text)?;
    let approved = gate::parse_approved(&text)?;
    let cfg = Arc::new(if dynamic { super::ServerTrust::load_dynamic(pki)? } else { config(pki)? });
    let candidate = pki.join("incoming.bundle");
    // All bind/configuration failures occur before spawning the runtime.
    let listener = TcpListener::bind(bind)?;
    let local=gate_port.map(|port|UdpSocket::bind(("127.0.0.1",port))).transpose()?;
    #[cfg(test)]
    let addresses=(listener.local_addr()?,local.as_ref().map(UdpSocket::local_addr).transpose()?);
    listener.set_nonblocking(true)?;
    if let Some(socket)=&local{socket.set_nonblocking(true)?;}
    let g = Arc::new(Mutex::new(gate::Gate::with_approved(approved)));
    let runtime_gate=g.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let delivery_worker=DeliveryWorker::start(cfg.clone())?;
    let join = thread::Builder::new().name("fg-auth-embedded".into()).spawn(move || {
        let _delivery_worker=delivery_worker;
        let mut workers = Workers::default();
        let mut next_poll = Instant::now();
        let mut last_error: Option<String> = None;
        let mut next_health=Instant::now();
        let mut previous_frame=0u32;
        while !flag.load(Ordering::Acquire) {
            workers.reap()?;
            // This is the Auth supervisor, never the game frame thread. No Gate
            // mutex is held during file I/O, signature verification or fsync.
            if dynamic && Instant::now() >= next_poll {
                let result = match std::fs::symlink_metadata(&candidate) {
                    Ok(m) if m.is_file() => cfg.refresh(&candidate).map_err(|e|e.to_string()),
                    Ok(_) => Err("candidate is not a regular file".to_owned()),
                    Err(e) if e.kind()==io::ErrorKind::NotFound => Ok(false),
                    Err(e) => Err(e.to_string()),
                };
                match result {
                    Ok(changed) => {
                        if changed { println!("[FG-AUTH] DYNAMIC CRL UPDATE ACCEPTED"); }
                        last_error = None;
                    },
                    Err(e) => {
                        if last_error.as_ref()!=Some(&e) { eprintln!("[FG-AUTH] DYNAMIC CRL UPDATE REFUSED: {e}"); }
                        last_error = Some(e);
                    },
                }
                next_poll = Instant::now() + Duration::from_secs(2);
            }
            if let Some(socket)=&local{poll_udp(socket,&g)?;}
            for _ in 0..16 {
                if flag.load(Ordering::Acquire) {break;}
                let (sock,_) = match listener.accept() {
                    Ok(v)=>v,
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
                    Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
                    Err(e)=>return Err(e),
                };
                if workers.0.len() >= MAX_WORKERS {continue;}
                sock.set_nonblocking(false)?;
                let control = sock.try_clone()?;
                let cfg=cfg.clone(); let g=g.clone();
                let join=thread::Builder::new().name("fg-auth-session".into()).spawn(move || {
                    if let Err(e)=serve(sock,cfg,g){println!("CONNECTION CLOSED: {e}");}
                })?;
                workers.0.push(Worker {socket:control,join});
            }
            if dynamic && Instant::now()>=next_health {
                let frame=FRAME_HEALTH.load(Ordering::Acquire);
                let ready=cfg.tls_config().is_ok() && g.try_lock().is_ok();
                health_pulse(frame,&mut previous_frame,ready);
                next_health=Instant::now()+Duration::from_secs(1);
            }
            thread::sleep(Duration::from_millis(10));
        }
        // Workers' Drop shuts down and joins every session before return.
        Ok(())
    })?;
    Ok(Runtime{stop,gate:runtime_gate,native_gate:gate_port.is_none(),join:Some(join),#[cfg(test)] addresses})
}

// C ABI: calls serialized by mutex. Caller supplies valid nul-terminated UTF-8 strings
// valid for the duration of start. No engine callback, no pointer retained.
// Return values: start 0 success, 1 already started, -1 invalid/config/bind failure,
// -2 panic/poison. status 0 stopped, 1 running, -1 stopped unexpectedly, -2 failure.
// stop 0 success (including not running), -1 supervisor failed but joined, -2 failure.
// Do NOT unload a containing module if stop returns -2.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_start(bind:*const c_char,pki:*const c_char,approved:*const c_char)->c_int {
    unsafe{start_mode(bind,pki,approved,Some(fg::GATE_PORT))}
}
// Separate entry point: never opens the legacy UDP Gate. Not wired into HLDS in e.1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_start_native(bind:*const c_char,pki:*const c_char,approved:*const c_char)->c_int {
    unsafe{start_mode(bind,pki,approved,None)}
}
unsafe fn start_mode(bind:*const c_char,pki:*const c_char,approved:*const c_char,port:Option<u16>)->c_int{
    std::panic::catch_unwind(|| {
        if bind.is_null() || pki.is_null() || approved.is_null(){return -1;}
        let (Ok(bind),Ok(pki),Ok(approved))=(unsafe{CStr::from_ptr(bind)}.to_str(),unsafe{CStr::from_ptr(pki)}.to_str(),unsafe{CStr::from_ptr(approved)}.to_str()) else {return -1;};
        let Ok(mut r)=RUNTIME.lock() else{return -2;};
        if r.is_some(){return 1;}
        match launch_mode(bind,Path::new(pki),Path::new(approved),port,port.is_none()) {
            Ok(runtime)=>{*r=Some(runtime);0},
            Err(e)=>{eprintln!("[FG-AUTH] startup failed: {e}");-1}
        }
    }).unwrap_or(-2)
}
#[unsafe(no_mangle)]
pub extern "C" fn fg_auth_status()->c_int {
    std::panic::catch_unwind(|| match RUNTIME.lock(){
        Ok(r)=>match &*r{None=>0,Some(r) if r.join.as_ref().is_none_or(|j|j.is_finished())=>-1,Some(_)=>1},Err(_)=>-2,
    }).unwrap_or(-2)
}
#[unsafe(no_mangle)]
pub extern "C" fn fg_auth_stop()->c_int {
    std::panic::catch_unwind(|| {
        let Ok(mut r)=RUNTIME.lock() else{return -2;};
        match r.take(){None=>0,Some(r)=>if r.stop(){0}else{-1}}
    }).unwrap_or(-2)
}

// No waits on the game thread. No mutation, network I/O, engine calls or retained pointers.
// Result: 0 success; -1 stopped/failed; -2 invalid input; -3 busy; -4 panic/poison.
impl Runtime {
    pub(crate) fn try_snapshot(&self,id:Option<&str>)->std::result::Result<[u8;6],c_int>{
        if self.stop.load(Ordering::Acquire)||self.join.as_ref().is_none_or(|j|j.is_finished()){return Err(-1);}
        let g=match self.gate.try_lock(){Ok(g)=>g,Err(TryLockError::WouldBlock)=>return Err(-3),Err(TryLockError::Poisoned(_))=>return Err(-4)};
        g.snapshot(id).ok_or(-2)
    }
    #[cfg(test)]
    pub(crate) fn assert_snapshot_busy(&self){let _held=self.gate.lock().unwrap();assert_eq!(self.try_snapshot(None),Err(-3));}
}
// Caller must supply valid, nonoverlapping readable/writable buffers for the given lengths.
// id length 0 with null pointer means global-only; otherwise exactly 32 ASCII bytes.
// out_len must be exactly 6; a valid output buffer is cleared on every failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_snapshot(id:*const c_char,id_len:u32,out:*mut u8,out_len:u32)->c_int{
    if out.is_null()||out_len!=6{return -2;}
    let output=unsafe{std::slice::from_raw_parts_mut(out,6)};
    output.fill(0);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        let id=match (id.is_null(),id_len){
            (true,0)=>None,
            (false,32)=>{let bytes=unsafe{std::slice::from_raw_parts(id.cast::<u8>(),32)};let Ok(s)=std::str::from_utf8(bytes)else{return -2;};if !fg::valid_code(s){return -2;}Some(s)},
            _=>return -2,
        };
        let r=match RUNTIME.try_lock(){Ok(r)=>r,Err(TryLockError::WouldBlock)=>return -3,Err(TryLockError::Poisoned(_))=>return -4};
        let Some(r)=r.as_ref()else{return -1;};
        match r.try_snapshot(id){Ok(snapshot)=>{output.copy_from_slice(&snapshot);0},Err(e)=>e}
    })).unwrap_or(-4)
}

// LAB08 diagnostics only; separate from the six-byte authorization ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_loaded_snapshot(id:*const c_char,id_len:u32,out:*mut u8,out_len:u32)->c_int{
    if out.is_null()||out_len!=16{return -2;}
    let output=unsafe{std::slice::from_raw_parts_mut(out,16)};output.fill(0);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        if id.is_null()||id_len!=32{return -2;}
        let Ok(id)=std::str::from_utf8(unsafe{std::slice::from_raw_parts(id.cast::<u8>(),32)})else{return -2;};
        if !fg::valid_code(id){return -2;}
        let runtime=match RUNTIME.try_lock(){Ok(r)=>r,Err(TryLockError::WouldBlock)=>return -3,Err(TryLockError::Poisoned(_))=>return -4};
        let Some(r)=runtime.as_ref()else{return -1;};
        if r.stop.load(Ordering::Acquire)||r.join.as_ref().is_none_or(|j|j.is_finished()){return -1;}
        let g=match r.gate.try_lock(){Ok(g)=>g,Err(TryLockError::WouldBlock)=>return -3,Err(TryLockError::Poisoned(_))=>return -4};
        output.copy_from_slice(&g.loaded_snapshot(id));0
    })).unwrap_or(-4)
}

#[cfg(test)]
pub(crate) fn install_test_runtime(r:Runtime){let mut current=RUNTIME.lock().unwrap();assert!(current.is_none());*current=Some(r);}

// Native gate writes are exclusive to native-only runtime. No blocking mutex,
// retained pointers or engine calls. Challenge creation uses system RNG and may
// allocate: e.1 does not certify a hard real-time frame budget.
fn with_native_gate<T>(f:impl FnOnce(&mut gate::Gate)->std::result::Result<T,c_int>)->std::result::Result<T,c_int>{
    let r=match RUNTIME.try_lock(){Ok(r)=>r,Err(TryLockError::WouldBlock)=>return Err(-3),Err(TryLockError::Poisoned(_))=>return Err(-4)};
    let Some(r)=r.as_ref()else{return Err(-1);};
    if !r.native_gate||r.stop.load(Ordering::Acquire)||r.join.as_ref().is_none_or(|j|j.is_finished()){return Err(-1);}
    let mut g=match r.gate.try_lock(){Ok(g)=>g,Err(TryLockError::WouldBlock)=>return Err(-3),Err(TryLockError::Poisoned(_))=>return Err(-4)};
    f(&mut g)
}
// The caller provides valid nonoverlapping buffers. IPv4 octets in network order,
// port is a host-order integer, zero means unavailable (diagnostic only).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_gate_step(id:*const c_char,id_len:u32,ip:*const u8,ip_len:u32,port:u32,create:u32,out:*mut u8,out_len:u32)->c_int{
    if out.is_null()||out_len!=33{return -2;}
    let output=unsafe{std::slice::from_raw_parts_mut(out,33)};output.fill(0);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        if id.is_null()||id_len!=32||ip.is_null()||ip_len!=4||port>65535||create>1{return -2;}
        let Ok(id)=std::str::from_utf8(unsafe{std::slice::from_raw_parts(id.cast::<u8>(),32)})else{return -2;};
        if !fg::valid_code(id){return -2;}
        let addr=unsafe{std::slice::from_raw_parts(ip,4)};
        let ip=std::net::IpAddr::from([addr[0],addr[1],addr[2],addr[3]]);
        match with_native_gate(|g|g.native_step(id,ip,port as u16,create==1).ok_or(-2)){
            Ok(reply)=>{output.copy_from_slice(&reply);0},Err(e)=>e,
        }
    })).unwrap_or(-4)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_gate_revoke(id:*const c_char,id_len:u32)->c_int{
    std::panic::catch_unwind(||{
        if id.is_null()||id_len!=32{return -2;}
        let Ok(id)=std::str::from_utf8(unsafe{std::slice::from_raw_parts(id.cast::<u8>(),32)})else{return -2;};
        if !fg::valid_code(id){return -2;}
        match with_native_gate(|g|{g.native_revoke(id);Ok(())}){Ok(())=>0,Err(e)=>e}
    }).unwrap_or(-4)
}
#[cfg(test)]
pub(crate) fn launch_native_test(bind:&str,pki:&Path,approved:&Path)->Result<Runtime>{launch_mode(bind,pki,approved,None,false)}

#[cfg(test)]
pub(crate) fn launch_dynamic_test(bind:&str,pki:&Path,approved:&Path)->Result<Runtime>{launch_mode(bind,pki,approved,None,true)}

#[cfg(test)]
pub(crate) fn assert_native_gate_busy(){
    let _r=RUNTIME.lock().unwrap();let id=b"11111111111111111111111111111111";let ip=[127u8,0,0,1];let mut out=[9u8;33];
    assert_eq!(unsafe{fg_auth_gate_step(id.as_ptr().cast(),32,ip.as_ptr(),4,27005,1,out.as_mut_ptr(),33)},-3);
    assert_eq!(out,[0;33]);assert_eq!(unsafe{fg_auth_gate_revoke(id.as_ptr().cast(),32)},-3);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fg_auth_review_snapshot(id:*const c_char,id_len:u32,out:*mut u8,out_len:u32)->c_int{
    if out.is_null()||out_len!=16{return -2;}
    let output=unsafe{std::slice::from_raw_parts_mut(out,16)};output.fill(0);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        if id.is_null()||id_len!=32{return -2;}
        let Ok(id)=std::str::from_utf8(unsafe{std::slice::from_raw_parts(id.cast::<u8>(),32)})else{return -2;};
        if !fg::valid_code(id){return -2;}
        let runtime=match RUNTIME.try_lock(){Ok(r)=>r,Err(TryLockError::WouldBlock)=>return -3,Err(TryLockError::Poisoned(_))=>return -4};
        let Some(r)=runtime.as_ref()else{return -1;};
        if r.stop.load(Ordering::Acquire)||r.join.as_ref().is_none_or(|j|j.is_finished()){return -1;}
        let g=match r.gate.try_lock(){Ok(g)=>g,Err(TryLockError::WouldBlock)=>return -3,Err(TryLockError::Poisoned(_))=>return -4};
        output.copy_from_slice(&g.review_snapshot(id));0
    })).unwrap_or(-4)
}
