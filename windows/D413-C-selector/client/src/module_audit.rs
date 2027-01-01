//! Local inventory, disk signatures and bounded code observations. Never authorization.
#[path="code_integrity.rs"]
mod code_integrity;
use crate::game::Game;
use ring::digest::{Context, SHA256};
use std::{collections::{BTreeMap}, ffi::{c_void, OsString}, fs::{self, OpenOptions}, io::{self, Read, Write}, os::windows::fs::OpenOptionsExt, mem::{size_of, zeroed}, os::windows::ffi::OsStringExt, path::{Path, PathBuf}, sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

type Handle = *mut c_void;
#[repr(C)]
struct Entry {
    size: u32, module_id: u32, pid: u32, global_usage: u32, process_usage: u32,
    base: *mut u8, image_size: u32, module: Handle, name: [u16; 256], path: [u16; 260],
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Module32FirstW(snapshot: Handle, entry: *mut Entry) -> i32;
    fn Module32NextW(snapshot: Handle, entry: *mut Entry) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetWindowsDirectoryW(path: *mut u16, len: u32) -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
}
struct Snapshot(Handle);
impl Drop for Snapshot { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
const INTERVAL: Duration = Duration::from_secs(5);
const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_MODULES: usize = 4096;
fn key(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_ascii_lowercase()
}
fn fixed_disk(path: &Path) -> bool {
    let s = key(path);
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' { return false; }
    let root: Vec<u16> = s[..3].encode_utf16().chain(Some(0)).collect();
    unsafe { GetDriveTypeW(root.as_ptr()) == 3 }
}
fn windows_dir() -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() { return Err(io::Error::other("Windows directory unavailable")); }
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}
fn driver_candidate(path: &Path, windows: &Path) -> Option<PathBuf> {
    let observed = key(path);
    let prefix = format!("{}\\syswow64\\driverstore\\", key(windows).trim_end_matches('\\'));
    let rest = observed.strip_prefix(&prefix)?;
    if rest.is_empty() || rest.split('\\').any(|s| s.is_empty() || s == "." || s == ".." || s.contains(':')) { return None; }
    Some(windows.join("System32").join("DriverStore").join(rest))
}
#[derive(Clone, Debug)]
struct Module { path: PathBuf, size: u32, base: usize }
type Inventory = BTreeMap<String, Module>;
fn put(rows: &mut Inventory, m: Module) -> io::Result<()> {
    if !m.path.is_absolute() || m.size == 0 || m.base == 0 || m.path.to_str().is_none() { return Err(io::Error::other("incomplete module entry")); }
    let k = key(&m.path);
    if let Some(old) = rows.get(&k) {
        if layout(old) != layout(&m) { return Err(io::Error::other("ambiguous module entry")); }
    } else { rows.insert(k, m); }
    Ok(())
}
fn sample(game: &Game) -> io::Result<Inventory> {
    if !game.alive() { return Err(io::Error::other("process exited")); }
    let mut snapshot = None;
    for _ in 0..3 {
        let h = unsafe { CreateToolhelp32Snapshot(0x08 | 0x10, game.pid) };
        if h as isize != -1 && !h.is_null() { snapshot = Some(Snapshot(h)); break; }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(24) { return Err(e); }
        thread::sleep(Duration::from_millis(50));
    }
    let snapshot = snapshot.ok_or_else(|| io::Error::other("unstable loader snapshot"))?;
    let mut entry: Entry = unsafe { zeroed() };
    entry.size = size_of::<Entry>() as u32;
    if unsafe { Module32FirstW(snapshot.0, &mut entry) } == 0 { return Err(io::Error::last_os_error()); }
    let mut rows = Inventory::new();
    for _ in 0..MAX_MODULES {
        if entry.pid != game.pid { return Err(io::Error::other("module PID mismatch")); }
        let n = entry.path.iter().position(|&v| v == 0).ok_or_else(|| io::Error::other("module path truncated"))?;
        put(&mut rows, Module { path: PathBuf::from(OsString::from_wide(&entry.path[..n])), size: entry.image_size, base:entry.base as usize })?;
        entry.size = size_of::<Entry>() as u32;
        if unsafe { Module32NextW(snapshot.0, &mut entry) } == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(18) { return Err(e); }
            if !game.alive() || !rows.contains_key(&key(&game.exe)) { return Err(io::Error::other("process exited or main image absent")); }
            return Ok(rows);
        }
    }
    Err(io::Error::other("module limit exceeded"))
}
fn diff(old: &Inventory, new: &Inventory) -> (usize, usize, usize) {
    (new.keys().filter(|k| !old.contains_key(*k)).count(), old.keys().filter(|k| !new.contains_key(*k)).count(),
    new.iter().filter(|(k,m)| old.get(*k).is_some_and(|v| layout(v) != layout(m))).count())
}
fn locate(observed: &Path, windows: &Path) -> io::Result<(PathBuf, &'static str)> {
    if !fixed_disk(observed) { return Err(io::Error::other("non-fixed disk path")); }
    match observed.metadata() {
        Ok(m) if m.is_file() => Ok((observed.to_owned(), "OBSERVED_PATH")),
        Ok(_) => Err(io::Error::other("not a file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let candidate = driver_candidate(observed, windows).ok_or(e)?;
            if !fixed_disk(&candidate) || !candidate.metadata()?.is_file() { return Err(io::Error::other("alternate unavailable")); }
            Ok((candidate, "DRIVERSTORE_CANDIDATE"))
        },
        Err(e) => Err(e),
    }
}
fn hash_file(path: &Path, pin: Option<&fs::File>, stop: &impl Fn()->bool, game: &Game) -> io::Result<(String, u64, fs::File, crate::signature::Signature)> {
    let actual = path.canonicalize()?;
    if !fixed_disk(&actual) { return Err(io::Error::other("resolved path not on fixed disk")); }
    let mut f = OpenOptions::new().read(true).share_mode(1).open(&actual)?;
    if let Some(pin)=pin { verify_pin(pin,&f)?; }
    let before = f.metadata()?;
    if !before.is_file() || before.len() > MAX_FILE { return Err(io::Error::other("file size or type not supported")); }
    let modified = before.modified().ok();
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        if stop() || !game.alive() { return Err(io::Error::other("audit stopped")); }
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        total += n as u64;
        if total > MAX_FILE { return Err(io::Error::other("file grew beyond limit")); }
        ctx.update(&buf[..n]);
    }
    if stop() || !game.alive() { return Err(io::Error::other("audit stopped")); }
    let sig = crate::signature::inspect(&mut f, &actual)?;
    let after = f.metadata()?;
    if total != before.len() || after.len() != before.len() || after.modified().ok() != modified { return Err(io::Error::other("file changed during hash")); }
    let hash = ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("");
    Ok((hash, total, f, sig))
}

// RTI02 Loaded Image Consistency. Uses loader metadata plus existing disk hashes.
// These results are not a measurement of bytes in the mapped image.
const RTI_REQUIRED: &[&str] = &["hl.exe", "hw.dll", "cstrike/cl_dlls/client.dll"];
fn rti_classify(expected: Option<&(u64,String)>, direct: bool,
    actual: Option<(u64,&str)>) -> &'static str {
    match (expected,direct,actual) {
        (None,_,_) => "NOT_IN_SIGNED_PROFILE",
        (Some(_),false,_) | (Some(_),true,None) => "INCOMPLETE",
        (Some((len,hash)),true,Some((n,h))) if *len==n && hash.as_str()==h => "DISK_MATCH",
        (Some(_),true,Some(_)) => "DISK_DIFFERENT",
    }
}
#[cfg(test)] mod rti_loaded_tests {
    use super::*;
    #[test] fn signed_match(){let a=(10,"abc".to_string());assert_eq!(rti_classify(Some(&a),true,Some((10,"abc"))),"DISK_MATCH");}
    #[test] fn changed(){let a=(10,"abc".to_string());assert_eq!(rti_classify(Some(&a),true,Some((10,"def"))),"DISK_DIFFERENT");assert_eq!(rti_classify(Some(&a),true,Some((11,"abc"))),"DISK_DIFFERENT");}
    #[test] fn incomplete(){let a=(10,"abc".to_string());assert_eq!(rti_classify(Some(&a),false,Some((10,"abc"))),"INCOMPLETE");assert_eq!(rti_classify(Some(&a),true,None),"INCOMPLETE");}
    #[test] fn other(){assert_eq!(rti_classify(None,true,Some((10,"abc"))),"NOT_IN_SIGNED_PROFILE");}
}

fn report_field(p: &Path) -> String { p.to_string_lossy().escape_debug().to_string() }
use fronchguard_protocol::integrity_report as ir;
use fronchguard_protocol::loaded_report as lr;
use crate::resource_job::Cancel;
#[path="module_watch.rs"]
mod watch;
#[path="module_policy.rs"]
mod policy;
#[cfg(test)]
#[path="a4_tests.rs"]
mod a4;
use watch::{layout,verify_pin,Watch};
#[derive(Clone,Default)]
pub struct ScanState {
    runtime: Arc<Mutex<crate::admission::Runtime>>,
    pins: Arc<crate::integrity::Pins>,
    watch: Arc<Mutex<Watch>>,
    code: Arc<Mutex<Option<code_integrity::Plan>>>,
    active: Arc<AtomicU64>,
    latest: Arc<Mutex<Option<(u64,Instant,ir::Report)>>>,
    loaded: Arc<Mutex<Option<(u64,Instant,lr::Report)>>>,
}
impl ScanState {
    pub fn new(pins:crate::integrity::Pins)->Self{Self{pins:Arc::new(pins),..Self::default()}}
    pub fn activate(&self,generation:u64) { self.active.store(generation,Ordering::Release); }
    pub fn clear(&self) {
        self.active.store(0,Ordering::Release);
        // Never wait for a memory sample on the heartbeat thread.
        if let Ok(mut slot)=self.code.try_lock(){*slot=None;}
    }
    pub fn runtime(&self,generation:u64)->u8{
        use fronchguard_protocol::admission as d;
        if generation==0 || generation!=self.active(){return d::STARTING;}
        self.runtime.lock().map(|r|r.get(generation)).unwrap_or(d::STALE)
    }
    fn code_tick(&self,generation:u64,stable:bool,rows:Option<&Inventory>)->Option<String>{
        let mut slot=self.code.lock().ok()?;
        if self.active()!=generation{return None;}
        if !slot.as_ref()?.owns(generation){return None;}
        if !stable || rows.is_none(){
            use fronchguard_protocol::admission as d;
            self.runtime.lock().ok()?.update(generation,if rows.is_some(){d::MODULE}else{d::STALE});
            *slot=None;
            return Some(format!("A5 CODE_UNAVAILABLE generation={generation} continuity_lost"));
        }
        let plan=slot.as_mut()?;
        let event=plan.tick(generation,rows?);
        if self.active()==generation{self.runtime.lock().ok()?.update(generation,plan.verdict(generation));}
        if self.active()!=generation{*slot=None;return None;}
        event
    }
    fn active(&self)->u64 { self.active.load(Ordering::Acquire) }
    fn publish(&self,generation:u64,started:Instant,mut r:ir::Report){
        r.sample=1;
        if let Ok(mut slot)=self.latest.lock(){if self.active()==generation && generation!=0{*slot=Some((generation,started,r));}}
    }
    fn publish_loaded(&self,generation:u64,r:lr::Report){
        if !r.valid(){return;}
        if let Ok(mut slot)=self.loaded.lock(){if self.active()==generation && generation!=0{*slot=Some((generation,Instant::now(),r));}}
    }
    pub fn loaded_report(&self,generation:u64)->Option<lr::Report>{
        let (owner,completed,mut r)=(*self.loaded.try_lock().ok()?)?;
        if generation==0||owner!=generation||self.active()!=generation{return None;}
        if r.stage==lr::OBSERVED && !self.watch.try_lock().ok()?.stable(generation){
            r=lr::Report::unavailable(r.profile);
        }
        r.age_secs=u16::try_from(completed.elapsed().as_secs()).ok()?;
        r.valid().then_some(r)
    }
    pub fn report(&self,generation:u64,last:u64)->Option<ir::Report>{
        let (owner,started,mut r)=(*self.latest.try_lock().ok()?)?;
        if generation==0 || owner!=generation || self.active()!=generation || r.sample<=last{return None;}
        r.age_secs=u16::try_from(started.elapsed().as_secs()).ok()?;
        ir::valid(&r).then_some(r)
    }
}
fn log_file(root:&Path,kind:&str,pid:u32,generation:u64)->io::Result<fs::File>{
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
    OpenOptions::new().create_new(true).write(true).open(root.join(format!("{kind}-{pid}-{generation}-{stamp}.tsv")))
}
fn low_priority()->io::Result<()> {
    use windows_sys::Win32::System::Threading::{GetCurrentThread,SetThreadPriority,THREAD_PRIORITY_BELOW_NORMAL};
    if unsafe{SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_BELOW_NORMAL)}==0{Err(io::Error::last_os_error())}else{Ok(())}
}
// Called exactly once by the existing serial resource-job worker, after server-confirmed binding.
// No TLS or game writes. Later generations cannot use a cancelled generation's report.
pub fn initial_scan(pid:u32,created:u64,exe:&Path,root:&Path,generation:u64,cancel:&Cancel,state:&ScanState){
    let stopped=||cancel.requested() || state.active()!=generation;
    let profile=if matches!(crate::launcher::Mode::detect(exe),crate::launcher::Mode::Steam){crate::integrity::Profile::Steam}else{crate::integrity::Profile::Gold};
    let started=Instant::now();
    let unavailable=ir::Report{sample:1,age_secs:0,profile:if profile==crate::integrity::Profile::Steam{ir::STEAM}else{ir::GOLD},reference:ir::UNAVAILABLE,manifest:[0;32],counts:[0;4]};
    if stopped(){return;}
    println!("INTEGRITY SCAN START generation={generation}; once per binding");
    let result=(||->io::Result<()> {
        low_priority()?;
        let game=Game::find()?.ok_or_else(||io::Error::other("game disappeared"))?;
        if game.pid!=pid||game.created!=created||key(&game.exe)!=key(exe){return Err(io::Error::other("game identity changed"));}
        let stop=||stopped()||!game.alive();
        let mut out=log_file(root,"module-audit",pid,generation)?;
        writeln!(out,"# LAB initial connection snapshot; disk observations only; signature local policy, no revocation check")?;
        let r=crate::integrity::game_root(exe,profile).and_then(|g|crate::integrity::check_report(&g,&root.join("integrity"),profile,&mut out,&stop));
        if stop(){return Ok(());}
        let summary=match r{Ok(Some(r))=>r,Ok(None)=>unavailable,Err(e)=>{writeln!(out,"# INTEGRITY INCOMPLETE {:?} detail={}",e.kind(),e.to_string().escape_debug())?;unavailable}};
        out.flush()?;
        state.publish(generation,started,summary);
        println!("INTEGRITY SCAN END generation={generation} elapsed_ms={}",started.elapsed().as_millis());
        if stop(){return Ok(());}
        // Once per bound connection; isolated diagnostic, not authorization.
        if let Err(e) = crate::rti02_report::record(root, profile == crate::integrity::Profile::Steam, generation, &mut out) {
            eprintln!("RTI02 LOCAL DIAGNOSTIC UNAVAILABLE: {e}");
        }
        if stop(){return Ok(());}
        println!("MODULE BASELINE START generation={generation}");
        let began=Instant::now();
        let windows=windows_dir()?;
        let rows=sample(&game)?;
        let signed=crate::integrity::game_root(exe,profile).and_then(|g| {
            crate::integrity::signed_rows(&root.join("integrity"),profile,&summary).map(|r|(g,r))
        });
        let mut expected_paths=BTreeMap::new();
        let mut rti_counts:BTreeMap<&str,usize>=BTreeMap::new();
        if let Ok((g,refs))=&signed {
            for (rel,f) in refs {expected_paths.insert(key(&g.join(rel)),(rel,f));}
            if expected_paths.len()!=refs.len(){return Err(io::Error::other("ambiguous signed paths"));}
        } else {writeln!(out,"# RTI02 LOADED_IMAGE generation={generation} SIGNED_REFERENCE_UNAVAILABLE")?;}

        if signed.is_ok() {
            let mut watch=state.watch.lock().map_err(|_|io::Error::other("module watch"))?;
            if stop(){return Ok(());}
            *watch=Watch::start(generation,expected_paths.keys(),&rows);
        }
        writeln!(out,"sample\timage_size\tobserved_path\tdisk_path\tpath_state\tdisk_bytes\tsha256\tstatus\tsignature\tsignature_source\tcode\tsigner")?;
        let (mut hashed,mut errors)=(0,0);
        let mut signatures:BTreeMap<&str,usize>=BTreeMap::new();
        let mut gold_candidate=false;
        let mut external_reviews=0usize;
        let mut code=code_integrity::Plan::default();
        for m in rows.values(){
            if stop(){return Ok(());}
            let module_key=key(&m.path);
            let expected=expected_paths.get(&module_key);
            let mut outcome="INCOMPLETE";
            if signed.is_ok() && expected.is_none() {
                if let Some(name)=m.path.file_name().and_then(|n|n.to_str()) {
                    if RTI_REQUIRED.iter().any(|rel|rel.rsplit('/').next().is_some_and(|n|n.eq_ignore_ascii_case(name))) {
                        *rti_counts.entry("CORE_PATH_UNEXPECTED").or_default()+=1;
                        writeln!(out,"# RTI02 LOADED_IMAGE generation={generation} CORE_PATH_UNEXPECTED {}",report_field(&m.path))?;
                    } else if state.pins.keys().any(|rel|rel.rsplit('/').next().is_some_and(|n|n.eq_ignore_ascii_case(name))) {
                        *rti_counts.entry("PROFILE_PATH_UNEXPECTED").or_default()+=1;
                        writeln!(out,"# A3 PROFILE_PATH_UNEXPECTED {}",report_field(&m.path))?;
                    }
                }
            }
            let result=locate(&m.path,&windows).and_then(|(disk,path_state)|{
                let pin=match expected {
                    Some((rel,_)) if rel.as_str()!="hl.exe"=>Some(state.pins.get(rel.as_str()).ok_or_else(||io::Error::other("missing profile pin"))?),
                    _=>None,
                };
                let (hash,len,file,sig)=hash_file(&disk,pin,&stop,&game)?;
                writeln!(out,"1\t{}\t{}\t{}\t{path_state}\t{len}\t{hash}\tDISK_HASH_OBSERVED\t{}\t{}\t0x{:08X}\t{}",m.size,report_field(&m.path),report_field(&disk),sig.status,sig.source,sig.code,sig.signer.escape_debug())?;
                if external_review(expected.is_some(),sig.status){external_reviews+=1;}
                if let Some((rel,f))=expected {
                    outcome=rti_classify(Some(*f),path_state=="OBSERVED_PATH" && key(&disk)==module_key,Some((len,hash.as_str())));
                    // This branch requires a verified signed row and a successful file ID check.
                    gold_candidate |= policy::gold_candidate(&summary,rel,outcome,len,&hash,&sig);
                    if outcome=="DISK_MATCH" && code.add(rel,m,file).is_err(){
                        writeln!(out,"# A5 CODE_REFERENCE_UNAVAILABLE {rel}")?;
                    }
                }
                *signatures.entry(sig.status).or_default()+=1;hashed+=1;Ok(())
            });
            if result.is_err(){errors+=1;writeln!(out,"1\t{}\t{}\t-\t-\t-\t-\tNOT_VERIFIED\tNOT_CHECKED\t-\t-\t-",m.size,report_field(&m.path))?;}
            if let Some((rel,_))=expected {
                if result.is_err(){outcome="INCOMPLETE";}
                *rti_counts.entry(outcome).or_default()+=1;
                writeln!(out,"# RTI02 LOADED_IMAGE generation={generation} {rel} {outcome}")?;
            }

        }
        if stop(){return Ok(());}
        let mut loaded=lr::Report::unavailable(summary.profile);
        if signed.is_ok() {
            for (k,(rel,_)) in &expected_paths {
                if !rows.contains_key(k) {
                    let label=if RTI_REQUIRED.contains(&rel.as_str()){"CORE_NOT_OBSERVED"}else{"PROFILE_NOT_OBSERVED"};
                    *rti_counts.entry(label).or_default()+=1;
                    writeln!(out,"# RTI02 LOADED_IMAGE generation={generation} {rel} {label}")?;
                }
            }
            let count=|name:&str|->u16{rti_counts.get(name).copied().unwrap_or(0) as u16};
            let (matched,different,incomplete)=(count("DISK_MATCH"),count("DISK_DIFFERENT"),count("INCOMPLETE"));
            loaded=lr::Report{stage:lr::OBSERVED,profile:summary.profile,age_secs:0,manifest:summary.manifest,
                counts:[expected_paths.len() as u16,matched+different+incomplete,matched,different,incomplete,count("CORE_NOT_OBSERVED")+count("PROFILE_NOT_OBSERVED"),count("CORE_PATH_UNEXPECTED")]};
            if !loaded.valid(){return Err(io::Error::other("inconsistent loaded image counts"));}
            writeln!(out,"# RTI02 LOADED_IMAGE_SUMMARY generation={generation} {:?}; loader metadata and disk only; not memory integrity",rti_counts)?;
        }
        if loaded.stage==lr::OBSERVED {
            let closing=sample(&game);
            let mut watch=state.watch.lock().map_err(|_|io::Error::other("module watch"))?;
            watch.observe(generation,closing.as_ref().ok());
            // v8 can encode unexpected core paths only.
            if !watch.stable(generation)||rti_counts.contains_key("PROFILE_PATH_UNEXPECTED"){loaded=lr::Report::unavailable(summary.profile);}
            writeln!(out,"# A3 PROFILE_LAYOUT stable={}",watch.stable(generation))?;
        }
        if external_reviews!=0 && !stop(){
            crate::security_events::record(crate::security_events::Event::D3_EXTERNAL_REVIEW);
            writeln!(out,"# D3 EXTERNAL_REVIEW generation={generation} count={external_reviews}")?;
            println!("FG D3 EXTERNAL_REVIEW count={external_reviews}");
        }
        if gold_candidate && policy::accept_gold(&loaded) {
            policy::mark_accepted(&mut signatures)?;
            writeln!(out,"# MODULE_POLICY generation={generation} vstdlib_d.dll ACCEPTED_GOLD_SIGNED_PROFILE authenticode=HASH_MISMATCH")?;
        }
        writeln!(out,"# RTI02 LAB08 generation={generation} counts={:?}; GAME_RUNTIME=UNAVAILABLE",loaded.counts)?;
        writeln!(out,"# SAMPLE_COMPLETE 1 modules={} hashed={hashed} errors={errors}",rows.len())?;out.flush()?;
        if !stop(){state.publish_loaded(generation,loaded);}
        if !stop() && loaded.stage==lr::OBSERVED && loaded.counts[3..]==[0,0,0,0]
            && summary.reference==ir::SIGNED && summary.counts[1..]==[0,0,0] && code.arm(generation,&game) {
            if let Ok(mut slot)=state.code.lock(){
                if !stop(){*slot=Some(code);}
            }
        } else if !stop(){eprintln!("A5 CODE_UNAVAILABLE generation={generation}");}
        println!("MODULE BASELINE END generation={generation} modules={} hashed={hashed} errors={errors} elapsed_ms={}",rows.len(),began.elapsed().as_millis());
        println!("MODULE SIGNATURES sample=1 {:?} read_errors={errors}",signatures);
        Ok(())
    })();
    if let Err(e)=result{
        if !stopped(){
            // Preserve an already published file result if only the module baseline failed.
            let published=state.latest.lock().map(|v|v.as_ref().is_some_and(|(g,_,_)|*g==generation)).unwrap_or(true);
            if !published{state.publish(generation,started,unavailable);}
            state.publish_loaded(generation,lr::Report::unavailable(unavailable.profile));
            eprintln!("INITIAL AUDIT INCOMPLETE generation={generation} {:?}; authorization unchanged",e.kind());
        }
    }
}
// Existing cadence. No module disk reads or signature checks here.
// A5 runs only on the signed inventory, independently from the heartbeat.
fn observe(pid:u32,created:u64,exe:PathBuf,root:PathBuf,stop:&AtomicBool,state:&ScanState)->io::Result<()> {
    low_priority()?;
    let game=Game::find()?.ok_or_else(||io::Error::other("game disappeared"))?;
    if game.pid!=pid||game.created!=created||key(&game.exe)!=key(&exe){return Err(io::Error::other("game identity changed"));}
    let mut generation=0;
    let mut prev:Option<Inventory>=None;
    let mut out:Option<fs::File>=None;
    let mut unavailable=false;
    while game.alive()&&!stop.load(Ordering::Acquire){
        let current=state.active();
        if current!=generation{generation=current;prev=None;out=None;unavailable=false;}
        if generation!=0{
            let snapshot=sample(&game);
            let event=state.watch.lock().ok().and_then(|mut watch|{
                if watch.observe(generation,snapshot.as_ref().ok()){
                    eprintln!("MODULE A3 PROFILE CONTINUITY UNKNOWN generation={generation}");
                }
                state.code_tick(generation,watch.stable(generation),snapshot.as_ref().ok())
            });
            if let Some(line)=event.filter(|_|state.active()==generation && game.alive()){
                println!("{line}");
                if out.is_none(){out=log_file(&root,"module-delta",pid,generation).ok();}
                if let Some(log)=out.as_mut(){
                    if writeln!(log,"# {line}").is_err(){eprintln!("A5 LOCAL LOG UNAVAILABLE");}
                }
            }
            match snapshot{
                Ok(rows) if state.active()==generation=>{
                    let changes=prev.as_ref().map(|old|diff(old,&rows));
                    if prev.is_none()||unavailable||changes.is_some_and(|d|d!=(0,0,0)){
                        if out.is_none(){out=Some(log_file(&root,"module-delta",pid,generation)?);}
                        let log=out.as_mut().unwrap();
                        if let Some(old)=prev.as_ref(){
                            let (added,removed,changed)=diff(old,&rows);
                            for (k,m) in &rows{if !old.contains_key(k){writeln!(log,"ADDED\t{}\t{}",m.size,report_field(&m.path))?;}else if old[k].size!=m.size{writeln!(log,"SIZE_CHANGED\t{}\t{}",m.size,report_field(&m.path))?;}else if old[k].base!=m.base{writeln!(log,"BASE_CHANGED\t{}\t{}",m.size,report_field(&m.path))?;}}
                            for (k,m) in old{if !rows.contains_key(k){writeln!(log,"REMOVED\t{}\t{}",m.size,report_field(&m.path))?;}}
                            println!("MODULE DELTA generation={generation} added={added} removed={removed} changed={changed}; metadata only");
                        }else{writeln!(log,"# INITIAL inventory={} (metadata only)",rows.len())?;}
                        if unavailable{writeln!(log,"# OBSERVATION RESUMED; gap not covered")?;}
                        log.flush()?;
                    }
                    prev=Some(rows);unavailable=false;
                },
                Err(_) if !unavailable && state.active()==generation=>{
                    unavailable=true;
                    if out.is_none(){out=Some(log_file(&root,"module-delta",pid,generation)?);}
                    writeln!(out.as_mut().unwrap(),"# SAMPLE_UNAVAILABLE; gap not covered")?;
                    eprintln!("MODULE OBSERVATION UNAVAILABLE generation={generation}; no action");
                },
                _=>{}
            }
        }
        let end=Instant::now()+INTERVAL;
        while Instant::now()<end && game.alive() && !stop.load(Ordering::Acquire) && state.active()==generation{thread::sleep(Duration::from_millis(100));}
    }
    Ok(())
}
pub struct Audit { stop:Arc<AtomicBool>, worker:Option<thread::JoinHandle<()>> }
impl Audit {
    pub fn start(game:&Game,root:&Path,state:ScanState)->io::Result<Self>{
        if !cfg!(target_pointer_width="64"){return Err(io::Error::other("64-bit LAB client required"));}
        let (pid,created,exe,root)=(game.pid,game.created,game.exe.clone(),root.to_owned());
        let stop=Arc::new(AtomicBool::new(false));let signal=stop.clone();
        let worker=thread::Builder::new().name("fg-module-observer".into()).spawn(move||{
            if let Err(e)=observe(pid,created,exe,root,&signal,&state){eprintln!("MODULE OBSERVATION UNAVAILABLE {:?}; no action",e.kind());}
        })?;
        Ok(Self{stop,worker:Some(worker)})
    }
}
impl Drop for Audit {fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(t)=self.worker.take(){if t.join().is_err(){eprintln!("MODULE OBSERVER failed");}}}}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn normalizes_case() { assert_eq!(key(Path::new(r"C:\Windows\A.dll")), key(Path::new(r"\\?\c:\windows\a.DLL"))); }
    #[test] fn candidate_only_driverstore() { assert_eq!(driver_candidate(Path::new(r"C:\WINDOWS\SysWOW64\DriverStore\FileRepository\a\b.dll"),Path::new(r"C:\Windows")), Some(PathBuf::from(r"C:\Windows\System32\DriverStore\filerepository\a\b.dll"))); assert!(driver_candidate(Path::new(r"C:\Windows\SysWOW64\a.dll"),Path::new(r"C:\Windows")).is_none()); }
    #[test] fn reject_traversal() { assert!(driver_candidate(Path::new(r"C:\Windows\SysWOW64\DriverStore\..\a.dll"),Path::new(r"C:\Windows")).is_none()); }
    fn m(p:&str,s:u32)->Module { Module{path:PathBuf::from(p),size:s,base:1} }
    #[test] fn delta() { let mut a=Inventory::new(); let mut b=Inventory::new(); for x in [m(r"C:\a.dll",1),m(r"C:\b.dll",2)] {put(&mut a,x).unwrap();} for x in [m(r"c:\A.DLL",3),m(r"C:\c.dll",1)] {put(&mut b,x).unwrap();} assert_eq!(diff(&a,&b),(1,1,1)); }
    #[test] fn conflicting_duplicate() { let mut a=Inventory::new(); put(&mut a,m(r"C:\a.dll",1)).unwrap(); assert!(put(&mut a,m(r"c:\A.dll",2)).is_err()); }
    fn fixture()->ir::Report{ir::Report{sample:0,age_secs:0,profile:ir::STEAM,reference:ir::SIGNED,manifest:[42;32],counts:[13,0,0,0]}}
    #[test] fn report_is_connection_scoped(){let s=ScanState::default();s.activate(1);s.publish(1,Instant::now(),fixture());assert_eq!(s.report(1,0).unwrap().sample,1);assert!(s.report(1,1).is_none());s.clear();assert!(s.report(1,0).is_none());s.activate(2);s.publish(1,Instant::now(),fixture());assert!(s.report(2,0).is_none());s.publish(2,Instant::now(),fixture());assert!(s.report(2,0).is_some());}
    #[test] fn old_unsent_report_is_not_refreshed(){let s=ScanState::default();s.activate(1);s.publish(1,Instant::now()-Duration::from_secs(90),fixture());assert!(s.report(1,0).is_none());}
}

#[cfg(test)]mod lab08_state_tests{
    use super::*;
    #[test]fn connection_scope(){let s=ScanState::default();let r=lr::Report::unavailable(ir::STEAM);s.activate(1);s.publish_loaded(1,r);assert!(s.loaded_report(1).is_some());s.clear();assert!(s.loaded_report(1).is_none());s.activate(2);s.publish_loaded(1,r);assert!(s.loaded_report(2).is_none());s.publish_loaded(2,r);assert!(s.loaded_report(2).is_some());}
}

fn external_review(profile:bool,status:&str)->bool{
    !profile && matches!(status,"HASH_MISMATCH"|"REVOKED")
}
#[test]
fn d3_external_signature_review(){
    assert!(external_review(false,"HASH_MISMATCH"));
    assert!(external_review(false,"REVOKED"));
    assert!(!external_review(true,"HASH_MISMATCH"));
    assert!(!external_review(false,"NO_SIGNATURE_FOUND"));
    assert!(!external_review(false,"UNTRUSTED_ROOT"));
}
