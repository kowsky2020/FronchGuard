//! LAB10-D2-A1: bounded local Worker event journal; not attestation.
use std::{fs::{self, File, OpenOptions}, io::{self, Write}, path::Path, sync::{Mutex, OnceLock}, time::{SystemTime, UNIX_EPOCH}};
const MAX_EVENTS: u32 = 256;
const MAX_FILES: usize = 128;
use crate::simulation::{Evaluation,IDS,POLICY,Status};

#[derive(Clone,Copy,Debug,PartialEq)]
pub enum Source {Manual,Steam,GoldClient}

#[derive(Default)]
pub struct Review {
    pub date:u32,
    pub extra:Option<u32>,
    pub kmci:Option<bool>,
    pub hvci:Option<bool>,
    pub audit:Option<bool>,
    pub ci_policy:Option<u8>,
    pub driver:Option<[u16;4]>,
    pub kb:Option<u32>,
}
impl Review {
    fn fields(&self)->String {
        let number=|v:Option<u32>|v.map_or_else(||"null".to_string(),|n|n.to_string());
        let driver=self.driver.map_or_else(||"null".to_string(),|[a,b,c,d]|format!(r#""{a}.{b}.{c}.{d}""#));
        let flag=|v:Option<bool>|match v {Some(true)=>"true",Some(false)=>"false",None=>"null"};
        format!(r#","review_utc":{},"kmci_extra_mask":{},"driver_enforced_version":{},"build_reference_kb":{},"kmci_enforced":{},"hvci_kernel":{},"hvci_audit":{},"ci_policy_cim":{}"#,
            self.date,number(self.extra),driver,number(self.kb),flag(self.kmci),flag(self.hvci),flag(self.audit),number(self.ci_policy.map(u32::from)))
    }
}

// Only closed vocabulary and counters. No console text or game paths.
fn summary(source:Source, attempt:&Evaluation, cancelled:bool, ms:u128)->String {
    let mut rows=Vec::with_capacity(8);
    let mut checked=attempt.clone();
    if !cancelled {checked.reconcile();}
    for ((id,row),raw) in IDS.iter().zip(checked.readings()).zip(attempt.readings()) {
        let state=match row.status {Status::Pass=>"CUMPLE",Status::Fail=>"NO_CUMPLE",Status::Unknown=>"INDETERMINADO"};
        rows.push(format!(r#""{id}":{{"state":"{state}","reason":"{}","observed":"{}","evidence":"{:?}"}}"#,row.reason,raw.reason,row.evidence()));
    }
    let s=attempt.sources;
    #[cfg(windows)]
    let catalog=format!(r#","catalog":"{}","catalog_end_exclusive_utc":{}"#,crate::windows_updates::CATALOG,crate::windows_updates::END_EXCLUSIVE);
    #[cfg(not(windows))]
    let catalog="";
    format!(r#","policy":"{POLICY}"{catalog},"source":"{source:?}","simulated":true,"enforced":false,"decision":"{}","elapsed_ms":{ms},"checks":{{{}}},"sources":{{"tool":"{}","device_guard":"{}","boot_time":"{}","event_3099":"{}","timeout_retry":{}}}"#,
        attempt.decision(cancelled).code(),rows.join(","),s.tool.code(),s.guard.code(),s.boot.code(),s.event.code(),s.retried)
}
static LOG: OnceLock<Mutex<Option<Journal>>> = OnceLock::new();
struct Journal { file: File, seq: u32 }
#[derive(Clone, Copy, Debug)]
#[allow(non_camel_case_types)]
pub enum Event {
    K19_SIMULATION,
    WORKER_START, WORKER_ACG_ACTIVE, WORKER_ACG_UNAVAILABLE,
    K11_UEFI_OK, K11_UEFI_OFF, K11_UEFI_UNKNOWN,
    K11_SECURE_BOOT_OK, K11_SECURE_BOOT_OFF, K11_SECURE_BOOT_UNKNOWN,
    K11B_WINDOWS_ON, K11B_WINDOWS_OFF, K11B_WINDOWS_UNKNOWN, K11B_CONFLICT,
    K18B_MEASURED_ON, K18B_MEASURED_OFF, K18B_MEASURED_UNKNOWN,
    K12_TPM20_STORAGE_READY, K12_TPM_NOT_READY, K12_TPM_INCOMPATIBLE, K12_TPM_UNKNOWN,
    K13_VBS_CFG_ON, K13_VBS_CFG_OFF, K13_VBS_CFG_UNKNOWN,
    K13_HVCI_CFG_ON, K13_HVCI_CFG_OFF, K13_HVCI_CFG_UNKNOWN,
    K13_VBS_INFERRED, K13_VBS_UNKNOWN,
    K13_HVCI_RUNNING, K13_HVCI_STOPPED, K13_HVCI_UNKNOWN,
    K14_KMCI_ENABLED, K14_KMCI_DISABLED, K14_KMCI_UNKNOWN, K14_KMCI_REVIEW,
    K14_KMCI_EXTRA_FLAGS, K14_KMCI_CONFLICT,
    K15_CFG_ON, K15_CFG_OFF, K15_CFG_UNKNOWN,
    K15_DRIVER_INFERRED, K15_DRIVER_UNKNOWN, K15_DRIVER_CONFLICT,
    K16_MONTHLY_MATCH, K16_MONTHLY_BELOW, K16_UNSUPPORTED, K16_UPDATES_UNKNOWN,
    K19E_SECURITY_MATCH,
    K18_VBS_RUNNING, K18_VBS_STOPPED, K18_DRIVER_LOADED, K18_DRIVER_AUDIT, K18_CI_POLICY_ENFORCED,
    WORKER_IMAGE_LOAD_ACTIVE, WORKER_IMAGE_LOAD_UNAVAILABLE,
    WORKER_EXTENSIONS_BLOCKED, WORKER_EXTENSIONS_UNAVAILABLE, WORKER_PROTECTION_LOST,
    A8_MEMORY_SUMMARY, D3_WINDOWS_DENIED, D3_RELEASE_DENIED, D3_ADMISSION_DENIED, D3_READY, D3_EXTERNAL_REVIEW,
    HEALTHCHECK_OK, HEALTHCHECK_FAILED, WORKER_ERROR, WORKER_EXIT,
    PREFLIGHT_STEAM_OK, PREFLIGHT_GOLDCLIENT_OK, PREFLIGHT_REJECTED,
    A2_IMAGE_PINNED, A2_IDENTITY_REJECTED, A2_JOB_CONFIRMED,
    GAME_SUPERVISED, SUPERVISION_LOST, GAME_SUPERVISION_ENDED,
    SERVER_BIND_REPORTED, BINDING_RELEASED, SESSION_ERROR,
}
fn now_ms() -> io::Result<u128> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d|d.as_millis()).map_err(io::Error::other)
}
fn ordinary_dir(path: &Path) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let linked = { use std::os::windows::fs::MetadataExt; md.file_attributes() & 0x400 != 0 };
    #[cfg(not(windows))]
    let linked = md.file_type().is_symlink();
    if !md.is_dir() || linked { return Err(io::Error::other("unsafe journal directory")); }
    Ok(())
}
impl Journal {
    fn open(root: &Path) -> io::Result<Self> {
        Self::open_for(root,false)
    }
    fn open_for(root:&Path,manual:bool)->io::Result<Self>{
        ordinary_dir(root)?;
        // Manual retries must not consume the session journal's file budget.
        let dir = root.join(if manual {"security-simulations"}else{"security-events"});
        match fs::create_dir(&dir) {
            Ok(()) => {},
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
            Err(e) => return Err(e),
        }
        ordinary_dir(&dir)?;
        // Never automatically erase evidence. Stop creating logs at this bound.
        for (i, entry) in fs::read_dir(&dir)?.enumerate() {
            entry?;
            if i >= MAX_FILES - 1 { return Err(io::Error::other("journal directory full; archive logs")); }
        }
        let path = dir.join(format!("security-events-{}-{}.jsonl", now_ms()?, std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(windows)]
        { use std::os::windows::fs::OpenOptionsExt; options.share_mode(1); }
        Ok(Self { file: options.open(path)?, seq: 0 })
    }
    fn write(&mut self, event: Event) -> io::Result<()> {
        self.append(event,"")
    }
    fn append(&mut self,event:Event,fields:&str)->io::Result<()> {
        if self.seq >= MAX_EVENTS { return Err(io::Error::other("journal event limit")); }
        let seq = self.seq + 1;
        // Only closed enum values and numeric fields; never log secrets or arbitrary text.
        let line = format!("{{\"schema\":1,\"utc_ms\":{},\"worker_pid\":{},\"seq\":{},\"event\":\"{:?}\",\"scope\":\"LOCAL_WORKER_OBSERVATION\"{fields}}}\n",
            now_ms()?, std::process::id(), seq, event);
        self.file.write_all(line.as_bytes())?;
        self.seq = seq;
        Ok(())
    }
}
pub fn init() {
    let opened = std::env::current_exe().and_then(|p| {
        Journal::open(p.parent().ok_or_else(||io::Error::other("missing worker directory"))?)
    });
    let journal = match opened {
        Ok(j) => Some(j),
        Err(_) => { eprintln!("FG SECURITY JOURNAL UNAVAILABLE; authorization unchanged"); None }
    };
    let _ = LOG.set(Mutex::new(journal));
}
pub fn record(event: Event) {
    let _=write_session(|j|j.write(event));
}
pub fn memory(generation:u64,counts:[usize;8]){
    if generation==0 || counts.iter().sum::<usize>()>24{return;}
    let [query_failed,protection,matched,relocated,different,changed,nonresident,read_failed]=counts;
    let fields=format!(r#","generation":{generation},"matched":{matched},"different":{different},"changed":{changed},"protection":{protection},"relocated_unverified":{relocated},"nonresident":{nonresident},"query_failed":{query_failed},"read_failed":{read_failed}"#);
    let _=write_session(|j|j.append(Event::A8_MEMORY_SUMMARY,&fields));
}
fn write_session(write:impl FnOnce(&mut Journal)->io::Result<()>)->bool {
    let Some(log) = LOG.get() else { return false };
    let Ok(mut guard) = log.lock() else { return false };
    if let Some(j) = guard.as_mut() {
        if write(j).is_err() {
            *guard = None;
            eprintln!("FG SECURITY JOURNAL STOPPED; authorization unchanged");
        } else {
            return true;
        }
    }
    false
}
fn manual(root:&Path,fields:&str)->io::Result<()>{
    Journal::open_for(root,true)?.append(Event::K19_SIMULATION,fields)
}
pub fn simulate(source:Source,attempt:&Evaluation,cancelled:bool,ms:u128,review:&Review){
    let fields=summary(source,attempt,cancelled,ms)+&review.fields();
    let saved=match source {
        Source::Manual=>std::env::current_exe().ok().is_some_and(|p|p.parent().is_some_and(|root|manual(root,&fields).is_ok())),
        _=>write_session(|j|j.append(Event::K19_SIMULATION,&fields))
    };
    let _=writeln!(std::io::stdout(),"FG K1.9 SIMULACION politica={POLICY} origen={source:?} decision={} aplicada=false guardada={saved} ms={ms}",attempt.decision(cancelled).code());
    if !cancelled {
        let s=attempt.sources;
        let _=writeln!(std::io::stdout(),"FG-K19C/1 {} {} {} {} {}",s.tool.code(),s.guard.code(),s.boot.code(),s.event.code(),s.retried);
        let _=writeln!(std::io::stdout(),"FG-K19/1 {POLICY} {} {saved}",attempt.decision(false).code());
    }
    if !saved{let _=writeln!(std::io::stderr(),"FG K1.9 SIMULATION LOG UNAVAILABLE; authorization unchanged");}
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("fg-journal-test-{}-{:?}", std::process::id(), std::thread::current().id()).replace("(", "").replace(")", ""));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    #[test]
    fn contradictory_sources_are_traceable_without_enforcement(){
        use crate::simulation::{Access, Sources};
        let mut a=Evaluation::default();
        for (id,code) in IDS.into_iter().zip(["ON","ON","STORAGE","ON","ON","UNMAPPED","FILE_ACTIVE","SECURITY"]){
            a.add(id,code);
        }
        a.sources=Sources{tool:Access::Read,guard:Access::Denied,boot:Access::Denied,event:Access::Skipped,retried:false};
        for source in [Source::Manual,Source::Steam,Source::GoldClient]{
            let data=summary(source,&a,false,15);
            assert!(data.contains("DENEGARIA_INDETERMINADO") && data.contains(r#""enforced":false"#));
            assert_eq!(data.matches(r#""reason":"CONFLICT""#).count(),3);
            assert!(data.contains(r#""observed":"FILE_ACTIVE""#));
        }
    }
    #[test]
    fn simulation_records_both_causes_and_filters_arbitrary_text(){
        let t=Temp::new();
        let mut a=Evaluation::default();
        a.add("UEFI","ON");
        a.add("BOOT","MEASURED_OFF");
        a.add("TPM","private\n\"test\"");
        let mut j=Journal::open(&t.0).unwrap();
        for origin in [Source::Steam,Source::GoldClient] {
            j.append(Event::K19_SIMULATION,&summary(origin,&a,false,12)).unwrap();
        }
        j.append(Event::K19_SIMULATION,&summary(Source::Steam,&a,true,13)).unwrap();
        drop(j);
        let path=fs::read_dir(t.0.join("security-events")).unwrap().next().unwrap().unwrap().path();
        let data=fs::read_to_string(path).unwrap();
        assert_eq!(data.lines().count(),3);
        assert_eq!(data.matches("DENEGARIA_INCUMPLIMIENTO").count(),2);
        assert!(data.contains("CANCELADA")&&data.contains("Steam")&&data.contains("GoldClient"));
        assert!(!data.contains("private"));
        for row in data.lines(){
            assert_eq!(row.matches("\"state\":").count(),8);
            assert!(row.contains("INVALID_CODE")&&row.contains("MEASURED_OFF")&&row.contains("MISSING"));
            assert!(row.contains("\"simulated\":true,\"enforced\":false"));
        }
    }
    #[test]
    fn manual_budget_does_not_exhaust_session_journal(){
        let t=Temp::new();
        let dir=t.0.join("security-simulations");
        fs::create_dir(&dir).unwrap();
        for i in 0..MAX_FILES{fs::write(dir.join(i.to_string()),b"").unwrap();}
        let attempt=Evaluation::default();
        assert!(manual(&t.0,&summary(Source::Manual,&attempt,false,12)).is_err());
        assert_eq!(attempt.decision(false),crate::simulation::Decision::DenyUnknown);
        Journal::open(&t.0).unwrap().write(Event::WORKER_START).unwrap();
    }
    #[test]
    fn bounded_records() {
        let t = Temp::new();
        let mut j = Journal::open(&t.0).unwrap();
        for _ in 0..MAX_EVENTS { j.write(Event::WORKER_START).unwrap(); }
        assert!(j.write(Event::WORKER_EXIT).is_err());
        drop(j);
        let path = fs::read_dir(t.0.join("security-events")).unwrap().next().unwrap().unwrap().path();
        let data = fs::read_to_string(path).unwrap();
        assert_eq!(data.lines().count(), MAX_EVENTS as usize);
        assert!(data.lines().next().unwrap().contains("\"seq\":1,\"event\":\"WORKER_START\""));
        assert!(data.lines().last().unwrap().contains("\"seq\":256,"));
    }
    #[test]
    fn refuses_file_as_directory() {
        let t = Temp::new();
        fs::write(t.0.join("security-events"), b"preserve").unwrap();
        assert!(Journal::open(&t.0).is_err());
        assert_eq!(fs::read(t.0.join("security-events")).unwrap(), b"preserve");
    }
    #[test]
    fn refuses_full_directory() {
        let t = Temp::new();
        let dir = t.0.join("security-events");
        fs::create_dir(&dir).unwrap();
        for i in 0..MAX_FILES { fs::write(dir.join(i.to_string()), b"").unwrap(); }
        assert!(Journal::open(&t.0).is_err());
        assert_eq!(fs::read_dir(dir).unwrap().count(), MAX_FILES);
    }
}
