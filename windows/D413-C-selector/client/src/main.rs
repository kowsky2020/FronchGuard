#[cfg(any(windows,test))] mod universal_trust;
#[cfg(all(windows,feature="d16-tpm"))] mod d16_tpm;
#[cfg(all(windows,feature="d16-tpm"))] mod d16_tls;
#[cfg(any(windows,test))] mod trust;
#[cfg(any(windows,test))] mod bundle_core;
#[cfg(any(windows,test))] mod native_fetch;
#[cfg(windows)] mod resources;
#[cfg(any(windows,test))] mod resource_job;
#[cfg(windows)] mod resource_scan;
#[cfg(any(windows, test))] mod auto_pair;
#[cfg(windows)] mod game;
#[cfg(windows)] mod udp_ports;
#[cfg(windows)] mod app;
#[cfg(windows)] mod admission;
#[cfg(all(windows,feature="d3"))] mod release_integrity;
#[cfg(test)] #[path="../../server/gate.rs"] mod server_gate;
#[cfg(windows)] mod launcher;
#[cfg(any(windows, test))] mod launch_logs;
#[cfg(windows)] mod module_audit;
#[cfg(windows)] mod signature;
#[cfg(windows)] mod integrity;
#[cfg(windows)] mod native_protection;
#[cfg(windows)] mod boot_security;
#[cfg(windows)] mod measured_boot;
#[cfg(windows)] mod tpm_security;
#[cfg(windows)] mod diagnostic_tool;
#[cfg(windows)] mod vbs_security;
#[cfg(windows)] mod kernel_ci;
#[cfg(windows)] mod driver_policy;
#[cfg(windows)] mod validation;
#[cfg(windows)] mod windows_updates;
#[cfg(any(windows,test))] mod security_events;
#[cfg(windows)] mod rti02_core;
#[cfg(windows)] mod rti02_reference;
#[cfg(windows)] mod rti02_report;
// Advisory, versioned output. Never include arbitrary error or session text.
#[cfg(windows)]
fn report(id:&str, code:&str) {
    use std::io::Write;
    let _=writeln!(std::io::stdout(),"FG-K17/1 {id} {code}");
}
#[cfg(any(windows,test))] mod simulation;
#[cfg(windows)]
impl simulation::Evaluation {
    fn report(&mut self,id:&str,code:&str) {
        self.add(id,code);
        report(id,code);
    }
}
#[cfg(windows)]
fn windows_diagnostics(source:security_events::Source, cancelled: impl Fn()->bool) -> simulation::Evaluation {
    let start=std::time::Instant::now();
    let mut attempt=simulation::Evaluation::default();
    report("BEGIN","8");
    // Completion describes the probe sequence, never permission to play.
    let mut review=security_events::Review{date:windows_updates::today(),..Default::default()};
    let complete=collect_windows(&mut attempt,&mut review,cancelled);
    security_events::simulate(source,&attempt,!complete,start.elapsed().as_millis(),&review);
    if complete {report("END","8");}
    attempt
}
#[cfg(windows)]
fn collect_windows(attempt:&mut simulation::Evaluation,review:&mut security_events::Review,cancelled:impl Fn()->bool)->bool {
    boot_security::diagnose(Some(attempt));
    if cancelled(){return false;}
    tpm_security::diagnose(Some(attempt));
    if cancelled(){return false;}
    let evidence=validation::collect(&cancelled);
    attempt.sources=evidence.sources;
    if cancelled(){return false;}
    let confirmed=vbs_security::diagnose(Some(attempt),Some(&evidence.guard));
    if cancelled(){return false;}
    let ci=kernel_ci::diagnose(Some(attempt),evidence.ci);
    review.ci_policy=evidence.ci;
    if let Some(native)=ci.map(kernel_ci::signals){
        review.extra=Some(native.extra);
        review.kmci=Some(native.enforced);
        review.hvci=Some(native.hvci);
        review.audit=Some(native.audit);
    }
    if cancelled(){return false;}
    if let validation::DriverLoad::Enforced(version)=evidence.driver {review.driver=Some(version);}
    driver_policy::diagnose(Some(attempt),ci,Some((&evidence,confirmed)),review.date);
    if cancelled(){return false;}
    review.kb=windows_updates::diagnose(Some(attempt),review.date);
    !cancelled()
}
#[cfg(windows)] fn main() {
    use security_events::{record, Event};
    #[cfg(feature="d3")]
    if std::env::args_os().nth(1).is_some_and(|a|a=="--fg-stage-verified"){
        let args=std::env::args_os().skip(2).collect::<Vec<_>>();
        let [source,parent,digest]=args.as_slice() else{std::process::exit(2)};
        let exe=std::env::current_exe().expect("executable path");
        let Ok(_locks)=release_integrity::verify_worker(exe.parent().unwrap()) else{std::process::exit(4);};
        match release_integrity::stage_verified(std::path::Path::new(source),std::path::Path::new(parent),digest.to_str().unwrap_or("")){
            Ok(p)=>println!("FG D3 STAGED {}",p.display()),
            Err(e)=>{eprintln!("FG D3 STAGING REJECTED {e}");std::process::exit(4);}
        }
        return;
    }
    #[cfg(feature="d3")]
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--fg-d3-check")]){
        let result=windows_diagnostics(security_events::Source::Manual,||false);
        match admission::windows(result){
            Ok(_)=>println!("FG D3 WINDOWS READY"),
            Err(why)=>{println!("FG D3 DENIED Windows {why}");std::process::exit(3);}
        }
        return;
    }
    #[cfg(feature="d3")]
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--fg-verify-package")]){
        let exe=std::env::current_exe().expect("executable path");
        if release_integrity::verify_worker(exe.parent().unwrap()).is_err(){
            eprintln!("FG D3 PACKAGE REJECTED");std::process::exit(4);
        }
        println!("FG D3 PACKAGE VERIFIED");return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-security-check") {
        if std::env::args_os().count()!=2 {
            eprintln!("--fg-security-check must be used alone");
            std::process::exit(2);
        }
        windows_diagnostics(security_events::Source::Manual,||false);
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-updates-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-updates-check must be used alone");
            std::process::exit(2);
        }
        windows_updates::diagnose(None,windows_updates::today());
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-driver-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-driver-check must be used alone");
            std::process::exit(2);
        }
        driver_policy::diagnose(None, kernel_ci::options(),None,windows_updates::today());
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-ci-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-ci-check must be used alone");
            std::process::exit(2);
        }
        kernel_ci::diagnose(None,None);
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-vbs-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-vbs-check must be used alone");
            std::process::exit(2);
        }
        vbs_security::diagnose(None,None);
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-tpm-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-tpm-check must be used alone");
            std::process::exit(2);
        }
        tpm_security::diagnose(None);
        return;
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--fg-boot-check") {
        if std::env::args_os().count() != 2 {
            eprintln!("--fg-boot-check must be used alone");
            std::process::exit(2);
        }
        boot_security::diagnose(None);
        return;
    }
    security_events::init();
    record(Event::WORKER_START);
    let native_protection_result = native_protection::enable();
    record(if native_protection_result.is_ok() { Event::WORKER_ACG_ACTIVE } else { Event::WORKER_ACG_UNAVAILABLE });
    if let Err(ref e) = native_protection_result {
        eprintln!("FG NATIVE ACG UNAVAILABLE: {e}; no authorization decision");
    }
    let image_load_result = native_protection::enable_image_load();
    record(if image_load_result.is_ok() { Event::WORKER_IMAGE_LOAD_ACTIVE } else { Event::WORKER_IMAGE_LOAD_UNAVAILABLE });
    if let Err(ref e) = image_load_result {
        eprintln!("FG LAB10-A IMAGE_LOAD UNAVAILABLE: {e}; no authorization decision");
    }
    let extensions=native_protection::enable_extensions();
    record(if extensions.is_ok(){Event::WORKER_EXTENSIONS_BLOCKED}else{Event::WORKER_EXTENSIONS_UNAVAILABLE});
    if let Err(e)=&extensions{eprintln!("FG A7 EXTENSIONS UNAVAILABLE: {e}");}
    native_protection::remember([native_protection_result.is_ok(),image_load_result.is_ok(),extensions.is_ok()]);
    // Standalone health check: exits before any game or network work.
    if std::env::args().any(|a| a == "--fg-native-protection-check") {
        if native_protection_result.is_err() || image_load_result.is_err() || extensions.is_err() || !native_protection::continuous() {
            record(Event::HEALTHCHECK_FAILED);
            record(Event::WORKER_EXIT);
            std::process::exit(1);
        }
        record(Event::HEALTHCHECK_OK);
        record(Event::WORKER_EXIT);
        return;
    }
    if cfg!(feature="d3") && (native_protection_result.is_err()||image_load_result.is_err()||extensions.is_err()) {
        eprintln!("FG D3 DENIED Worker");
        record(Event::WORKER_PROTECTION_LOST);
        std::process::exit(1);
    }
    if let Err(e) = app::run() {
        record(Event::WORKER_ERROR);
        eprintln!("FronchGuard error: {e}");
        if !std::env::args().any(|a| a=="--gui-session") {
            eprintln!("Press Enter to close.");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        }
        record(Event::WORKER_EXIT);
        std::process::exit(1);
    }
    record(Event::WORKER_EXIT);
}
#[cfg(not(windows))] fn main() { println!("FronchGuard Client 0.2.3d2b.4d.1 is for Windows."); }
