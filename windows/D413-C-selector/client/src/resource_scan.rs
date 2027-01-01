//! Worker adapter: no TLS ownership and no authorization operations.
use crate::{integrity,resource_job::{self as job,Cancel,ScanError},resources};
use fronchguard_protocol::{integrity_report as ir,resource_report as rr};
use std::path::Path;
pub fn scan(exe:&Path,dir:&Path,profile:job::Profile,cancel:Cancel)->Result<job::Report,ScanError>{
    use windows_sys::Win32::System::Threading::{GetCurrentThread,SetThreadPriority,THREAD_PRIORITY_BELOW_NORMAL};
    // Never elevate or alter the game process. If the OS cannot set priority,
    // skip this diagnostic rather than run a higher-priority scan.
    if unsafe{SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_BELOW_NORMAL)}==0{return Err(ScanError::Unavailable);}
    cancel.checkpoint()?;
    let p=match profile{job::Profile::Steam=>integrity::Profile::Steam,job::Profile::GoldClient=>integrity::Profile::Gold};
    let root=integrity::game_root(exe,p).map_err(|_|ScanError::Unavailable)?;
    let r=resources::check_observed(&root,p.name(),dir,&||cancel.requested()).map_err(|e|if cancel.requested(){ScanError::Cancelled}else if e.kind()==std::io::ErrorKind::NotFound{ScanError::Unavailable}else{ScanError::Incomplete})?;
    cancel.checkpoint()?;
    let c=r.counts;
    Ok(job::Report{profile,manifest_sha256:ir::parse_hex(&r.manifest).ok_or(ScanError::Incomplete)?,expected:c[0],matched:c[1],different:c[2],missing:c[3],unreadable:c[4],additional:c[5],bytes_read:r.bytes,elapsed_ms:r.elapsed_ms})
}
pub fn profile(p:job::Profile)->u8{match p{job::Profile::Steam=>ir::STEAM,job::Profile::GoldClient=>ir::GOLD}}
pub fn frame(p:job::Profile,state:&job::State)->Option<rr::Report>{
    let p=profile(p);
    match state{
        job::State::Idle=>None,
        job::State::Queued|job::State::Scanning=>Some(rr::Report::marker(rr::SCANNING,p)),
        job::State::Incomplete=>Some(rr::Report::marker(rr::INCOMPLETE,p)),
        job::State::Unavailable=>Some(rr::Report::marker(rr::UNAVAILABLE,p)),
        job::State::Observed(r)=>{let v=rr::Report{stage:rr::COMPLETE,profile:p,manifest:r.manifest_sha256,counts:[r.expected,r.matched,r.different,r.missing,r.unreadable,r.additional],bytes:r.bytes_read,elapsed_ms:r.elapsed_ms as u32};Some(if v.valid(){v}else{rr::Report::marker(rr::INCOMPLETE,p)})}
    }
}
