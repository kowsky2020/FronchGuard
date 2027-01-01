//! Preserve only the four known console logs. Never change game settings.
//! Recovery is automatic for recorded supervised launches; uncertain launches require confirmation.
use std::{fs::{self, File, OpenOptions}, io::{self, Write}, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};
const NAMES: [&str; 4] = ["qconsole.log", "console.log", "cstrike/qconsole.log", "cstrike/console.log"];
const ACTIVE: &str = ".fronchguard-log-session";
fn err(s: &str) -> io::Error { io::Error::other(s) }
fn reparse(md: &fs::Metadata) -> bool {
    #[cfg(windows)] { use std::os::windows::fs::MetadataExt; md.file_attributes() & 0x400 != 0 }
    #[cfg(not(windows))] { md.file_type().is_symlink() }
}
fn regular(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && !reparse(&m) => Ok(true),
        Ok(_) => Err(err("expected ordinary log file; refusing link/directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn directory(path: &Path) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    if !md.is_dir() || reparse(&md) { return Err(err("expected ordinary directory")); }
    Ok(())
}
#[cfg(windows)]
fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name="kernel32")] unsafe extern "system" { fn MoveFileW(from: *const u16, to: *const u16) -> i32; }
    let a: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let b: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe { MoveFileW(a.as_ptr(), b.as_ptr()) } == 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}
#[cfg(not(windows))]
fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(to).is_ok() { return Err(err("destination exists")); }
    fs::rename(from,to)
}
fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(data)?; f.sync_all()
}
fn validate_root(root: &Path) -> io::Result<()> { directory(root)?; directory(&root.join("cstrike")) }
fn old(active: &Path, i: usize) -> PathBuf { active.join(format!("original-{i}.log")) }
fn session(active: &Path, i: usize) -> PathBuf { active.join(format!("session-{i}.log")) }
pub fn pending(root: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(root.join(ACTIVE)) {
        Ok(m) if m.is_dir() && !reparse(&m) => Ok(true),
        Ok(_) => Err(err("unexpected recovery path; stop")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false), Err(e) => Err(e),
    }
}
pub fn prepare(root: &Path) -> io::Result<()> {
    validate_root(root)?;
    if pending(root)? { return Err(err("pending log recovery; use --recover-logs with game closed")); }
    let mut mask = 0u8;
    for (i,n) in NAMES.iter().enumerate() { if regular(&root.join(n))? { mask |= 1 << i; } }
    let active = root.join(ACTIVE);
    fs::create_dir(&active)?;
    // Persist the original presence mask before any move. A missing/invalid manifest
    // is never guessed at during recovery. No game is launched until prepared exists.
    write_new(&active.join("presence"), &[mask])?;
    for (i,n) in NAMES.iter().enumerate() {
        if mask & (1 << i) != 0 { move_new(&root.join(n), &old(&active,i))?; }
        else if regular(&root.join(n))? { return Err(err("log appeared during preparation")); }
    }
    write_new(&active.join("prepared"), b"1")?;
    println!("LOG SESSION PREPARED; previous logs preserved");
    Ok(())
}
// Written only after successful attachment to the newly launched game.
// Interrupted/older launches without this marker require explicit recovery.
pub fn mark_supervised(root:&Path)->io::Result<()> {
    validate_root(root)?;let active=root.join(ACTIVE);directory(&active)?;
    if !regular(&active.join("prepared"))? || fs::read(active.join("prepared"))?!=b"1" {return Err(err("not prepared"));}
    write_new(&active.join("supervised"),b"1")
}
pub fn auto_recoverable(root:&Path)->io::Result<bool> {
    validate_root(root)?;let active=root.join(ACTIVE);directory(&active)?;
    let mark=active.join("supervised");
    Ok(regular(&mark)? && fs::metadata(&mark)?.len()==1 && fs::read(mark)?==b"1" && regular(&active.join("prepared"))? && fs::metadata(active.join("prepared"))?.len()==1 && fs::read(active.join("prepared"))?==b"1")
}
// Caller must confirm no game or pending launch. Recovery is restartable after
// individual successful moves. New logs are archived, never overwritten/deleted.
pub fn restore(root: &Path) -> io::Result<PathBuf> {
    validate_root(root)?;
    let active = root.join(ACTIVE);
    directory(&active)?;
    let presence = active.join("presence");
    if !regular(&presence)? || File::open(&presence)?.metadata()?.len() != 1 { return Err(err("invalid recovery manifest; preserve directory")); }
    let data = fs::read(&presence)?;
    if data.len() != 1 || data[0] > 15 { return Err(err("invalid recovery mask")); }
    let mask = data[0];
    let prepared = regular(&active.join("prepared"))?;
    if prepared && fs::read(active.join("prepared"))? != b"1" { return Err(err("invalid prepared marker")); }
    for (i,n) in NAMES.iter().enumerate() {
        let dst = root.join(n); let backup = old(&active,i); let captured = session(&active,i);
        let was_present = mask & (1 << i) != 0;
        let has_backup = regular(&backup)?;
        let has_current = regular(&dst)?;
        let has_capture = regular(&captured)?;
        if !was_present && has_backup { return Err(err("unexpected original backup; preserve directory")); }
        if was_present && !has_backup {
            // Not moved yet (partial prepare), or already restored.
            if !has_current { return Err(err("original log missing; preserve directory")); }
            continue;
        }
        if !prepared {
            if has_backup {
                if has_current { return Err(err("conflicting log during partial recovery")); }
                move_new(&backup,&dst)?;
            }
            continue;
        }
        if has_current {
            if has_capture { return Err(err("conflicting session log; preserve directory")); }
            move_new(&dst,&captured)?;
        }
        if has_backup { move_new(&backup,&dst)?; }
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
    let archive = root.join(format!(".fronchguard-log-archive-{stamp}"));
    move_new(&active,&archive)?;
    println!("LOG SESSION RESTORED; original console logs returned; session archive kept locally");
    Ok(archive)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture { fn new() -> Self {
        let p = std::env::temp_dir().join(format!("fg-launch-{}-{}-{}",std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(), NEXT.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir_all(p.join("cstrike")).unwrap(); Self(p)
    }}
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    #[test] fn restore_original_and_archive_new() {
        let f=Fixture::new(); let p=&f.0; fs::write(p.join(NAMES[0]),b"old").unwrap();
        prepare(p).unwrap(); assert!(!p.join(NAMES[0]).exists());
        fs::write(p.join(NAMES[0]),b"new").unwrap(); fs::write(p.join(NAMES[2]),b"new2").unwrap();
        let a=restore(p).unwrap(); assert_eq!(fs::read(p.join(NAMES[0])).unwrap(),b"old");
        assert!(!p.join(NAMES[2]).exists()); assert_eq!(fs::read(session(&a,0)).unwrap(),b"new");
        assert_eq!(fs::read(session(&a,2)).unwrap(),b"new2"); assert!(!pending(p).unwrap());
    }
    #[test] fn no_new_log_restores_original() {
        let f=Fixture::new(); let p=&f.0; fs::write(p.join(NAMES[3]),b"old").unwrap(); prepare(p).unwrap(); restore(p).unwrap(); assert_eq!(fs::read(p.join(NAMES[3])).unwrap(),b"old");
    }
    #[test] fn partial_prepare_recover() {
        let f=Fixture::new(); let p=&f.0; let a=p.join(ACTIVE); fs::create_dir(&a).unwrap();
        write_new(&a.join("presence"), &[3]).unwrap(); fs::write(old(&a,0),b"old0").unwrap(); fs::write(p.join(NAMES[1]),b"old1").unwrap();
        restore(p).unwrap(); assert_eq!(fs::read(p.join(NAMES[0])).unwrap(),b"old0"); assert_eq!(fs::read(p.join(NAMES[1])).unwrap(),b"old1");
    }
    #[test] fn automatic_recovery_requires_supervised_marker(){let f=Fixture::new();prepare(&f.0).unwrap();assert!(!auto_recoverable(&f.0).unwrap());mark_supervised(&f.0).unwrap();assert!(auto_recoverable(&f.0).unwrap());restore(&f.0).unwrap();assert!(!pending(&f.0).unwrap());}
    #[test] fn pending_blocks_second_prepare() { let f=Fixture::new(); prepare(&f.0).unwrap(); assert!(prepare(&f.0).is_err()); }
    #[test] fn recovery_resumes_after_capture() {
        let f=Fixture::new(); let p=&f.0; fs::write(p.join(NAMES[0]),b"old").unwrap(); prepare(p).unwrap();
        fs::write(session(&p.join(ACTIVE),0),b"new").unwrap(); restore(p).unwrap(); assert_eq!(fs::read(p.join(NAMES[0])).unwrap(),b"old");
    }
    #[test] fn recovery_resumes_after_original_restored() {
        let f=Fixture::new(); let p=&f.0; fs::write(p.join(NAMES[0]),b"old").unwrap(); prepare(p).unwrap();
        move_new(&old(&p.join(ACTIVE),0),&p.join(NAMES[0])).unwrap(); restore(p).unwrap(); assert_eq!(fs::read(p.join(NAMES[0])).unwrap(),b"old");
    }
    #[test] fn conflict_preserves_both_files() {
        let f=Fixture::new(); let p=&f.0; prepare(p).unwrap(); fs::write(session(&p.join(ACTIVE),0),b"prior").unwrap(); fs::write(p.join(NAMES[0]),b"other").unwrap();
        assert!(restore(p).is_err()); assert_eq!(fs::read(p.join(NAMES[0])).unwrap(),b"other"); assert_eq!(fs::read(session(&p.join(ACTIVE),0)).unwrap(),b"prior");
    }
    #[test] fn refuses_non_file() { let f=Fixture::new(); fs::create_dir(f.0.join(NAMES[0])).unwrap(); assert!(prepare(&f.0).is_err()); assert!(!pending(&f.0).unwrap()); }
}
