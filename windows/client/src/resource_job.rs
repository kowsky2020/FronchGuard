//! FronchGuard v0.3.0d.2 — isolated scan lifecycle; no Auth or game API.
//! Caller must supply a fresh generation on each confirmed game binding.
use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, thread::{self, JoinHandle}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile { Steam, GoldClient }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connection { pub generation: u64, pub profile: Profile }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub profile: Profile,
    pub manifest_sha256: [u8; 32],
    pub expected: u32,
    pub matched: u32,
    pub different: u32,
    pub missing: u32,
    pub unreadable: u32,
    pub additional: u32,
    pub bytes_read: u64,
    pub elapsed_ms: u64,
}
impl Report {
    pub fn valid(&self, profile: Profile) -> bool {
        let accounted = u64::from(self.matched) + u64::from(self.different)
            + u64::from(self.missing) + u64::from(self.unreadable);
        self.profile == profile && self.manifest_sha256 != [0;32] && self.elapsed_ms <= 240_000 && self.expected > 0 && self.expected <= 20_000
            && accounted == u64::from(self.expected)
            && self.additional <= 20_000
            && self.bytes_read <= 4 * 1024 * 1024 * 1024
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State { Idle, Queued, Scanning, Observed(Report), Incomplete, Unavailable }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError { Cancelled, Incomplete, Unavailable }
#[derive(Clone)]
pub struct Cancel(Arc<AtomicBool>);
impl Cancel {
    fn new() -> Self { Self(Arc::new(AtomicBool::new(false))) }
    pub fn requested(&self) -> bool { self.0.load(Ordering::Acquire) }
    pub fn checkpoint(&self) -> Result<(), ScanError> {
        if self.requested() { Err(ScanError::Cancelled) } else { Ok(()) }
    }
    fn request(&self) { self.0.store(true, Ordering::Release); }
}
type Scan = Box<dyn FnOnce(Cancel) -> Result<Report, ScanError> + Send + 'static>;
struct Running { connection: Connection, cancel: Cancel, thread: JoinHandle<Result<Report, ScanError>> }
/// Owned only by the existing Worker event loop. The scan thread owns its data,
/// never the TLS stream, player authorization, or connection state.
pub struct ResourceJob {
    high_water: u64,
    active: Option<Connection>,
    queued: Option<Scan>,
    running: Option<Running>,
    state: State,
    acknowledged: bool,
}
impl Default for ResourceJob {
    fn default() -> Self { Self { high_water: 0, active: None, queued: None, running: None, state: State::Idle, acknowledged: false } }
}
impl ResourceJob {
    /// New generation only. Duplicate or old events do not rescan or cancel the current scan.
    /// Call only after the existing Auth path confirms a new binding, not on every heartbeat.
    pub fn activate<F>(&mut self, connection: Connection, scan: F) -> bool
    where F: FnOnce(Cancel) -> Result<Report, ScanError> + Send + 'static {
        if connection.generation <= self.high_water { return false; }
        self.clear();
        self.high_water = connection.generation;
        self.active = Some(connection);
        self.queued = Some(Box::new(scan));
        self.state = State::Queued;
        self.poll();
        true
    }
    /// The event loop should call this for the exact disconnected generation.
    pub fn disconnect(&mut self, generation: u64) -> bool {
        if self.active.map(|c| c.generation) != Some(generation) { return false; }
        self.clear(); true
    }
    fn clear(&mut self) {
        if let Some(r) = &self.running { r.cancel.request(); }
        self.queued = None; self.active = None; self.state = State::Idle; self.acknowledged = false;
    }
    /// No blocking wait for a running scanner. A cancelled scanner is reaped before
    /// starting the next one; rapid reconnects cannot accumulate scan threads.
    pub fn poll(&mut self) {
        if self.running.as_ref().map(|r| r.thread.is_finished()).unwrap_or(false) {
            if let Some(r) = self.running.take() {
                let result = r.thread.join();
                if self.active == Some(r.connection) && !r.cancel.requested() {
                    self.state = match result {
                        Ok(Ok(report)) if report.valid(r.connection.profile) => State::Observed(report),
                        Ok(Ok(_)) | Ok(Err(ScanError::Incomplete | ScanError::Cancelled)) => State::Incomplete,
                        Ok(Err(ScanError::Unavailable)) | Err(_) => State::Unavailable,
                    };
                }
            }
        }
        if self.running.is_none() {
            if let (Some(connection), Some(scan)) = (self.active, self.queued.take()) {
                let cancel = Cancel::new(); let thread_cancel = cancel.clone();
                match thread::Builder::new().name("fg-resource-scan".into()).spawn(move || scan(thread_cancel)) {
                    Ok(thread) => { self.running = Some(Running { connection, cancel, thread }); self.state = State::Scanning; }
                    Err(_) => { self.state = State::Unavailable; }
                }
            }
        }
    }
    pub fn snapshot(&self) -> (Option<Connection>, &State) { (self.active, &self.state) }
    /// Expose a terminal result until the existing transport confirms receipt.
    /// A retry resends the summary; it does not scan again. The wire adapter must
    /// validate an acknowledgement for this binding and exact report before calling ack.
    pub fn pending(&self) -> Option<(Connection, &State)> {
        if self.acknowledged { return None; }
        let c = self.active?;
        match &self.state {
            State::Observed(_) | State::Incomplete | State::Unavailable => Some((c, &self.state)),
            _ => None,
        }
    }
    pub fn ack(&mut self, generation: u64) -> bool {
        if self.pending().map(|(c, _)| c.generation) != Some(generation) { return false; }
        self.acknowledged = true; true
    }
}
impl Drop for ResourceJob { fn drop(&mut self) { self.clear(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::{Duration, Instant}};
    fn conn(generation:u64)->Connection { Connection{ generation, profile:Profile::Steam } }
    fn report()->Report { Report{ profile:Profile::Steam, manifest_sha256:[1;32], expected:1, matched:1, different:0, missing:0, unreadable:0, additional:0, bytes_read:1, elapsed_ms:1 } }
    fn wait(job:&mut ResourceJob, f:impl Fn(&ResourceJob)->bool) {
        let start=Instant::now();
        while !f(job) { assert!(start.elapsed()<Duration::from_secs(3)); job.poll(); thread::sleep(Duration::from_millis(1)); }
    }
    #[test] fn once_and_ack() {
        let mut j=ResourceJob::default(); assert!(j.activate(conn(1), |_| Ok(report())));
        assert!(!j.activate(conn(1), |_| panic!("duplicate scan")));
        wait(&mut j, |j| j.pending().is_some());
        assert!(matches!(j.snapshot().1, State::Observed(_))); assert!(!j.ack(2));
        assert!(j.pending().is_some()); assert!(j.ack(1)); assert!(j.pending().is_none());
        assert!(!j.activate(conn(1), |_| panic!("rescan after ack")));
    }
    #[test] fn cancel_and_discard_late_result() {
        let mut j=ResourceJob::default(); let (tx,rx)=mpsc::channel();
        assert!(j.activate(conn(1), move |c| { while !c.requested() { thread::sleep(Duration::from_millis(1)); } tx.send(()).unwrap(); Ok(report()) }));
        assert!(j.disconnect(1)); assert!(j.pending().is_none());
        assert!(j.activate(conn(2), |_| Err(ScanError::Incomplete)));
        assert!(!j.disconnect(1)); rx.recv_timeout(Duration::from_secs(3)).unwrap();
        wait(&mut j, |j| j.pending().is_some());
        assert_eq!(j.snapshot(), (Some(conn(2)), &State::Incomplete));
    }
    #[test] fn no_overlapping_scans_and_newest_queue_only() {
        let mut j=ResourceJob::default(); let (tx,rx)=mpsc::channel();
        assert!(j.activate(conn(1), move |_| { rx.recv().unwrap(); Ok(report()) }));
        assert!(j.activate(conn(2), |_| panic!("superseded scan")));
        assert!(j.activate(conn(3), |_| Ok(report()))); assert_eq!(j.snapshot().1,&State::Queued);
        tx.send(()).unwrap(); wait(&mut j, |j| j.pending().is_some());
        assert_eq!(j.snapshot().0,Some(conn(3))); assert!(matches!(j.snapshot().1, State::Observed(_)));
    }
    #[test] fn failures_are_diagnostic() {
        let mut j=ResourceJob::default(); assert!(j.activate(conn(1), |_| {let mut r=report(); r.matched=2; Ok(r)}));
        wait(&mut j, |j| j.pending().is_some()); assert_eq!(j.snapshot().1,&State::Incomplete);
        assert!(j.activate(conn(2), |_| panic!("scanner failure"))); wait(&mut j, |j| j.pending().is_some());
        assert_eq!(j.snapshot().1,&State::Unavailable);
    }
    #[test] fn wrong_profile_rejected() {
        let mut j=ResourceJob::default(); assert!(j.activate(Connection{generation:1,profile:Profile::GoldClient}, |_| Ok(report())));
        wait(&mut j, |j| j.pending().is_some()); assert_eq!(j.snapshot().1,&State::Incomplete);
    }
}
