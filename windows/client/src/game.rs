use windows_sys::Win32::{
    Foundation::{FILETIME, GetLastError, ERROR_ALREADY_EXISTS},
    System::{JobObjects::{CreateJobObjectW, SetInformationJobObject, AssignProcessToJobObject,
        JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK},
        Threading::{CreateMutexW, GetProcessTimes, PROCESS_SET_QUOTA, PROCESS_TERMINATE},
        SystemInformation::GetSystemTimeAsFileTime},
};
use std::{ffi::{c_void, OsString}, io, mem::{size_of, zeroed}, os::windows::ffi::OsStringExt, path::PathBuf};
type Handle = *mut c_void;
#[repr(C)]
struct ProcessEntry {
    size: u32, usage: u32, pid: u32, heap: usize, module: u32,
    threads: u32, parent: u32, priority: i32, flags: u32, exe: [u16; 260],
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(process: Handle, flags: u32, path: *mut u16, len: *mut u32) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}
struct OwnedHandle(Handle);
impl Drop for OwnedHandle { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
pub struct Game { pub pid: u32, pub exe: PathBuf, pub created: u64, handle: OwnedHandle }

#[cfg(test)]
#[path="execution_tests.rs"]
mod tests;

fn ticks(ft: FILETIME) -> u64 { (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime) }
fn creation_time(handle: Handle) -> io::Result<u64> {
    let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) = unsafe { zeroed() };
    if unsafe { GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ticks(c))
}
pub fn ready_time() -> u64 {
    let mut t: FILETIME = unsafe { zeroed() };
    unsafe { GetSystemTimeAsFileTime(&mut t) };
    ticks(t)
}
pub struct SingleInstance { _handle: OwnedHandle }
impl SingleInstance {
    pub fn acquire() -> io::Result<Self> {
        let name: Vec<u16> = "Local\\FronchGuardLab023c".encode_utf16().chain(Some(0)).collect();
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if h.is_null() { return Err(io::Error::last_os_error()); }
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let handle = OwnedHandle(h);
        if exists { return Err(io::Error::other("FronchGuard LAB already running")); }
        Ok(Self { _handle: handle })
    }
}
// An unnamed, non-inheritable job, owned only by this instance of FronchGuard.
// Silent breakaway keeps child processes (e.g. launchers) outside this job.
pub struct GameJob {
    handle: OwnedHandle,
    pid: u32,
    created: u64,
    _image: std::fs::File,
}

pub(crate) fn file_id(file: &std::fs::File) -> io::Result<(u64,[u8;16])> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO};
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the buffer is exactly the SDK layout for FileIdInfo.
    if unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), FileIdInfo,
        (&raw mut info).cast(), size_of::<FILE_ID_INFO>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.FileId.Identifier == [0;16] {
        return Err(io::Error::other("file identity unavailable"));
    }
    Ok((info.VolumeSerialNumber,info.FileId.Identifier))
}

pub fn verify_image(image:&std::fs::File, allowed:&std::path::Path, observed:&std::path::Path)->io::Result<()> {
    let actual=observed.canonicalize()?;
    if !actual.as_os_str().eq_ignore_ascii_case(allowed.as_os_str()) ||
        file_id(image)? != file_id(&std::fs::File::open(&actual)?)? {
        return Err(io::Error::other("game executable identity changed"));
    }
    Ok(())
}
impl GameJob {
    pub fn supervises(&self,game:&Game)->bool {
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        if game.pid!=self.pid || game.created!=self.created {return false;}
        let mut member=0;
        // SAFETY: the retained process and private job handles remain open.
        let ok=unsafe {IsProcessInJob(game.handle.0,self.handle.0,&mut member)};
        ok!=0 && member!=0 && game.alive()
    }
    pub fn attach(game: &Game, allowed: &std::path::Path, ready: u64, image:std::fs::File) -> io::Result<Self> {
        if game.created <= ready || !game.alive() {
            return Err(io::Error::other("game started before readiness or exited"));
        }
        verify_image(&image,allowed,&game.exe)?;
        // Reopen with only the rights required by AssignProcessToJobObject;
        // verify process identity before association. No process memory access.
        let raw = unsafe { OpenProcess(0x1000 | 0x00100000 | PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, game.pid) };
        if raw.is_null() { return Err(io::Error::last_os_error()); }
        let target = OwnedHandle(raw);
        if creation_time(target.0)? != game.created || !game.alive() {
            return Err(io::Error::other("process identity changed"));
        }
        let raw_job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw_job.is_null() { return Err(io::Error::last_os_error()); }
        let job = OwnedHandle(raw_job);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        if unsafe { SetInformationJobObject(job.0, JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(), size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { AssignProcessToJobObject(job.0, target.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let bound=Self{handle:job,pid:game.pid,created:game.created,_image:image};
        if !bound.supervises(game) {
            return Err(io::Error::other("game job membership unavailable"));
        }
        Ok(bound)
    }
}
impl Game {
    // Separate from the supervision handle. Failure only affects local A5 evidence.
    pub(crate) fn code_reader(&self)->io::Result<std::os::windows::io::OwnedHandle>{
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION,PROCESS_VM_READ};
        if !self.alive(){return Err(io::Error::other("game exited"));}
        let h=unsafe{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,0,self.pid)};
        if h.is_null(){return Err(io::Error::last_os_error());}
        // SAFETY: OpenProcess returned a new handle, transferred once.
        let reader=unsafe{std::os::windows::io::OwnedHandle::from_raw_handle(h)};
        if creation_time(h)?!=self.created || !self.alive(){
            return Err(io::Error::other("game identity changed"));
        }
        Ok(reader)
    }
    #[cfg(test)]
    pub(crate) fn test_process()->io::Result<Self>{
        let pid=std::process::id();
        let h=unsafe{OpenProcess(0x0010_1000,0,pid)};
        if h.is_null(){return Err(io::Error::last_os_error());}
        let handle=OwnedHandle(h);
        Ok(Self{pid,exe:std::env::current_exe()?,created:creation_time(h)?,handle})
    }
    pub fn is_child(&self, child:&std::process::Child)->io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        Ok(child.id()==self.pid && creation_time(child.as_raw_handle())?==self.created && self.alive())
    }
    pub fn alive(&self) -> bool { unsafe { WaitForSingleObject(self.handle.0, 0) == 258 } }
    pub fn find() -> io::Result<Option<Self>> {
        // Only a process snapshot, query-limited access and wait access; no memory reads or writes.
        let raw = unsafe { CreateToolhelp32Snapshot(2, 0) };
        if raw as isize == -1 { return Err(io::Error::last_os_error()); }
        let snapshot = OwnedHandle(raw);
        let mut entry: ProcessEntry = unsafe { zeroed() };
        entry.size = size_of::<ProcessEntry>() as u32;
        let mut ok = unsafe { Process32FirstW(snapshot.0, &mut entry) };
        if ok == 0 { return Err(io::Error::last_os_error()); }
        let mut pids = Vec::new();
        while ok != 0 {
            let n = entry.exe.iter().position(|&v| v == 0).unwrap_or(entry.exe.len());
            if String::from_utf16_lossy(&entry.exe[..n]).eq_ignore_ascii_case("hl.exe") { pids.push(entry.pid); }
            ok = unsafe { Process32NextW(snapshot.0, &mut entry) };
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(18) { return Err(err); } // ERROR_NO_MORE_FILES
        let pid = match pids.as_slice() {
            [] => return Ok(None), [pid] => *pid,
            _ => return Err(io::Error::other("Multiple hl.exe instances; close the extra instances")),
        };
        let raw = unsafe { OpenProcess(0x1000 | 0x00100000, 0, pid) };
        if raw.is_null() { return Err(io::Error::last_os_error()); }
        let handle = OwnedHandle(raw);
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) } == 0 { return Err(io::Error::last_os_error()); }
        let exe = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        if !exe.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("hl.exe")) { return Ok(None); }
        let created = creation_time(handle.0)?;
        let game = Self { pid, exe, created, handle };
        Ok(game.alive().then_some(game))
    }
    pub fn log_path(&self) -> Option<PathBuf> {
        let root = self.exe.parent()?;
        // Prefer the most recently written known console log; never search arbitrary files.
        [root.join("qconsole.log"), root.join("console.log"), root.join("cstrike/qconsole.log"), root.join("cstrike/console.log")]
            .into_iter().filter_map(|p| {
                let m = p.metadata().ok()?;
                m.is_file().then(|| (m.modified().ok(), p))
            }).max_by_key(|(t, _)| *t).map(|(_, p)| p)
    }
}
