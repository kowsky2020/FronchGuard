//! Conservative activity screen. Never terminates processes.
use crate::baseline::refuse;
use std::{ffi::c_void,io};
#[repr(C)]
struct Entry{size:u32,usage:u32,pid:u32,heap:usize,module:u32,threads:u32,parent:u32,
    priority:i32,flags:u32,name:[u16;260]}
#[link(name="kernel32")]
unsafe extern "system"{
    fn CreateToolhelp32Snapshot(flags:u32,pid:u32)->*mut c_void;
    fn Process32FirstW(h:*mut c_void,p:*mut Entry)->i32;
    fn Process32NextW(h:*mut c_void,p:*mut Entry)->i32;
    fn CloseHandle(h:*mut c_void)->i32;
}
pub(crate) fn busy()->io::Result<bool>{
    let h=unsafe{CreateToolhelp32Snapshot(2,0)};
    if h.is_null()||h as isize == -1{return Err(io::Error::last_os_error())}
    struct Handle(*mut c_void);impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
    let _h=Handle(h);
    let mut e:Entry=unsafe{std::mem::zeroed()};e.size=std::mem::size_of::<Entry>() as u32;
    if unsafe{Process32FirstW(h,&mut e)}==0{return Err(io::Error::last_os_error())}
    loop{
        let n=e.name.iter().position(|x|*x==0).ok_or_else(||refuse("Nombre de proceso invalido"))?;
        let name=String::from_utf16(&e.name[..n]).map_err(|_|refuse("Nombre de proceso invalido"))?;
        if ["hl.exe","cstrike.exe","goldclient.exe","FronchGuard.exe","fg413-e3.exe","FronchGuardGuiRecoveryLab.exe","FronchGuardLauncherWorker.exe"].iter().any(|p|name.eq_ignore_ascii_case(p)){return Ok(true)}
        if unsafe{Process32NextW(h,&mut e)}==0{
            return if io::Error::last_os_error().raw_os_error()==Some(18){Ok(false)}else{Err(io::Error::last_os_error())}
        }
    }
}
#[cfg(test)] mod tests{use super::*;#[test]fn layout(){assert_eq!(std::mem::size_of::<Entry>(),568);}}
