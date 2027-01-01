//! Extract one named cabinet member into a pre-checked admin-only directory.
//! The caller has already verified the signed MSI and holds it and the cabinet.
use crate::{baseline::refuse,native};
use std::{ffi::c_void,io,path::Path,os::windows::ffi::OsStrExt};
#[repr(C)]
struct FileInCabinet {
    name:*const u16,size:u32,error:u32,date:u16,time:u16,attributes:u16,
    target:[u16;260],
}
struct Context{target:Vec<u16>,size:u32,seen:bool,failed:bool}
#[link(name="setupapi")]
unsafe extern "system" {
    fn SetupIterateCabinetW(path:*const u16,reserved:u32,
        callback:unsafe extern "system" fn(*mut c_void,u32,usize,usize)->u32,
        context:*mut c_void)->i32;
}
unsafe extern "system" fn callback(raw:*mut c_void,note:u32,p1:usize,_p2:usize)->u32{
    let c=unsafe{&mut *raw.cast::<Context>()};
    match note {
        0x10=>0, // SPFILENOTIFY_CABINETINFO
        0x11=>{ // SPFILENOTIFY_FILEINCABINET
            if p1==0||c.seen||c.failed{c.failed=true;return 0}
            let f=unsafe{&mut *(p1 as *mut FileInCabinet)};
            let name:Vec<u16>="FGLauncherFile".encode_utf16().collect();
            if f.name.is_null()||f.size!=c.size||c.target.len()>f.target.len(){
                c.failed=true;return 0;
            }
            // Read only the bytes needed for the exact expected name.
            for (i,w) in name.iter().chain(std::iter::once(&0u16)).enumerate(){
                if unsafe{*f.name.add(i)}!=*w{c.failed=true;return 0}
            }
            f.target.fill(0);f.target[..c.target.len()].copy_from_slice(&c.target);
            c.seen=true;1 // FILEOP_DOIT
        }
        0x12=>{c.failed=true;1223} // no additional cabinets
        0x13=>0, // file extracted; final bytes verified by caller
        _=>{c.failed=true;1223}
    }
}
pub(crate) fn extract(cab:&Path,target:&Path,size:u64)->io::Result<()>{
    let mut c=Context{target:target.as_os_str().encode_wide().chain(std::iter::once(0)).collect(),size:size.try_into().map_err(|_|refuse("Cabinet tamano invalido"))?,seen:false,failed:false};
    native::plain_dos(target)?;
    if target.try_exists()?||c.target.len()>260{return Err(refuse("Destino cabinet existente o largo"))}
    let path=native::wide(cab.as_os_str())?;
    let ok=unsafe{SetupIterateCabinetW(path.as_ptr(),0,callback,(&mut c as *mut Context).cast())};
    if ok==0||!c.seen||c.failed{return Err(refuse("Extraccion CAB rechazada"))}
    Ok(())
}
#[cfg(test)] mod tests {use super::*;#[test] fn layout(){assert_eq!(std::mem::size_of::<FileInCabinet>(),544);}}
