//! Protected stage primitives reused from the H9B2 laboratory.
//! No installation, networking or execution is implemented in this module.
use crate::{acl_native::Local,baseline::refuse,native};
use ring::rand::{SecureRandom,SystemRandom};
use std::{
    ffi::c_void,fs::File,io,
    os::windows::io::FromRawHandle,path::{Path,PathBuf},ptr,
};

const DIR_SDDL:&str="O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const FILE_SDDL:&str="O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

#[repr(C)]
struct SecurityAttributes { length:u32, descriptor:*mut c_void, inherit:i32 }
#[link(name="advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text:*const u16,revision:u32,
        sd:*mut *mut c_void,len:*mut u32)->i32;
    fn OpenProcessToken(process:*mut c_void,access:u32,token:*mut *mut c_void)->i32;
    fn GetTokenInformation(token:*mut c_void,class:u32,info:*mut c_void,len:u32,returned:*mut u32)->i32;
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn CreateDirectoryW(path:*const u16,attributes:*const SecurityAttributes)->i32;
    fn CreateFileW(path:*const u16,access:u32,share:u32,attributes:*const SecurityAttributes,
        disposition:u32,flags:u32,template:*mut c_void)->*mut c_void;
    fn GetCurrentProcess()->*mut c_void;
    fn CloseHandle(h:*mut c_void)->i32;
}
pub(crate) fn elevated()->io::Result<bool> {
    let mut token=ptr::null_mut();
    if unsafe{OpenProcessToken(GetCurrentProcess(),8,&mut token)}==0{return Err(io::Error::last_os_error());}
    struct Token(*mut c_void);
    impl Drop for Token {fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
    let _token=Token(token);
    let mut value=0u32;let mut returned=0u32;
    if unsafe{GetTokenInformation(token,20,(&mut value as *mut u32).cast(),4,&mut returned)}==0{
        return Err(io::Error::last_os_error());
    }
    if returned!=4{return Err(refuse("TokenElevation inesperado"));}
    Ok(value!=0)
}
fn make_sd(sddl:&str)->io::Result<Local>{
    let text=native::wide(std::ffi::OsStr::new(sddl))?;
    let mut raw=ptr::null_mut();
    let ok=unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(),1,&mut raw,ptr::null_mut())};
    let sd=Local(raw);
    if ok==0 || sd.0.is_null(){return Err(io::Error::last_os_error());}
    Ok(sd)
}
fn attributes(sd:&Local)->SecurityAttributes{
    SecurityAttributes{length:std::mem::size_of::<SecurityAttributes>() as u32,descriptor:sd.0,inherit:0}
}
pub(crate) fn new_directory(path:&Path)->io::Result<()>{
    let sd=make_sd(DIR_SDDL)?;
    let a=attributes(&sd);
    let p=native::wide(path.as_os_str())?;
    // CreateDirectory is exclusive: an existing name is an error.
    if unsafe{CreateDirectoryW(p.as_ptr(),&a)}==0{return Err(io::Error::last_os_error());}
    Ok(())
}
pub(crate) fn new_file(path:&Path)->io::Result<File>{
    let sd=make_sd(FILE_SDDL)?;
    let a=attributes(&sd);
    let p=native::wide(path.as_os_str())?;
    let raw=unsafe{CreateFileW(p.as_ptr(),0xC000_0000,0,&a,1,0x0020_0080,ptr::null_mut())};
    if raw.is_null() || raw as isize == -1{return Err(io::Error::last_os_error());}
    Ok(unsafe{File::from_raw_handle(raw)})
}
pub(crate) fn unique_dir(parent:&Path)->io::Result<PathBuf>{
    let mut rnd=[0u8;16];
    SystemRandom::new().fill(&mut rnd).map_err(|_|refuse("RNG de Windows no disponible"))?;
    let nonce:String=rnd.iter().map(|v|format!("{v:02x}")).collect();
    Ok(parent.join(format!("stage-{nonce}")))
}
