//! Handle-based security descriptor inspection. Uses Win32 allocated buffers.
//! This module neither changes an existing ACL nor adds privileges.
use crate::{acl_policy::{self,Ace,Scope},baseline::refuse,native};
use std::{ffi::c_void,fs::File,io,os::windows::io::AsRawHandle,ptr};

const SE_FILE_OBJECT:u32=1;
const OWNER_DACL:u32=1|4;
const SE_DACL_PRESENT:u16=4;
const SE_DACL_PROTECTED:u16=0x1000;
#[repr(C)]
#[derive(Default)]
struct AclSize { count:u32, used:u32, free:u32 }
#[link(name="advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(h:*mut c_void,object:u32,info:u32,owner:*mut *mut c_void,
        group:*mut *mut c_void,dacl:*mut *mut c_void,sacl:*mut *mut c_void,sd:*mut *mut c_void)->u32;
    fn GetSecurityDescriptorControl(sd:*mut c_void,control:*mut u16,revision:*mut u32)->i32;
    fn IsValidAcl(acl:*mut c_void)->i32;
    fn GetAclInformation(acl:*mut c_void,info:*mut AclSize,length:u32,class:u32)->i32;
    fn GetAce(acl:*mut c_void,index:u32,ace:*mut *mut c_void)->i32;
    fn IsValidSid(sid:*mut c_void)->i32;
    fn ConvertSidToStringSidW(sid:*mut c_void,text:*mut *mut u16)->i32;
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn LocalFree(p:*mut c_void)->*mut c_void;
    fn GetVolumeInformationByHandleW(h:*mut c_void,volume:*mut u16,volume_cap:u32,
        serial:*mut u32,max_component:*mut u32,flags:*mut u32,fs_name:*mut u16,fs_cap:u32)->i32;
}
pub(crate) struct Local(pub(crate) *mut c_void);
impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0)};}}}
fn sid_text(sid:*mut c_void)->io::Result<String>{
    if sid.is_null() || unsafe{IsValidSid(sid)}==0 {return Err(refuse("SID no valido"));}
    let mut raw=ptr::null_mut();
    let ok=unsafe{ConvertSidToStringSidW(sid,&mut raw)};
    let _allocation=Local(raw.cast());
    if ok==0 || raw.is_null(){return Err(io::Error::last_os_error());}
    let mut n=0;
    while n<256 && unsafe{*raw.add(n)}!=0{n+=1;}
    if n==0 || n==256{return Err(refuse("SID no canonico"));}
    String::from_utf16(unsafe{std::slice::from_raw_parts(raw,n)})
        .map_err(|_|refuse("SID no Unicode"))
}
fn check_ntfs(f:&File)->io::Result<()>{
    let mut buf=[0u16;32];
    let ok=unsafe{GetVolumeInformationByHandleW(f.as_raw_handle(),ptr::null_mut(),0,
        ptr::null_mut(),ptr::null_mut(),ptr::null_mut(),buf.as_mut_ptr(),buf.len() as u32)};
    if ok==0{return Err(io::Error::last_os_error());}
    if !buf.starts_with(&[78,84,70,83,0]){return Err(refuse("El piloto protegido solo admite NTFS"));}
    Ok(())
}
pub(crate) fn check(f:&File,scope:Scope)->io::Result<()> {
    check_ntfs(f)?;
    let mut owner=ptr::null_mut();
    let mut dacl=ptr::null_mut();
    let mut sd=ptr::null_mut();
    let rc=unsafe{GetSecurityInfo(f.as_raw_handle(),SE_FILE_OBJECT,OWNER_DACL,
        &mut owner,ptr::null_mut(),&mut dacl,ptr::null_mut(),&mut sd)};
    let _sd=Local(sd);
    if rc!=0{return Err(refuse(&format!("GetSecurityInfo {rc}")));}
    if sd.is_null()||dacl.is_null()||unsafe{IsValidAcl(dacl)}==0{return Err(refuse("DACL nula o invalida"));}
    let mut control=0u16;let mut revision=0u32;
    if unsafe{GetSecurityDescriptorControl(sd,&mut control,&mut revision)}==0{
        return Err(io::Error::last_os_error());
    }
    let owner=sid_text(owner)?;
    let mut size=AclSize::default();
    if unsafe{GetAclInformation(dacl,&mut size,std::mem::size_of::<AclSize>() as u32,2)}==0 ||
        size.used<8 || size.used>65535 || size.count>2048{return Err(refuse("ACL fuera de limites"));}
    let start=dacl as usize;
    let end=start.checked_add(size.used as usize).ok_or_else(||refuse("Limites ACL"))?;
    let mut aces=Vec::new();
    for index in 0..size.count {
        let mut ace: *mut c_void=ptr::null_mut();
        if unsafe{GetAce(dacl,index,&mut ace)}==0 || ace.is_null(){return Err(refuse("ACE no disponible"));}
        let p=ace as usize;
        if p<start+8 || p.checked_add(8).is_none_or(|v|v>end){return Err(refuse("ACE fuera de limites"));}
        let bytes=ace.cast::<u8>();
        let kind=unsafe{*bytes};
        let flags=unsafe{*bytes.add(1)};
        let len=unsafe{u16::from_le_bytes([*bytes.add(2),*bytes.add(3)])} as usize;
        // Only simple access-allowed / access-denied ACEs are supported.
        if !matches!(kind,0|1)||len<16||p.checked_add(len).is_none_or(|v|v>end){
            return Err(refuse("ACE compleja o invalida"));
        }
        let mask=unsafe{u32::from_le_bytes([*bytes.add(4),*bytes.add(5),*bytes.add(6),*bytes.add(7)])};
        let subs=unsafe{*bytes.add(9)} as usize;
        if subs>15 || 16+4*subs>len{return Err(refuse("SID ACE fuera de limites"));}
        let sid=sid_text(unsafe{bytes.add(8)}.cast())?;
        aces.push(Ace{kind,flags,mask,sid});
    }
    acl_policy::check(&owner,control&SE_DACL_PRESENT!=0,control&SE_DACL_PROTECTED!=0,&aces,scope)
        .map_err(|e|refuse(&format!("ACL {scope:?}: {e:?}")))
}
pub(crate) fn check_held(h:&native::HeldFile)->io::Result<()>{
    if h.parents.is_empty(){return Err(refuse("Sin cadena de directorios"));}
    for (i,f) in h.parents.iter().enumerate() {
        check(f,if i==0{Scope::DriveRoot}else{Scope::ProtectedObject})
            .map_err(|e|refuse(&format!("Ancestro {i}: {e}")))?;
    }
    check(&h.file,Scope::ProtectedObject)
}
