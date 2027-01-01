//! Registration and handle checks adapted from the passed H9B1 preflight.
//! Held file/directory handles narrow path replacement during inspection.
//! This is NOT the final ACL/effective-access or elevated transaction boundary.
use crate::baseline::refuse;
use std::{
    ffi::{OsStr, OsString, c_void},
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::windows::{ffi::{OsStrExt, OsStringExt}, fs::OpenOptionsExt, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};

const MACHINE: u32 = 4; // MSIINSTALLCONTEXT_MACHINE
const INSTALLSTATE_LOCAL: i32 = 3;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const OPEN_REPARSE: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const READ_ATTRIBUTES: u32 = 0x80;
const READ_CONTROL: u32 = 0x0002_0000;
const ATTR_DIRECTORY: u32 = 0x10;
const ATTR_REPARSE: u32 = 0x400;
const DRIVE_FIXED: u32 = 3;
const FILE_TYPE_DISK: u32 = 1;

#[repr(C)]
struct Guid { a:u32,b:u16,c:u16,d:[u8;8] }
// FOLDERID_ProgramFilesX64
const PROGRAM_FILES_X64: Guid = Guid { a:0x6d809377,b:0x6af0,c:0x444b,
    d:[0x89,0x57,0xa3,0x77,0x3f,0x02,0x20,0x0e] };
#[repr(C)]
#[derive(Default)]
struct FileInfo {
    attributes:u32, creation:[u32;2], access:[u32;2], write:[u32;2],
    serial:u32, size_high:u32, size_low:u32, links:u32, index_high:u32, index_low:u32,
}

#[link(name="kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(h:*mut c_void, info:*mut FileInfo)->i32;
    fn GetFinalPathNameByHandleW(h:*mut c_void, path:*mut u16, cap:u32, flags:u32)->u32;
    fn GetDriveTypeW(root:*const u16)->u32;
    fn GetFileType(h:*mut c_void)->u32;
}
#[link(name="shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(id:*const Guid, flags:u32, token:*mut c_void, path:*mut *mut u16)->i32;
}
#[link(name="ole32")]
unsafe extern "system" { fn CoTaskMemFree(p:*mut c_void); }
#[link(name="msi")]
unsafe extern "system" {
    fn MsiGetProductInfoExW(product:*const u16,sid:*const u16,context:u32,property:*const u16,
        value:*mut u16,length:*mut u32)->u32;
    fn MsiGetComponentPathExW(product:*const u16,component:*const u16,sid:*const u16,
        context:u32,path:*mut u16,length:*mut u32)->i32;

}
pub(crate) fn wide(s:&OsStr)->io::Result<Vec<u16>> {
    let mut w=s.encode_wide().collect::<Vec<_>>();
    if w.contains(&0) || w.len()>=32767 { return Err(refuse("Ruta o cadena invalida")); }
    w.push(0);Ok(w)
}
fn wstr(s:&str)->io::Result<Vec<u16>> {wide(OsStr::new(s))}
fn status(code:u32,what:&str)->io::Result<()> {
    if code==0 {Ok(())} else {Err(refuse(&format!("{what}: codigo MSI {code}")))}
}
fn decode(buf:&[u16],len:u32)->io::Result<OsString> {
    let n=len as usize;
    if n>=buf.len() || buf[n]!=0 || buf[..n].contains(&0) {
        return Err(refuse("Respuesta de ruta/cadena invalida"));
    }
    Ok(OsString::from_wide(&buf[..n]))
}
fn string(buf:&[u16],len:u32)->io::Result<String> {
    decode(buf,len)?.into_string().map_err(|_|refuse("Cadena MSI no Unicode"))
}
pub(crate) fn program_files()->io::Result<PathBuf> {
    if !cfg!(target_arch="x86_64") {return Err(refuse("Se requiere Windows x64"));}
    let mut raw=ptr::null_mut();
    let hr=unsafe{SHGetKnownFolderPath(&PROGRAM_FILES_X64,0,ptr::null_mut(),&mut raw)};
    struct Alloc(*mut u16);
    impl Drop for Alloc {fn drop(&mut self){unsafe{CoTaskMemFree(self.0.cast())}}}
    let _alloc=Alloc(raw);
    if hr<0 || raw.is_null() {return Err(refuse("No se encontro Program Files x64"));}
    let mut n=0;
    // Contract of SHGetKnownFolderPath: allocated NUL-terminated wchar string.
    while n<32767 && unsafe{*raw.add(n)}!=0 {n+=1;}
    if n==0 || n==32767 {return Err(refuse("Program Files x64 invalido"));}
    Ok(PathBuf::from(OsString::from_wide(unsafe{std::slice::from_raw_parts(raw,n)})))
}

// Deliberately narrow: normal local DOS drive paths only, no aliases, ADS,
// UNC, verbatim paths, parent steps or trailing-dot/space components.
pub(crate) fn plain_dos(path:&Path)->io::Result<()> {
    let mut comps=path.components();
    if !matches!(comps.next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_))) ||
       !matches!(comps.next(),Some(Component::RootDir)) ||
       !comps.all(|c|matches!(c,Component::Normal(_))) {
        return Err(refuse("Se requiere ruta DOS local absoluta"));
    }
    let chars=path.as_os_str().encode_wide().collect::<Vec<_>>();
    if chars.len()<3 || chars[1]!=58 || chars[2]!=92 || chars.contains(&0) {
        return Err(refuse("Ruta DOS invalida"));
    }
    if chars.len()>3 {
        for p in chars[3..].split(|b|*b==92) {
            if p.is_empty() || p.iter().any(|b|*b==58 || *b==47) ||
               matches!(p.last(),Some(&32)|Some(&46)) || p==[46] || p==[46,46] {
                return Err(refuse("Alias/ruta no permitida"));
            }
        }
    }
    Ok(())
}
pub(crate) fn same_dos(a:&Path,b:&Path)->bool {
    let lower=|p:&Path|p.as_os_str().encode_wide().map(|n|if (65..=90).contains(&n){n+32}else{n}).collect::<Vec<_>>();
    lower(a)==lower(b)
}
fn final_path(f:&File)->io::Result<PathBuf> {
    let mut buf=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(f.as_raw_handle(),buf.as_mut_ptr(),buf.len() as u32,0)} as usize;
    if n==0 || n>=buf.len(){return Err(refuse("No se obtuvo la ruta final del handle"));}
    if !buf[..n].starts_with(&[92,92,63,92]) {return Err(refuse("Ruta final no DOS"));}
    let p=PathBuf::from(OsString::from_wide(&buf[4..n]));
    plain_dos(&p)?;Ok(p)
}
fn info(f:&File)->io::Result<FileInfo> {
    let mut i=FileInfo::default();
    if unsafe{GetFileType(f.as_raw_handle())}!=FILE_TYPE_DISK ||
       unsafe{GetFileInformationByHandle(f.as_raw_handle(),&mut i)}==0 {
        return Err(refuse("Handle no es archivo/directorio local valido"));
    }
    Ok(i)
}
pub(crate) fn check_handle(f:&File,path:&Path,dir:bool)->io::Result<()> {
    let i=info(f)?;
    if i.attributes&ATTR_REPARSE!=0 || (i.attributes&ATTR_DIRECTORY!=0)!=dir ||
       (!dir && i.links!=1) || !same_dos(path,&final_path(f)?) {
        return Err(refuse("Objeto no coincide, es enlace o tiene multiples hardlinks"));
    }
    Ok(())
}
pub(crate) struct HeldFile { pub(crate) parents:Vec<File>, pub(crate) file:File }
pub(crate) fn open_held(path:&Path)->io::Result<HeldFile> {
    plain_dos(path)?;
    let parent=path.parent().ok_or_else(||refuse("Falta directorio padre"))?;
    let mut chain=parent.ancestors().filter(|p|p.has_root()).collect::<Vec<_>>();
    chain.reverse();
    let root=chain.first().ok_or_else(||refuse("Falta raiz local"))?;
    let root_w=wide(root.as_os_str())?;
    if unsafe{GetDriveTypeW(root_w.as_ptr())}!=DRIVE_FIXED {return Err(refuse("No es disco fijo local"));}
    let mut parents=Vec::new();
    for p in chain {
        let f=OpenOptions::new().read(true).access_mode(READ_ATTRIBUTES|READ_CONTROL)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(OPEN_REPARSE|BACKUP_SEMANTICS).open(p)?;
        check_handle(&f,p,true)?;
        parents.push(f);
    }
    let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(OPEN_REPARSE).open(path)?;
    check_handle(&file,path,false)?;
    Ok(HeldFile{parents,file})
}
pub(crate) fn product_info_for(product:&str,property:&str)->io::Result<String> {
    let product=wstr(product)?;
    let prop=wstr(property)?;
    let mut buf=vec![0u16;4096];
    let mut n=buf.len() as u32;
    status(unsafe{MsiGetProductInfoExW(product.as_ptr(),ptr::null(),MACHINE,prop.as_ptr(),buf.as_mut_ptr(),&mut n)},
        property)?;
    string(&buf,n)
}
// Distinguish an absent product from an unexpected MSI API failure.
pub(crate) fn product_absent(product:&str)->io::Result<bool> {
    let product=wstr(product)?;
    let prop=wstr("State")?;
    let mut buf=[0u16;32];
    let mut n=buf.len() as u32;
    let rc=unsafe{MsiGetProductInfoExW(product.as_ptr(),ptr::null(),MACHINE,prop.as_ptr(),buf.as_mut_ptr(),&mut n)};
    match rc {
        1605=>Ok(true), // ERROR_UNKNOWN_PRODUCT
        0=>Ok(false),
        _=>Err(refuse(&format!("Estado de producto MSI no verificable: {rc}"))),
    }
}
pub(crate) fn component_path_for(product:&str,component:&str)->io::Result<PathBuf> {
    let product=wstr(product)?;
    let component=wstr(component)?;
    let mut buf=vec![0u16;32768];
    let mut n=buf.len() as u32;
    let state=unsafe{MsiGetComponentPathExW(product.as_ptr(),component.as_ptr(),ptr::null(),MACHINE,buf.as_mut_ptr(),&mut n)};
    if state!=INSTALLSTATE_LOCAL {return Err(refuse(&format!("Componente MSI no instalado localmente: {state}")));}
    let path=PathBuf::from(decode(&buf,n)?);plain_dos(&path)?;Ok(path)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn narrow_path_shape() {
        assert!(plain_dos(Path::new(r"C:\Program Files\FronchGuard\FronchGuard.exe")).is_ok());
        for bad in [r"\\server\share\x",r"\\?\C:\x",r"C:foo",r"C:\x\..\y",r"C:\x:stream",r"C:\x.\file",r"C:\x\\file",r"C:\x\file "] {
            assert!(plain_dos(Path::new(bad)).is_err(),"{bad}");
        }
    }
    #[test]
    fn path_comparison_is_not_substring() {
        assert!(same_dos(Path::new(r"C:\Program Files\x.exe"),Path::new(r"c:\program files\X.EXE")));
        assert!(!same_dos(Path::new(r"C:\Program Files\x.exe"),Path::new(r"D:\Program Files\x.exe")));
        assert!(!same_dos(Path::new(r"C:\Program Files\x.exe"),Path::new(r"C:\Program Files\x.exe:stream")));
    }
    #[test]
    fn native_layout() {assert_eq!(std::mem::size_of::<FileInfo>(),52);assert_eq!(std::mem::size_of::<Guid>(),16);}
}

pub(crate) fn open_directory(path:&Path)->io::Result<File> {
    plain_dos(path)?;
    let f=OpenOptions::new().read(true).access_mode(READ_ATTRIBUTES|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(OPEN_REPARSE|BACKUP_SEMANTICS).open(path)?;
    check_handle(&f,path,true)?;
    Ok(f)
}
