//! UI-side handoff to the separately registered helper. No package path,
//! URL, arbitrary command, player credential or access token is passed.
use crate::{native,acl_native,baseline::refuse};
use ring::digest::{Context,SHA256};
use std::{io::{self,Read},ffi::{OsStr,c_void},ptr};
const HELPER_PRODUCT:&str="{98803825-54FA-4BCD-AB1D-D4EB66CB530B}";
const HELPER_COMPONENT:&str="{F6F0935D-95E7-4249-BC61-5841B9726ADE}";
const HELPER_SHA:&str=include_str!("../helper-sha.txt");
#[link(name="shell32")]
unsafe extern "system"{
    fn ShellExecuteW(hwnd:*mut c_void,op:*const u16,file:*const u16,params:*const u16,dir:*const u16,show:i32)->isize;
}
fn hex(raw:&[u8])->String{raw.iter().map(|x|format!("{x:02x}")).collect()}
pub(crate) fn start(manifest:[u8;32])->io::Result<()>{
    let dir=native::program_files()?.join("FronchGuard-Updater");
    let exe=dir.join("FronchGuard-Updater.exe");
    let check=||->io::Result<()>{
        if native::product_info_for(HELPER_PRODUCT,"State")?!="5"
            ||native::product_info_for(HELPER_PRODUCT,"InstalledProductName")?!="FronchGuard Updater"
            ||native::product_info_for(HELPER_PRODUCT,"VersionString")?!="0.1.0"
            ||!native::same_dos(&native::component_path_for(HELPER_PRODUCT,HELPER_COMPONENT)?,&exe){
            return Err(refuse("Actualizador no instalado"))
        }
        Ok(())
    };
    check()?;
    let mut held=native::open_held(&exe)?;
    acl_native::check_held(&held)?;
    let size=held.file.metadata()?.len();
    if !(1..=16*1024*1024).contains(&size){return Err(refuse("Actualizador fuera de limite"))}
    let mut ctx=Context::new(&SHA256);let mut remaining=size;let mut b=[0u8;65536];
    while remaining>0{
        let n=remaining.min(b.len() as u64) as usize;
        held.file.read_exact(&mut b[..n])?;ctx.update(&b[..n]);remaining-=n as u64;
    }
    if held.file.read(&mut b[..1])?!=0||hex(ctx.finish().as_ref())!=HELPER_SHA.trim(){
        return Err(refuse("Actualizador instalado no coincide con el aprobado"))
    }
    check()?;
    native::check_handle(&held.file,&exe,false)?;
    let op=native::wide(OsStr::new("runas"))?;
    let path=native::wide(exe.as_os_str())?;
    let work=native::wide(dir.as_os_str())?;
    let arg=native::wide(OsStr::new(&format!("--install {}",hex(&manifest))))?;
    // Standard Shell elevation with a visible UAC prompt. On rejection the
    // launcher stays open. The helper derives/validates the installed source
    // and downloads a fixed signed transition; no file arguments are accepted.
    let result=unsafe{ShellExecuteW(ptr::null_mut(),op.as_ptr(),path.as_ptr(),arg.as_ptr(),work.as_ptr(),1)};
    if result<=32{return Err(refuse("Windows no inicio el actualizador"))}
    Ok(())
}
