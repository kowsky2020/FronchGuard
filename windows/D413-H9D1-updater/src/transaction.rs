//! All authorization is derived from the machine installation and the fixed
//! Ed25519 update key, inside the explicitly elevated installed helper.
use crate::{baseline::{self as b,refuse},acl_native,acl_policy::Scope,native,stage,msi_db,cabinet,processes,transport::{Https,Object}};
use fronchguard_update412 as core;
use ring::digest::{Context,SHA256};
use std::{ffi::{OsStr,c_void},fs::{self,File,OpenOptions},io::{self,Read,Seek,SeekFrom,Write},
    path::{Path,PathBuf},os::windows::fs::OpenOptionsExt,ptr,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const KEY:&str="b72efec2b700bf3b81f949655361f8aa7a167b5bc112add4f954aff6132552d7";
const RELEASE:&str="36788ad2682bde2b433d1f99ba3dbaadd9577188b69c39061a4a8c238d8bf7ef";
const ZONE:&[u8]=b"[ZoneTransfer]\r\nZoneId=3\r\n";
#[link(name="msi")]
unsafe extern "system"{
    fn MsiInstallProductW(package:*const u16,command_line:*const u16)->u32;
    fn MsiSetInternalUI(level:u32,owner:*mut *mut c_void)->u32;
}
#[link(name="user32")]
unsafe extern "system"{
    fn MessageBoxW(hwnd:*mut c_void,text:*const u16,title:*const u16,flags:u32)->i32;
}
fn message(s:&str,flags:u32)->i32{
    let t=native::wide(OsStr::new(s));let h=native::wide(OsStr::new("FronchGuard · Actualización"));
    match(t,h){(Ok(t),Ok(h))=>unsafe{MessageBoxW(ptr::null_mut(),t.as_ptr(),h.as_ptr(),flags)},_=>0}
}
pub(crate) fn notice(s:&str){let _=message(s,0x40);}
fn clock()->io::Result<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|refuse("Reloj de Windows invalido"))}
fn map_err(e:impl std::fmt::Debug)->io::Error{refuse(&format!("Actualizacion no verificable: {e:?}"))}
fn hex(h:&[u8])->String{h.iter().map(|x|format!("{x:02x}")).collect()}
#[derive(Debug,PartialEq,Eq)]
struct Source{product:String,version:String,state:core::InstalledState}
fn image_path()->io::Result<PathBuf>{Ok(native::program_files()?.join(b::NAME).join(b::LAUNCHER))}
fn hash_image(file:&mut File)->io::Result<[u8;32]>{
    file.seek(SeekFrom::Start(0))?;
    let size=file.metadata()?.len();
    if !(1..=core::MAX_LAUNCHER_BYTES).contains(&size){return Err(refuse("Imagen instalada fuera de limite"))}
    let mut left=size;let mut ctx=Context::new(&SHA256);let mut buf=[0u8;65536];
    while left>0{
        let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;ctx.update(&buf[..n]);left-=n as u64;
    }
    if file.read(&mut buf[..1])?!=0{return Err(refuse("Imagen instalada cambio"))}
    Ok(ctx.finish().as_ref().try_into().expect("SHA256"))
}
fn reg(product:&str,component:&str,name:&str,path:&Path)->io::Result<String>{
    if !b::guid(product)||native::product_info_for(product,"State")?!="5"||
       native::product_info_for(product,"InstalledProductName")?!=name||
       !native::same_dos(&native::component_path_for(product,component)?,path){
        return Err(refuse("Registro MSI per-machine no coincide"))
    }
    native::product_info_for(product,"VersionString")
}
fn source()->io::Result<Source>{
    let product=msi_db::only_product(b::UPGRADE)?;
    let path=image_path()?;let version=reg(&product,b::COMPONENT,b::NAME,&path)?;
    let sequence=b::sequence(&version)?;
    let mut held=native::open_held(&path)?;acl_native::check_held(&held)?;
    let launcher_sha256=hash_image(&mut held.file)?;
    if reg(&product,b::COMPONENT,b::NAME,&path)?!=version||msi_db::only_product(b::UPGRADE)?!=product||hash_image(&mut held.file)?!=launcher_sha256{
        return Err(refuse("Cambio concurrente en la instalacion"))
    }
    Ok(Source{product,version,state:core::InstalledState{sequence,launcher_sha256}})
}
fn helper()->io::Result<(PathBuf,native::HeldFile)>{
    let dir=native::program_files()?.join(b::HELPER_DIR);let p=dir.join(b::HELPER_EXE);
    if reg(b::HELPER_PRODUCT,b::HELPER_COMPONENT,b::HELPER_NAME,&p)?!=b::HELPER_VERSION||
       !native::same_dos(&std::env::current_exe()?,&p){return Err(refuse("Ejecutar solo el actualizador MSI instalado"))}
    let held=native::open_held(&p)?;acl_native::check_held(&held)?;
    Ok((dir,held))
}
pub(crate) fn audit()->io::Result<()>{
    let s=source()?;
    println!("H9D INSTALLED SOURCE {} SEQUENCE {} SHA256 {}",s.version,s.state.sequence,hex(&s.state.launcher_sha256));
    println!("NO INSTALLATION OR PRODUCTION CHANGES");
    Ok(())
}
fn wait_closed()->io::Result<()>{
    let until=Instant::now()+Duration::from_secs(30);
    loop{
        if !processes::busy()?{return Ok(())}
        if Instant::now()>=until{return Err(refuse("Cerra el juego, el selector y todas las ventanas de FronchGuard"))}
        std::thread::sleep(Duration::from_millis(250));
    }
}
struct Lock{path:PathBuf,file:Option<File>}
impl Drop for Lock{
    fn drop(&mut self){drop(self.file.take());let _=fs::remove_file(&self.path);}
}
fn lock(dir:&Path)->io::Result<Lock>{
    let path=dir.join("update.lock");let file=stage::new_file(&path)?;
    native::check_handle(&file,&path,false)?;acl_native::check(&file,Scope::AdminOnly)?;
    Ok(Lock{path,file:Some(file)})
}
fn open_read(path:&Path)->io::Result<File>{
    let f=OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000).open(path)?;
    native::check_handle(&f,path,false)?;Ok(f)
}
fn zone_path(p:&Path)->PathBuf{let mut s=p.as_os_str().to_os_string();s.push(":Zone.Identifier");PathBuf::from(s)}
fn mark(p:&Path)->io::Result<()>{
    let mut z=OpenOptions::new().write(true).create_new(true).open(zone_path(p))?;
    z.write_all(ZONE)?;z.sync_all()
}
fn check_mark(p:&Path)->io::Result<()>{
    let mut data=Vec::new();File::open(zone_path(p))?.take(256).read_to_end(&mut data)?;
    if data!=ZONE{return Err(refuse("Marca de procedencia no preservada"))}
    Ok(())
}
fn verified(manifest:&[u8],sig:&[u8],src:&Source)->io::Result<core::VerifiedUpdate>{
    let v=core::verify_update(manifest,sig,&core::decode_sha256(KEY).map_err(map_err)?,core::Channel::Stable,src.state,clock()?).map_err(map_err)?;
    if v.target_release_sha256()!=core::decode_sha256(RELEASE).map_err(map_err)?||v.sequence()!=src.state.sequence+1{
        return Err(refuse("Release o transicion no admitida por este actualizador beta"))
    }
    Ok(v)
}
fn verify_msi(v:&core::VerifiedUpdate,src:&Source,f:&mut File)->io::Result<()>{
    f.seek(SeekFrom::Start(0))?;
    v.verify_installer(f,src.state,clock()?).map_err(map_err)
}
fn verify_exe(v:&core::VerifiedUpdate,src:&Source,f:&mut File)->io::Result<()>{
    f.seek(SeekFrom::Start(0))?;
    v.verify_launcher(f,src.state,clock()?).map_err(map_err)
}
#[derive(Debug,PartialEq,Eq)] enum Observed{Previous,Target,Unknown}
fn observe(old:&Source,v:&core::VerifiedUpdate,target:&b::PackageIdentity)->Observed{
    match source(){
        Ok(s) if s.product.eq_ignore_ascii_case(&target.product)&&s.version==target.version&&s.state.sequence==v.sequence()&&
            s.state.launcher_sha256==v.launcher_sha256()&&matches!(native::product_absent(&old.product),Ok(true))=>Observed::Target,
        Ok(s) if s==*old&&matches!(native::product_absent(&target.product),Ok(true))=>Observed::Previous,
        _=>Observed::Unknown
    }
}
pub(crate) fn install(expected_manifest:&str)->io::Result<()>{
    let requested=core::decode_sha256(expected_manifest).map_err(map_err)?;
    if !stage::elevated()?{return Err(refuse("Windows debe autorizar la actualizacion"))}
    let (parent,_helper)=helper()?;let _lock=lock(&parent)?;
    wait_closed()?;
    let src=source()?;
    if src.state.sequence<12{return Err(refuse("Instala primero la nueva version del launcher con soporte H9D"))}
    let https=Https::new(src.state.launcher_sha256).map_err(map_err)?;
    let manifest=https.fetch(Object::Manifest,core::MAX_MANIFEST_BYTES as u64,None).map_err(map_err)?;
    let sig=https.fetch(Object::Signature,64,Some(64)).map_err(map_err)?;
    let v=verified(&manifest,&sig,&src)?;
    if v.manifest_sha256()!=requested{return Err(refuse("La publicacion cambio desde el aviso del launcher"))}
    if message(&format!("Actualizar FronchGuard {} a 0.9.{}\nDescarga firmada por FronchGuard (Ed25519). El editor aun no tiene Authenticode.\nNo se reiniciara Windows. ¿Continuar?",src.version,v.sequence()-9),0x24|0x100)!=6{
        return Err(refuse("Actualizacion cancelada por el jugador"))
    }
    println!("H9D DESCARGANDO Y VERIFICANDO MSI");
    let bytes=https.fetch(Object::Installer,core::MAX_INSTALLER_BYTES,Some(v.installer_size())).map_err(map_err)?;
    v.verify_installer(bytes.as_slice(),src.state,clock()?).map_err(map_err)?;
    // No independently downloaded executable is executed or trusted as an
    // extracted payload. Verify the actual CAB member from the signed MSI.
    let dir=stage::unique_dir(&parent)?;stage::new_directory(&dir)?;
    println!("H9D STAGE: {}",dir.display());
    let guard=native::open_directory(&dir)?;acl_native::check(&guard,Scope::AdminOnly)?;
    let path=dir.join("FronchGuard-Setup.msi");let mut w=stage::new_file(&path)?;
    native::check_handle(&w,&path,false)?;acl_native::check(&w,Scope::AdminOnly)?;
    w.write_all(&bytes)?;drop(bytes);w.sync_all()?;verify_msi(&v,&src,&mut w)?;drop(w);
    mark(&path)?;
    let mut msi=open_read(&path)?;acl_native::check(&msi,Scope::AdminOnly)?;check_mark(&path)?;
    verify_msi(&v,&src,&mut msi)?;
    let cap=dir.join("payload.cab");
    let target={
        let db=msi_db::database(&path)?;
        let t=msi_db::package_identity(&db)?;
        b::check_package(&t,&src.product,v.sequence(),v.launcher_size())?;
        msi_db::no_custom_actions(&db)?;
        if !native::product_absent(&t.product)?{return Err(refuse("Producto destino ya registrado"))}
        let mut w=stage::new_file(&cap)?;
        native::check_handle(&w,&cap,false)?;acl_native::check(&w,Scope::AdminOnly)?;
        msi_db::cabinet(&db,&t.cabinet[1..],v.installer_size(),&mut w)?;w.sync_all()?;
        t
    };
    let cabinet_guard=open_read(&cap)?;acl_native::check(&cabinet_guard,Scope::AdminOnly)?;
    let payload=dir.join("verified-payload.bin");
    cabinet::extract(&cap,&payload,v.launcher_size())?;
    let mut image=open_read(&payload)?;acl_native::check(&image,Scope::ProtectedObject)?;
    verify_exe(&v,&src,&mut image)?;
    println!("H9D SIGNED MSI IDENTITY AND EXACT EMBEDDED LAUNCHER OK");
    if source()?!=src||processes::busy()?{return Err(refuse("Instalacion o actividad cambio; no se instala"))}
    if verified(&manifest,&sig,&src)?!=v{return Err(refuse("Manifiesto cambio"))}
    native::check_handle(&guard,&dir,true)?;acl_native::check(&guard,Scope::AdminOnly)?;
    native::check_handle(&msi,&path,false)?;acl_native::check(&msi,Scope::AdminOnly)?;
    check_mark(&path)?;verify_msi(&v,&src,&mut msi)?;verify_exe(&v,&src,&mut image)?;
    let pkg=native::wide(path.as_os_str())?;let params=native::wide(OsStr::new("REBOOT=ReallySuppress"))?;
    println!("H9D WINDOWS INSTALLER TRANSACTION");
    let old_ui=unsafe{MsiSetInternalUI(3,ptr::null_mut())};
    let rc=unsafe{MsiInstallProductW(pkg.as_ptr(),params.as_ptr())};
    unsafe{MsiSetInternalUI(old_ui,ptr::null_mut());}
    let observation=observe(&src,&v,&target);
    println!("MSI RETURN CODE: {rc}; OBSERVATION: {observation:?}");
    if matches!(rc,3010|1641){return Err(refuse("Windows informa reinicio pendiente. No se reiniciara automaticamente; verificar antes de reintentar."))}
    if rc!=0||observation!=Observed::Target{
        return Err(refuse("Instalacion no confirmada; no se reintenta ni se baja de version. Stage preservado."))
    }
    // The only automatic cleanup is the three exact paths created by this
    // transaction under the exclusive protected stage; never recursive.
    native::check_handle(&msi,&path,false)?;native::check_handle(&image,&payload,false)?;
    drop(msi);drop(image);drop(cabinet_guard);
    fs::remove_file(&path)?;fs::remove_file(&payload)?;fs::remove_file(&cap)?;
    drop(guard);fs::remove_dir(&dir)?;
    println!("H9D UPDATE VERIFIED");
    Ok(())
}
