//! Read-only MSI identity and embedded media. Only signed, protected MSI bytes reach it.
use crate::{baseline::{refuse,PackageIdentity},native};
use std::{io::{self,Write},path::Path,ffi::OsStr,ptr};
const NO_MORE_ITEMS:u32=259;
#[link(name="msi")]
unsafe extern "system" {
    fn MsiOpenDatabaseW(path:*const u16,persist:*const u16,handle:*mut u32)->u32;
    fn MsiCloseHandle(handle:u32)->u32;
    fn MsiDatabaseOpenViewW(db:u32,query:*const u16,view:*mut u32)->u32;
    fn MsiViewExecute(view:u32,record:u32)->u32;
    fn MsiViewFetch(view:u32,record:*mut u32)->u32;
    fn MsiRecordGetStringW(record:u32,field:u32,buf:*mut u16,len:*mut u32)->u32;
    fn MsiRecordReadStream(record:u32,field:u32,buf:*mut u8,len:*mut u32)->u32;
    fn MsiDatabaseIsTablePersistentW(db:u32,table:*const u16)->i32;
    fn MsiEnumRelatedProductsW(upgrade:*const u16,reserved:u32,index:u32,product:*mut u16)->u32;
}
fn wide(s:&OsStr)->io::Result<Vec<u16>> {native::wide(s)}
fn wstr(s:&str)->io::Result<Vec<u16>>{wide(OsStr::new(s))}
fn status(code:u32,what:&str)->io::Result<()>{if code==0{Ok(())}else{Err(refuse(&format!("{what}: MSI {code}")))}}
fn string(buf:&[u16],len:u32)->io::Result<String>{
    let n=len as usize;
    if n>=buf.len()||buf[n]!=0||buf[..n].contains(&0){return Err(refuse("Cadena MSI invalida"))}
    String::from_utf16(&buf[..n]).map_err(|_|refuse("Cadena MSI no Unicode"))
}
pub(crate) struct MsiHandle(u32);
impl Drop for MsiHandle {fn drop(&mut self){if self.0!=0{unsafe{MsiCloseHandle(self.0)};}}}
pub(crate) fn database(path:&Path)->io::Result<MsiHandle> {
    let p=wide(path.as_os_str())?;
    let mut h=0;
    // MSIDBOPEN_READONLY is the null-valued persistence selector.
    status(unsafe{MsiOpenDatabaseW(p.as_ptr(),ptr::null(),&mut h)},"MsiOpenDatabase READONLY")?;
    if h==0 {return Err(refuse("MSI database handle invalido"));}
    Ok(MsiHandle(h))
}
fn fields(db:&MsiHandle,sql:&str,count:u32)->io::Result<Vec<String>> {
    let q=wstr(sql)?;
    let mut v=0;
    status(unsafe{MsiDatabaseOpenViewW(db.0,q.as_ptr(),&mut v)},"MsiDatabaseOpenView")?;
    let view=MsiHandle(v);
    status(unsafe{MsiViewExecute(view.0,0)},"MsiViewExecute SELECT")?;
    let mut r=0;
    status(unsafe{MsiViewFetch(view.0,&mut r)},"MsiViewFetch fila")?;
    let row=MsiHandle(r);
    let mut out=Vec::new();
    for i in 1..=count {
        let mut buf=vec![0u16;4096];
        let mut n=buf.len() as u32;
        status(unsafe{MsiRecordGetStringW(row.0,i,buf.as_mut_ptr(),&mut n)},"MsiRecordGetString")?;
        out.push(string(&buf,n)?);
    }
    let mut extra=0;
    let rc=unsafe{MsiViewFetch(view.0,&mut extra)};
    let _extra=MsiHandle(extra);
    if rc!=NO_MORE_ITEMS{return Err(refuse("Tabla MSI: se esperaba exactamente una fila"));}
    Ok(out)
}
pub(crate) fn package_identity(db:&MsiHandle)->io::Result<PackageIdentity> {
    // Fixed queries only; nothing from the user or manifest is interpolated.
    fn one(db:&MsiHandle,sql:&str)->io::Result<String>{Ok(fields(db,sql,1)?.remove(0))}
    let file=fields(db,"SELECT `File`,`Component_`,`FileName`,`FileSize` FROM `File`",4)?;
    if file[0]!="FGLauncherFile"{return Err(refuse("File key MSI inesperada"))}
    let component=fields(db,"SELECT `Component`,`ComponentId`,`Directory_`,`KeyPath`,`Attributes` FROM `Component`",5)?;
    if component[0]!="FGLauncherComponent"{return Err(refuse("Component key MSI inesperada"))}
    let directory=fields(db,"SELECT `Directory_Parent`,`DefaultDir` FROM `Directory` WHERE `Directory`='FGInstallDir'",2)?;
    Ok(PackageIdentity {
        product:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'")?,
        upgrade:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='UpgradeCode'")?,
        version:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='ProductVersion'")?,
        product_name:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='ProductName'")?,
        manufacturer:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='Manufacturer'")?,
        all_users:one(db,"SELECT `Value` FROM `Property` WHERE `Property`='ALLUSERS'")?,
        file_component:file[1].clone(),file_name:file[2].clone(),file_size:file[3].clone(),
        component_id:component[1].clone(),component_directory:component[2].clone(),
        component_key_path:component[3].clone(),component_attributes:component[4].clone(),
        directory_parent:directory[0].clone(),directory_name:directory[1].clone(),
        cabinet:one(db,"SELECT `Cabinet` FROM `Media`")?,
    })
}

pub(crate) fn only_product(upgrade:&str)->io::Result<String>{
    let w=wstr(upgrade)?;let mut a=[0u16;39];
    status(unsafe{MsiEnumRelatedProductsW(w.as_ptr(),0,0,a.as_mut_ptr())},"Producto relacionado")?;
    let p=string(&a,38)?;
    let mut b=[0u16;39];
    if unsafe{MsiEnumRelatedProductsW(w.as_ptr(),0,1,b.as_mut_ptr())}!=NO_MORE_ITEMS {
        return Err(refuse("Productos relacionados ambiguos"));
    }
    Ok(p)
}
pub(crate) fn no_custom_actions(db:&MsiHandle)->io::Result<()>{
    let table=wstr("CustomAction")?;
    match unsafe{MsiDatabaseIsTablePersistentW(db.0,table.as_ptr())}{
        2=>Ok(()), // MSICONDITION_NONE
        1=>{
            let q=wstr("SELECT `Action` FROM `CustomAction`")?;
            let mut v=0;status(unsafe{MsiDatabaseOpenViewW(db.0,q.as_ptr(),&mut v)},"CustomAction")?;
            let view=MsiHandle(v);
            status(unsafe{MsiViewExecute(view.0,0)},"CustomAction SELECT")?;
            let mut r=0;let rc=unsafe{MsiViewFetch(view.0,&mut r)};let _row=MsiHandle(r);
            if rc==NO_MORE_ITEMS {Ok(())}else{Err(refuse("MSI incluye acciones personalizadas; se requiere revision manual"))}
        }
        _=>Err(refuse("Estado de tabla CustomAction inesperado"))
    }
}
pub(crate) fn cabinet(db:&MsiHandle,name:&str,limit:u64,mut out:impl Write)->io::Result<()>{
    // Strict ASCII identifier: never interpolate arbitrary SQL.
    if name.len()>72 || name.is_empty() || !name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'.'){
        return Err(refuse("Nombre de cabinet inesperado"));
    }
    let query=wstr(&format!("SELECT `Data` FROM `_Streams` WHERE `Name`='{name}'"))?;
    let mut v=0;status(unsafe{MsiDatabaseOpenViewW(db.0,query.as_ptr(),&mut v)},"Cabinet view")?;
    let view=MsiHandle(v);status(unsafe{MsiViewExecute(view.0,0)},"Cabinet SELECT")?;
    let mut r=0;status(unsafe{MsiViewFetch(view.0,&mut r)},"Cabinet fila")?;
    let row=MsiHandle(r);let mut buf=[0u8;65536];let mut total=0u64;
    loop {
        let mut n=buf.len() as u32;
        status(unsafe{MsiRecordReadStream(row.0,1,buf.as_mut_ptr(),&mut n)},"Cabinet stream")?;
        if n as usize>buf.len(){return Err(refuse("Cabinet fuera de limite"))}
        if n==0{break}
        total+=n as u64;if total>limit{return Err(refuse("Cabinet demasiado grande"))}
        out.write_all(&buf[..n as usize])?;
    }
    let mut extra=0;let rc=unsafe{MsiViewFetch(view.0,&mut extra)};let _extra=MsiHandle(extra);
    if total<36||rc!=NO_MORE_ITEMS{return Err(refuse("Cabinet ausente/ambiguo"))}
    Ok(())
}
