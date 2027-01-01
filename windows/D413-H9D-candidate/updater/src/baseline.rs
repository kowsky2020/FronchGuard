use std::io;
pub fn refuse(s:&str)->io::Error{io::Error::other(s)}
pub const NAME:&str="FronchGuard";
pub const LAUNCHER:&str="FronchGuard.exe";
pub const UPGRADE:&str="{8AD766B1-AD5E-41FD-9EEB-412B7835BDCC}";
pub const COMPONENT:&str="{FF9A4746-4082-4FA6-9384-D6A77F5BCBFA}";
pub const HELPER_PRODUCT:&str="{98803825-54FA-4BCD-AB1D-D4EB66CB530B}";
pub const HELPER_COMPONENT:&str="{F6F0935D-95E7-4249-BC61-5841B9726ADE}";
pub const HELPER_DIR:&str="FronchGuard-Updater";
pub const HELPER_EXE:&str="FronchGuard-Updater.exe";
pub const HELPER_NAME:&str="FronchGuard Updater";
pub const HELPER_VERSION:&str="0.1.0";
pub fn sequence(v:&str)->io::Result<u64>{
    let p=v.strip_prefix("0.9.").ok_or_else(||refuse("Se requiere la rama beta 0.9.x"))?;
    let n=p.parse::<u64>().map_err(|_|refuse("Version MSI invalida"))?;
    if p!=n.to_string()||!(2..=240).contains(&n){return Err(refuse("Version MSI fuera de alcance"))}
    Ok(n+9)
}
pub fn guid(s:&str)->bool{
    s.len()==38&&s.bytes().enumerate().all(|(i,b)|match i{0=>b==b'{',37=>b==b'}',9|14|19|24=>b==b'-',_=>b.is_ascii_hexdigit()})
}
#[derive(Debug, PartialEq, Eq)]
pub struct PackageIdentity {
    pub product: String,
    pub upgrade: String,
    pub version: String,
    pub product_name: String,
    pub manufacturer: String,
    pub all_users: String,
    pub file_component: String,
    pub file_name: String,
    pub file_size: String,
    pub component_id: String,
    pub component_directory: String,
    pub component_key_path: String,
    pub component_attributes: String,
    pub directory_parent: String,
    pub directory_name: String,
    pub cabinet: String,
}
fn long_name(name: &str) -> &str { name.rsplit('|').next().unwrap_or("") }

pub fn check_package(m:&PackageIdentity,source:&str,target_seq:u64,size:u64)->io::Result<()>{
    if !guid(&m.product)||m.product.eq_ignore_ascii_case(source)||!m.upgrade.eq_ignore_ascii_case(UPGRADE)
       ||sequence(&m.version)?!=target_seq||m.product_name!=NAME||m.manufacturer!=NAME||m.all_users!="1"
       ||m.file_component!="FGLauncherComponent"||!long_name(&m.file_name).eq_ignore_ascii_case(LAUNCHER)
       ||m.file_size.parse::<u64>().ok()!=Some(size)||!m.component_id.eq_ignore_ascii_case(COMPONENT)
       ||m.component_directory!="FGInstallDir"||m.component_key_path!="FGLauncherFile"
       ||!m.component_attributes.parse::<u32>().is_ok_and(|v|v&256!=0)
       ||m.directory_parent!="ProgramFiles64Folder"||!long_name(&m.directory_name).eq_ignore_ascii_case(NAME)
       ||!m.cabinet.starts_with('#')||m.cabinet.len()<2 {
        return Err(refuse("Identidad MSI destino no autorizada"));
    }
    Ok(())
}
#[cfg(test)] mod tests{
    use super::*;
    #[test] fn version_mapping(){
        assert_eq!(sequence("0.9.2").unwrap(),11);assert_eq!(sequence("0.9.3").unwrap(),12);
        for bad in ["0.9.03","0.9.0","1.0.0","0.9.241","0.9.3.0"]{assert!(sequence(bad).is_err())}
    }
    #[test] fn codes(){assert!(guid(HELPER_PRODUCT));assert!(!guid("C:/evil"));assert!(!guid("{98803825-54FA-4BCD-AB1D-D4EB66CB530Z}"))}
}
