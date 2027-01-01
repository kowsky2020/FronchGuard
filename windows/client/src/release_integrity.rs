//! LAB10-B: signed release files on disk, not runtime attestation.
use ring::{digest::{Context, SHA256}, signature::{UnparsedPublicKey, ED25519}};
use std::{fs::{self, File, OpenOptions}, io::{self, Read}, os::windows::fs::{MetadataExt, OpenOptionsExt}, path::Path};

const NAMES: [&str; 2] = ["FronchGuardGuiRecoveryLab.exe", "FronchGuardLauncherWorker.exe"];
const HEADER: &str = "FG-CLIENT-RELEASE-1\tLAB10-B\n";
const KEY: Option<&str> = option_env!("FG_RELEASE_PUB_HEX");
const MAX_EXE: u64 = 256 * 1024 * 1024;
fn invalid(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }
fn decode_key(s: &str) -> io::Result<[u8;32]> {
    if s.len()!=64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) { return Err(invalid("clave de publicación inválida")); }
    let mut out=[0u8;32];
    for (i,b) in out.iter_mut().enumerate() { *b=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_| invalid("clave de publicación inválida"))?; }
    Ok(out)
}
fn open_local(root:&Path, name:&str, max:u64) -> io::Result<File> {
    let p=root.join(name);
    let m=fs::symlink_metadata(&p)?;
    if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len()>max { return Err(invalid("archivo de publicación no admitido")); }
    let f=OpenOptions::new().read(true).share_mode(1).open(&p)?;
    let m=f.metadata()?;
    if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len()>max { return Err(invalid("archivo de publicación no admitido")); }
    Ok(f)
}
fn small(root:&Path,name:&str,max:u64)->io::Result<Vec<u8>> {
    let mut bytes=Vec::new();
    open_local(root,name,max)?.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max { return Err(invalid("referencia demasiado grande")); }
    Ok(bytes)
}
fn authenticate(data:&[u8], sig:&[u8], key:&[u8;32])->io::Result<()> {
    if sig.len()!=64 || UnparsedPublicKey::new(&ED25519,key).verify(data,sig).is_err() { return Err(invalid("firma de publicación no válida")); }
    Ok(())
}
fn row(name:&str,f:&mut File)->io::Result<String> {
    let before=f.metadata()?;
    let mut h=Context::new(&SHA256); let mut total=0u64; let mut buf=[0u8;65536];
    loop { let n=f.read(&mut buf)?; if n==0 {break;} total+=n as u64; if total>MAX_EXE {return Err(invalid("ejecutable demasiado grande"));} h.update(&buf[..n]); }
    let after=f.metadata()?;
    if total==0 || total!=before.len() || total!=after.len() || before.modified()?!=after.modified()? {return Err(invalid("ejecutable cambió durante la verificación"));}
    let hex:String=h.finish().as_ref().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
    Ok(format!("{name}\t{total}\t{hex}\n"))
}
// Retain read-only file handles through Worker spawn. Not an OS trust boundary.
pub fn verify_release(root:&Path)->io::Result<Vec<File>> {
    verify_role(root,0)
}
#[allow(dead_code)]
pub fn verify_worker(root:&Path)->io::Result<Vec<File>>{verify_role(root,1)}
fn verify_role(root:&Path,role:usize)->io::Result<Vec<File>>{
    let key=decode_key(KEY.ok_or_else(||invalid("falta clave de publicación en esta compilación"))?)?;
    let root=root.canonicalize()?;
    let exe=std::env::current_exe()?.canonicalize()?;
    if exe!=root.join(NAMES[role]).canonicalize()? { return Err(invalid("nombre o ubicación del ejecutable inesperados")); }
    verify_files(&root,&key)
}
fn verify_files(root:&Path,key:&[u8;32])->io::Result<Vec<File>>{
    let data=small(root,"fg-release.tsv",4096)?;
    let sig=small(&root,"fg-release.sig",64)?;
    authenticate(&data,&sig,key)?;
    let mut actual=HEADER.to_owned(); let mut handles=Vec::new();
    for name in NAMES { let mut f=open_local(&root,name,MAX_EXE)?; actual.push_str(&row(name,&mut f)?); handles.push(f); }
    if actual.as_bytes()!=data.as_slice() {return Err(invalid("ejecutables no coinciden con la publicación firmada"));}
    Ok(handles)
}
// Use the existing data only for a verified staged pair nested directly inside
// a second verified installation. Neither a CLI parameter nor an environment
// variable can supply a credential path.
#[cfg(feature="d3")]
pub fn data_root(root:&Path)->io::Result<std::path::PathBuf>{
    let root=root.canonicalize()?;
    let Some(name)=root.file_name().and_then(|x|x.to_str()) else{return Err(invalid("invalid install path"));};
    if !name.starts_with("release-"){return Ok(root);}
    let manifest=small(&root,"fg-release.tsv",4096)?;
    let expected=ring::digest::digest(&SHA256,&manifest).as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
    if name!=format!("release-{expected}"){return Err(invalid("release directory mismatch"));}
    let parent=root.parent().ok_or_else(||invalid("missing installed release"))?;
    let key=decode_key(KEY.ok_or_else(||invalid("missing public key"))?)?;
    verify_files(parent,&key)?;
    Ok(parent.to_owned())
}

// Stage a side-by-side release. Never replace an installed directory, credentials
// or an earlier known-good release. The expected digest is supplied by the operator.
#[cfg(feature="d3")]
fn stage(source:&Path,parent:&Path,key:&[u8;32],expected:[u8;32])->io::Result<std::path::PathBuf>{
    let parent=parent.canonicalize()?;
    let id=expected.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let dest=parent.join(format!("release-{id}"));
    let validate=|root:&Path|->io::Result<Vec<File>>{
        let mut handles=verify_files(root,key)?;
        for (name,max) in [("fg-release.tsv",4096),("fg-release.sig",64)]{
            handles.push(open_local(root,name,max)?);
        }
        let manifest=small(root,"fg-release.tsv",4096)?;
        if ring::digest::digest(&SHA256,&manifest).as_ref()!=expected{return Err(invalid("unexpected release digest"));}
        authenticate(&manifest,&small(root,"fg-release.sig",64)?,key)?;
        Ok(handles)
    };
    if dest.try_exists()?{return Err(invalid("release already exists"));}
    let mut files=validate(source)?;
    let temp=parent.join(format!(".partial-{id}-{}",std::process::id()));
    fs::create_dir(&temp)?;
    let names=[NAMES[0],NAMES[1],"fg-release.tsv","fg-release.sig"];
    let result=(||{
        use std::io::Seek;
        for (name,file) in names.iter().zip(&mut files){
            file.rewind()?;
            let mut out=OpenOptions::new().create_new(true).write(true).share_mode(0).open(temp.join(name))?;
            io::copy(file,&mut out)?;
            out.sync_all()?;
        }
        drop(validate(&temp)?);
        fs::rename(&temp,&dest)?;
        Ok(dest)
    })();
    if result.is_err(){
        for name in names{let _=fs::remove_file(temp.join(name));}
        let _=fs::remove_dir(temp);
    }
    result
}
#[cfg(feature="d3")]
pub fn stage_verified(source:&Path,parent:&Path,digest:&str)->io::Result<std::path::PathBuf>{
    stage(source,parent,&decode_key(KEY.ok_or_else(||invalid("missing public key"))?)?,decode_key(digest)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    #[ignore="local unsigned candidate check with explicit public inputs"]
    fn a10_candidate() {
        let Some(path)=std::env::var_os("FG_A10_CANDIDATE") else{return;};
        let root=Path::new(&path);
        let installed=std::env::var_os("FG_A10_INSTALLED").unwrap();
        let installed=Path::new(&installed);
        let public=decode_key(KEY.expect("missing release public key")).unwrap();
        assert_eq!(verify_files(installed,&public).unwrap().len(),2);
        let prior=small(installed,"fg-release.tsv",4096).unwrap();
        let sig=small(installed,"fg-release.sig",64).unwrap();
        authenticate(&prior,&sig,&public).unwrap();
        let mut expected=String::from(HEADER);
        for name in NAMES {
            let mut f=open_local(root,name,MAX_EXE).unwrap();
            expected.push_str(&row(name,&mut f).unwrap());
        }
        assert_eq!(small(root,"fg-release.tsv",4096).unwrap(),expected.as_bytes());
        assert!(authenticate(expected.as_bytes(),&sig,&public).is_err());
        assert!(!root.join("fg-release.sig").try_exists().unwrap());
        assert!(!root.join("pki").try_exists().unwrap());
        println!("A10 verified release public key and both unsigned candidate rows");
    }
    #[test]
    fn d3_release_recovery(){
        let root=std::env::temp_dir().join(format!("fg-d3-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap();
        let signer=Ed25519KeyPair::from_seed_unchecked(&[42;32]).unwrap();
        let public:[u8;32]=signer.public_key().as_ref().try_into().unwrap();
        let mut expected=HEADER.to_owned();
        for name in NAMES{
            fs::write(root.join(name),name.as_bytes()).unwrap();
            expected.push_str(&row(name,&mut open_local(&root,name,MAX_EXE).unwrap()).unwrap());
        }
        let signature=signer.sign(expected.as_bytes());
        let manifest=root.join("fg-release.tsv");
        let sig=root.join("fg-release.sig");
        fs::write(&manifest,&expected).unwrap();
        assert!(verify_files(&root,&public).is_err());
        fs::write(&sig,signature.as_ref()).unwrap();
        #[cfg(feature="d3")]
        {
            let digest:[u8;32]=ring::digest::digest(&SHA256,expected.as_bytes()).as_ref().try_into().unwrap();
            assert!(stage(&root,&root,&public,[0;32]).is_err());
            assert!(stage(&root,&root,&[0;32],digest).is_err());
            let dest=stage(&root,&root,&public,digest).unwrap();
            assert!(stage(&root,&root,&public,digest).is_err());
            assert!(verify_files(&dest,&public).is_ok());
            assert_eq!(fs::read_dir(&dest).unwrap().count(),4);
            for name in [NAMES[0],NAMES[1],"fg-release.tsv","fg-release.sig"]{fs::remove_file(dest.join(name)).unwrap();}
            fs::remove_dir(dest).unwrap();
        }
        let locks=verify_files(&root,&public).unwrap();
        assert!(fs::write(root.join(NAMES[1]),b"busy").is_err());
        drop(locks);
        for name in NAMES{
            fs::write(root.join(name),b"damaged").unwrap();
            assert!(verify_files(&root,&public).is_err());
            fs::write(root.join(name),name.as_bytes()).unwrap();
            assert!(verify_files(&root,&public).is_ok());
        }
        fs::write(&sig,&signature.as_ref()[..63]).unwrap();
        assert!(verify_files(&root,&public).is_err());
        fs::write(&sig,signature.as_ref()).unwrap();
        fs::write(&manifest,format!("{expected}x")).unwrap();
        assert!(verify_files(&root,&public).is_err());
        fs::write(&manifest,&expected).unwrap();
        assert!(verify_files(&root,&public).is_ok());
        for name in [NAMES[0],NAMES[1],"fg-release.tsv","fg-release.sig"]{fs::remove_file(root.join(name)).unwrap();}
        fs::remove_dir(root).unwrap();
    }
    #[test] fn key_format() { assert!(decode_key(&"ab".repeat(32)).is_ok()); assert!(decode_key(&"gg".repeat(32)).is_err()); assert!(decode_key("abc").is_err()); }
    #[test] fn signed_data() {
        let signer=Ed25519KeyPair::from_seed_unchecked(&[7u8;32]).unwrap();
        let key:[u8;32]=signer.public_key().as_ref().try_into().unwrap();
        let sig=signer.sign(b"fixture");
        assert!(authenticate(b"fixture",sig.as_ref(),&key).is_ok());
        assert!(authenticate(b"changed",sig.as_ref(),&key).is_err());
        assert!(authenticate(b"fixture",sig.as_ref(),&[8;32]).is_err());
        assert!(authenticate(b"fixture",&sig.as_ref()[..63],&key).is_err());
    }
}
