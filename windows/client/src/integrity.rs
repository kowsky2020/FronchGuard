//! Local diagnostic profiles. A matching hash is not a cheat verdict or memory attestation.
use ring::{digest::{Context,SHA256}, signature::{UnparsedPublicKey,ED25519}};
use std::{collections::BTreeMap, fs::{self,File,OpenOptions}, io::{self,Read,Write}, os::windows::fs::{MetadataExt,OpenOptionsExt}, path::{Path,PathBuf}};
const MAX: u64 = 256*1024*1024;
const LIMIT: u64 = 64*1024;
const COMMON: &[&str] = &["hl.exe","hw.dll","core.dll","filesystem_stdio.dll","steam_api.dll","cstrike/cl_dlls/client.dll","valve/cl_dlls/GameUI.dll","vgui.dll","vgui2.dll","tier0.dll","SDL2.dll"];
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum Profile { Steam, Gold }
impl Profile {
    pub fn parse(s:&str)->io::Result<Self>{match s {"steam"=>Ok(Self::Steam),"goldclient"=>Ok(Self::Gold),_=>Err(invalid("unknown profile"))}}
    pub fn name(self)->&'static str{match self{Self::Steam=>"steam",Self::Gold=>"goldclient"}}
    pub fn paths(self)->Vec<&'static str>{let mut v=COMMON.to_vec();match self{Self::Steam=>v.extend(["vstdlib.dll","valve/cl_dlls/particleman.dll"]),Self::Gold=>v.extend(["vstdlib_d.dll","tier0_d.dll","libcurl.dll","libdiscord.dll","binkw32.dll"])};v.sort_unstable();v}
}
fn invalid(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn local_drive(p:&Path)->bool {let s=p.to_string_lossy();let s=s.strip_prefix(r"\\?\").unwrap_or(&s);let b=s.as_bytes();b.len()>=3&&b[0].is_ascii_alphabetic()&&b[1]==b':'&&b[2]==b'\\'}
pub fn game_root(exe:&Path,p:Profile)->io::Result<PathBuf>{
    if !exe.is_absolute(){return Err(invalid("absolute hl.exe path required"));}
    let e=exe.canonicalize()?;
    if !local_drive(&e)||!e.is_file()||!e.file_name().is_some_and(|x|x.to_string_lossy().eq_ignore_ascii_case("hl.exe")){return Err(invalid("local hl.exe required"));}
    let steam=e.to_string_lossy().to_ascii_lowercase().ends_with("\\steamapps\\common\\half-life\\hl.exe");
    if steam!=(p==Profile::Steam){return Err(invalid("profile does not match installation path"));}
    Ok(e.parent().ok_or_else(||invalid("no game directory"))?.to_owned())
}
#[derive(Clone,Debug,PartialEq,Eq)] struct Fingerprint{len:u64,hash:String}
fn fingerprint_open(root:&Path,rel:&str,stop:&impl Fn()->bool)->io::Result<(Fingerprint,File)>{
    // rel is exclusively from the compiled profile list, never an arbitrary manifest path.
    let mut p=root.to_owned();
    for part in rel.split('/') {p.push(part);let md=fs::symlink_metadata(&p)?;if md.file_attributes()&0x400!=0{return Err(invalid("reparse point not supported"));}}
    let actual=p.canonicalize()?;
    if !actual.starts_with(root)||!local_drive(&actual){return Err(invalid("path escapes game root"));}
    let mut f=OpenOptions::new().read(true).share_mode(1).open(&actual)?;
    let before=f.metadata()?;if !before.is_file()||before.len()>MAX{return Err(invalid("unsupported file"));}
    let modified=before.modified()?;let mut total=0u64;let mut hash=Context::new(&SHA256);let mut buf=vec![0u8;128*1024];
    loop{if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}let n=f.read(&mut buf)?;if n==0{break;}total+=n as u64;if total>MAX{return Err(invalid("file exceeded limit"));}hash.update(&buf[..n]);}
    let after=f.metadata()?;if total!=before.len()||after.len()!=total||after.modified()?!=modified{return Err(invalid("file changed while reading"));}
    Ok((Fingerprint{len:total,hash:hash.finish().as_ref().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")},f))
}
fn header(p:Profile)->String{format!("FG-INTEGRITY-1\t{}\n",p.name())}
fn parse(p:Profile,bytes:&[u8])->io::Result<BTreeMap<String,Fingerprint>>{
    if bytes.len() as u64>LIMIT{return Err(invalid("manifest too large"));}
    let text=std::str::from_utf8(bytes).map_err(|_|invalid("manifest encoding"))?;
    let expected_header=header(p);let body=text.strip_prefix(expected_header.as_str()).ok_or_else(||invalid("manifest profile/header mismatch"))?;
    if !body.ends_with('\n'){return Err(invalid("manifest incomplete"));}
    let paths=p.paths();let mut map=BTreeMap::new();
    for line in body.lines(){let mut f=line.split('\t');let path=f.next().unwrap_or("");let len=f.next().and_then(|x|x.parse::<u64>().ok()).filter(|x|*x<=MAX).ok_or_else(||invalid("invalid size"))?;let hash=f.next().unwrap_or("");
        if f.next().is_some()||!paths.contains(&path)||hash.len()!=64||!hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(invalid("invalid manifest entry"));}
        if map.insert(path.to_owned(),Fingerprint{len,hash:hash.to_owned()}).is_some(){return Err(invalid("duplicate manifest entry"));}
    }
    if map.len()!=paths.len(){return Err(invalid("missing manifest entries"));}Ok(map)
}
fn bounded(path:&Path,max:u64)->io::Result<Vec<u8>>{let mut v=Vec::new();File::open(path)?.take(max+1).read_to_end(&mut v)?;if v.len() as u64>max{return Err(invalid("input too large"));}Ok(v)}
fn exists(path:&Path)->io::Result<bool>{match fs::symlink_metadata(path){Ok(m) if m.is_file()&&m.file_attributes()&0x400==0=>Ok(true),Ok(_)=>Err(invalid("unsafe reference path")),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}}
// Public key chosen by the operator at build time, never from a profile directory.
const PINNED_KEY: Option<&str> = option_env!("FG_REFERENCE_PUB_HEX");
// LAB10-D1.2: optional build-time lab trust, confined to one reviewed manifest.
// Never use the lab key for Steam, other GoldClient manifests, or release signatures.
const GOLD_LAB_KEY: Option<&str> = option_env!("FG_GOLDCLIENT_LAB_PUB_HEX");
pub(crate) const GOLD_LAB_MANIFEST: &str = "71f3bf703ccc5a9a2d46947d61c3984715afc82510e7a4943d969dac2a6181f5";
fn reference_key<'a>(p:Profile,id:&str,primary:Option<&'a str>,lab:Option<&'a str>)->Option<&'a str>{
    if p==Profile::Gold && id==GOLD_LAB_MANIFEST && lab.is_some() {
        lab
    } else {
        primary
    }
}
fn decode_key(hex: &str)->io::Result<[u8;32]> {
    if hex.len()!=64 || !hex.bytes().all(|b|b.is_ascii_hexdigit()){return Err(invalid("invalid pinned public key"));}
    let mut key=[0u8;32];for (i,b) in key.iter_mut().enumerate(){*b=u8::from_str_radix(&hex[i*2..i*2+2],16).map_err(|_|invalid("invalid key hex"))?;}Ok(key)
}
fn verify_signed(p:Profile,data:&[u8],signature:&[u8],key:&[u8])->io::Result<BTreeMap<String,Fingerprint>> {
    if key.len()!=32||signature.len()!=64||UnparsedPublicKey::new(&ED25519,key).verify(data,signature).is_err(){return Err(invalid("reference signature invalid"));}
    parse(p,data)
}
fn sha256_hex(data:&[u8])->String{ring::digest::digest(&SHA256,data).as_ref().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}
struct Reference{rows:BTreeMap<String,Fingerprint>,kind:&'static str,id:String}
// LAB10-D1.1: bounded local catalog, each complete manifest independently signed.
// A catalog is not a revocation mechanism; distribution and rollback protection are separate.
const MAX_CATALOG: usize = 32;
fn signed_pair(dir:&Path,p:Profile,stem:&str,key:Option<&str>)->io::Result<Option<Reference>> {
    let signed=dir.join(format!("{stem}.reference.tsv"));
    let sig=dir.join(format!("{stem}.reference.sig"));
    let has_signed=exists(&signed)?;let has_sig=exists(&sig)?;
    if !has_signed&&!has_sig{return Ok(None);}
    if !has_signed||!has_sig{return Err(invalid("signed reference incomplete"));}
    let data=bounded(&signed,LIMIT)?;let signature=bounded(&sig,64)?;
    let id=sha256_hex(&data);
    let key=reference_key(p,&id,key,GOLD_LAB_KEY);
    let key=decode_key(key.ok_or_else(||invalid("no pinned public key in this build"))?)?;
    let rows=verify_signed(p,&data,&signature,&key)?;
    Ok(Some(Reference{rows,kind:"SIGNED_REFERENCE_PINNED_KEY",id}))
}
fn references_with_key(dir:&Path,p:Profile,key:Option<&str>)->io::Result<Vec<Reference>> {
    let mut refs=Vec::new();
    if let Some(r)=signed_pair(dir,p,p.name(),key)?{refs.push(r);}
    let catalog=dir.join(format!("{}.catalog",p.name()));
    match fs::symlink_metadata(&catalog) {
        Ok(m) if m.is_dir()&&m.file_attributes()&0x400==0=>{
            let mut ids=std::collections::BTreeSet::new();
            let mut count=0;
            for entry in fs::read_dir(&catalog)?{
                let entry=entry?;
                count+=1;
                if count>MAX_CATALOG*2{return Err(invalid("catalog too large"));}
                let name=entry.file_name();
                let name=name.to_str().ok_or_else(||invalid("invalid catalog name"))?;
                let id=name.strip_suffix(".reference.tsv").or_else(||name.strip_suffix(".reference.sig"))
                    .ok_or_else(||invalid("unexpected catalog entry"))?;
                if id.len()!=64||!id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){
                    return Err(invalid("invalid catalog identifier"));
                }
                ids.insert(id.to_owned());
                if ids.len()>MAX_CATALOG{return Err(invalid("catalog too large"));}
            }
            for id in ids {
                let r=signed_pair(&catalog,p,&id,key)?.ok_or_else(||invalid("catalog entry vanished"))?;
                if r.id!=id{return Err(invalid("catalog manifest identity mismatch"));}
                if !refs.iter().any(|v|v.id==r.id){refs.push(r);}
            }
        },
        Ok(_)=>return Err(invalid("unsafe catalog path")),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e),
    }
    // Never downgrade a broken signed reference to an observed reference.
    if !refs.is_empty(){return Ok(refs);}
    let path=dir.join(format!("{}.observed.tsv",p.name()));
    if !exists(&path)?{return Ok(refs);}
    let data=bounded(&path,LIMIT)?;
    refs.push(Reference{rows:parse(p,&data)?,kind:"OBSERVED_REFERENCE",id:sha256_hex(&data)});
    Ok(refs)
}
fn references(dir:&Path,p:Profile)->io::Result<Vec<Reference>>{
    references_with_key(dir,p,PINNED_KEY)
}
type Snapshot=BTreeMap<&'static str,Result<Fingerprint,&'static str>>;
fn snapshot(root:&Path,p:Profile,stop:&impl Fn()->bool)->io::Result<Snapshot>{
    snapshot_open(root,p,stop).map(|(rows,_)|rows)
}
pub type Pins=BTreeMap<&'static str,File>;
// A4 read-only probe. Never constructs a trusted Reference or authorizes a launch.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn probe_profile(exe:&Path,p:Profile)->io::Result<(Pins,String,bool)>{
    let root=game_root(exe,p)?;
    check_standard_graphics_layout(&root,p)?;
    let (rows,pins)=snapshot_open(&root,p,&||false)?;
    let mut text=header(p);
    for (rel,row) in rows {
        let f=row.map_err(|reason|invalid(&format!("{rel} {reason}")))?;
        text.push_str(&format!("{rel}\t{}\t{}\n",f.len,f.hash));
    }
    let id=sha256_hex(text.as_bytes());
    let known=p==Profile::Gold && id==GOLD_LAB_MANIFEST;
    Ok((pins,id,known))
}
fn snapshot_open(root:&Path,p:Profile,stop:&impl Fn()->bool)->io::Result<(Snapshot,Pins)>{
    let mut pins=Pins::new();
    let mut result=Snapshot::new();
    for rel in p.paths(){
        if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}
        let actual=match fingerprint_open(root,rel,stop){
            Ok((fp,file))=>{
                pins.insert(rel,file);
                Ok(fp)
            },
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>return Err(e),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>Err("MISSING"),
            Err(_)=>Err("UNREADABLE"),
        };
        result.insert(rel,actual);
    }
    if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}
    Ok((result,pins))
}
fn exact_match(r:&Reference,actual:&Snapshot)->bool{
    r.rows.len()==actual.len()&&r.rows.iter().all(|(rel,expected)|
        actual.get(rel.as_str()).and_then(|v|v.as_ref().ok())==Some(expected))
}
fn choose_signed<'a>(refs:&'a [Reference],actual:&Snapshot)->Option<&'a Reference>{
    refs.iter().find(|r|r.kind=="SIGNED_REFERENCE_PINNED_KEY"&&exact_match(r,actual))
}
// RTI02: recover the same signed manifest that check_report selected.
pub fn signed_rows(dir:&Path,p:Profile,report:&fronchguard_protocol::integrity_report::Report)
    ->io::Result<BTreeMap<String,(u64,String)>> {
    use fronchguard_protocol::integrity_report as ir;
    if report.reference!=ir::SIGNED {return Err(invalid("signed report unavailable"));}
    let r=references(dir,p)?.into_iter().find(|r|r.kind=="SIGNED_REFERENCE_PINNED_KEY"&&
        ir::parse_hex(&r.id)==Some(report.manifest)).ok_or_else(||invalid("reference identity changed"))?;
    Ok(r.rows.into_iter().map(|(path,f)|(path,(f.len,f.hash))).collect())
}

// LAB10-D1: standard Steam install policy; no memory inspection or file deletion.
// GoldClient is intentionally outside this policy until its clean layout is verified.
fn check_standard_graphics_layout(root:&Path,p:Profile)->io::Result<()> {
    if p!=Profile::Steam{return Ok(());}
    for entry in fs::read_dir(root)? {
        let entry=entry?;
        if entry.file_name().to_string_lossy().eq_ignore_ascii_case("opengl32.dll") {
            return Err(invalid("unsupported local graphics library; technical error"));
        }
    }
    Ok(())
}

// LAB10-C: fail-closed local disk preflight, not a memory check or cheat verdict.
// Never use an unsigned observation to authorize a local launch.
fn check_preflight_rows(root:&Path,p:Profile,r:&Reference,stop:&impl Fn()->bool)->io::Result<usize>{
    if r.kind!="SIGNED_REFERENCE_PINNED_KEY"{return Err(invalid("signed game reference required"));}
    let actual=snapshot(root,p,stop)?;
    finish_preflight(root,p,std::slice::from_ref(r),&actual,stop)
}
fn finish_preflight(root:&Path,p:Profile,refs:&[Reference],actual:&Snapshot,stop:&impl Fn()->bool)->io::Result<usize>{
    if !refs.iter().any(|r|r.kind=="SIGNED_REFERENCE_PINNED_KEY"){
        return Err(invalid("signed game reference required"));
    }
    let r=choose_signed(refs,actual).ok_or_else(||invalid("no matching signed game version; technical error"))?;
    if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}
    check_standard_graphics_layout(root,p)?;
    Ok(r.rows.len())
}
pub fn preflight(exe:&Path,dir:&Path,p:Profile,stop:&impl Fn()->bool)->io::Result<(File,Pins)>{
    let root=game_root(exe,p)?;
    let refs=references(dir,p)?;
    if !refs.iter().any(|r|r.kind=="SIGNED_REFERENCE_PINNED_KEY"){
        return Err(invalid("signed game reference unavailable"));
    }
    let (actual,mut pins)=snapshot_open(&root,p,stop)?;
    finish_preflight(&root,p,&refs,&actual,stop)?;
    // Transfer the very handle hashed above, only after the signed profile matched.
    Ok((pins.remove("hl.exe").ok_or_else(||invalid("missing verified image handle"))?,pins))
}

pub fn capture(root:&Path,p:Profile,out:&Path)->io::Result<()> {
    let mut text=header(p);for rel in p.paths(){let (f,_)=fingerprint_open(root,rel,&||false)?;text.push_str(&format!("{rel}\t{}\t{}\n",f.len,f.hash));}
    parse(p,text.as_bytes())?;let mut file=OpenOptions::new().write(true).create_new(true).open(out)?;file.write_all(text.as_bytes())?;file.sync_all()?;Ok(())
}
fn classify(expected:&Fingerprint,actual:&Fingerprint)->&'static str{if expected==actual{"MATCH"}else{"DIFFERENT"}}
pub fn check(root:&Path,dir:&Path,p:Profile,out:&mut impl Write,stop:&impl Fn()->bool)->io::Result<()> {
    check_report(root,dir,p,out,stop).map(|_|())
}
pub fn check_report(root:&Path,dir:&Path,p:Profile,out:&mut impl Write,stop:&impl Fn()->bool)->io::Result<Option<fronchguard_protocol::integrity_report::Report>> {
    use fronchguard_protocol::integrity_report as ir;
    let refs=references(dir,p)?;
    if refs.is_empty(){writeln!(out,"# INTEGRITY NO_REFERENCE profile={}",p.name())?;return Ok(None);}
    let snapshot=snapshot(root,p,stop)?;
    // For diagnostics only: if no complete signed match, compare against the first
    // reference (legacy first, then catalog digest order). Never authorizes launch.
    let reference=choose_signed(&refs,&snapshot).unwrap_or(&refs[0]);
    writeln!(out,"# INTEGRITY profile={} reference={} diagnostic_only",p.name(),reference.kind)?;
    let mut counts=BTreeMap::new();for rel in p.paths(){if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}
        let expected=&reference.rows[rel];
        let (status,actual)=match &snapshot[rel]{
            Ok(f)=>(classify(expected,f),Some(f)),
            Err(status)=>(*status,None),
        };
        *counts.entry(status).or_insert(0usize)+=1;
        if let Some(f)=actual{writeln!(out,"INTEGRITY_FILE\t{rel}\t{status}\t{}\t{}\t{}\t{}",expected.len,expected.hash,f.len,f.hash)?;}else{writeln!(out,"INTEGRITY_FILE\t{rel}\t{status}\t{}\t{}\t-\t-",expected.len,expected.hash)?;}
    }
    if stop(){return Err(io::Error::new(io::ErrorKind::Interrupted,"stopped"));}
    writeln!(out,"# INTEGRITY COMPLETE profile={} reference={} {:?}; diagnostic only",p.name(),reference.kind,counts)?;
    // Local detailed log; only the typed aggregate is sent by the session worker.
    writeln!(out,"INTEGRITY_SUMMARY_V1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",p.name(),reference.kind,reference.id,p.paths().len(),counts.get("MATCH").copied().unwrap_or(0),counts.get("DIFFERENT").copied().unwrap_or(0),counts.get("MISSING").copied().unwrap_or(0),counts.get("UNREADABLE").copied().unwrap_or(0))?;out.flush()?;
    let mut summary=ir::Report{sample:0,age_secs:0,profile:if p==Profile::Steam{ir::STEAM}else{ir::GOLD},reference:if reference.kind=="SIGNED_REFERENCE_PINNED_KEY"{ir::SIGNED}else{ir::OBSERVED},manifest:ir::parse_hex(&reference.id).ok_or_else(||invalid("invalid digest"))?,counts:[0;4]};
    for (i,k) in ["MATCH","DIFFERENT","MISSING","UNREADABLE"].iter().enumerate(){summary.counts[i]=counts.get(k).copied().unwrap_or(0) as u8;}
    Ok(Some(summary))
}
#[cfg(test)] mod tests{use super::*;
    fn fixture(p:Profile)->String{let mut s=header(p);for path in p.paths(){s.push_str(&format!("{path}\t1\t{}\n","a".repeat(64)));}s}
    #[test]fn valid(){assert_eq!(parse(Profile::Steam,fixture(Profile::Steam).as_bytes()).unwrap().len(),13);assert_eq!(parse(Profile::Gold,fixture(Profile::Gold).as_bytes()).unwrap().len(),16);}
    #[test]fn cross_profile(){assert!(parse(Profile::Steam,fixture(Profile::Gold).as_bytes()).is_err());}
    #[test]fn missing(){let s=fixture(Profile::Steam);assert!(parse(Profile::Steam,s.split_at(s.rfind("vgui2.dll").unwrap()).0.as_bytes()).is_err());}
    #[test]fn duplicate(){let mut s=fixture(Profile::Steam);s.push_str(&format!("hl.exe\t1\t{}\n","a".repeat(64)));assert!(parse(Profile::Steam,s.as_bytes()).is_err());}
    #[test]fn traversal(){assert!(parse(Profile::Steam,fixture(Profile::Steam).replace("hl.exe","../hl.exe").as_bytes()).is_err());}
    #[test]fn bad_hash(){assert!(parse(Profile::Steam,fixture(Profile::Steam).replace(&"a".repeat(64),"invalid").as_bytes()).is_err());}
    #[test]fn compare(){let a=Fingerprint{len:1,hash:"a".repeat(64)};let b=Fingerprint{len:1,hash:"b".repeat(64)};assert_eq!(classify(&a,&a),"MATCH");assert_eq!(classify(&a,&b),"DIFFERENT");}
    #[test]fn fixture_files(){
        let p=Profile::Steam;
        let root=std::env::temp_dir().join(format!("fg-integrity-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(root.clone());let root=root.canonicalize().unwrap();let dir=root.join("profiles");fs::create_dir(&dir).unwrap();
        for rel in p.paths(){let path=root.join(rel);fs::create_dir_all(path.parent().unwrap()).unwrap();fs::write(path,b"original").unwrap();}
        let obs=dir.join("steam.observed.tsv");capture(&root,p,&obs).unwrap();assert!(capture(&root,p,&obs).is_err());
        let mut out=Vec::new();check(&root,&dir,p,&mut out,&||false).unwrap();assert!(String::from_utf8(out).unwrap().contains("\"MATCH\": 13"));
        fs::write(root.join("hw.dll"),b"modified").unwrap();fs::remove_file(root.join("core.dll")).unwrap();
        let mut out=Vec::new();check(&root,&dir,p,&mut out,&||false).unwrap();let text=String::from_utf8(out).unwrap();assert!(text.contains("hw.dll\tDIFFERENT")&&text.contains("core.dll\tMISSING"));
        fs::write(dir.join("steam.reference.sig"),b"bad").unwrap();assert!(check(&root,&dir,p,&mut Vec::new(),&||false).is_err());
    }
    #[test]
    fn a3_holds_profile_and_releases_on_cancel(){
        struct Temp(PathBuf);
        impl Drop for Temp {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        for profile in [Profile::Gold,Profile::Steam] {
            let path=std::env::temp_dir().join(format!("fg-a2-{}-{}",std::process::id(),profile.name()));
            fs::create_dir(&path).unwrap();
            let _temp=Temp(path.clone());
            let root=path.canonicalize().unwrap();
            let exe=root.join("hl.exe");
            let library=root.join("hw.dll");
            fs::write(&exe,b"inert fixture").unwrap();
            fs::write(&library,b"library fixture").unwrap();
            for rel in profile.paths(){
                let file=root.join(rel);
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                if !file.exists(){fs::write(file,b"fixture").unwrap();}
            }
            let (rows,image)=snapshot_open(&root,profile,&||false).unwrap();
            assert_eq!(rows["hl.exe"].as_ref().unwrap().hash,sha256_hex(b"inert fixture"));
            assert_eq!(image.len(),profile.paths().len());
            for rel in profile.paths(){
                assert!(OpenOptions::new().write(true).open(root.join(rel)).is_err());
                assert!(fs::File::open(root.join(rel)).is_ok());
            }
            assert_eq!(fs::read(&exe).unwrap(),b"inert fixture");
            assert!(OpenOptions::new().write(true).open(&exe).is_err());
            assert!(fs::rename(&exe,root.join("moved")).is_err());
            assert!(fs::rename(&library,root.join("moved-dll")).is_err());
            drop(image);
            assert!(OpenOptions::new().write(true).open(&library).is_ok());
            assert!(OpenOptions::new().write(true).open(&exe).is_ok());
            let cancelled=||OpenOptions::new().write(true).open(&library).is_err();
            assert_eq!(snapshot_open(&root,profile,&cancelled).unwrap_err().kind(),io::ErrorKind::Interrupted);
            assert!(OpenOptions::new().write(true).open(&library).is_ok());
            assert!(OpenOptions::new().write(true).open(&exe).is_ok());
        }
    }
    #[test]fn lab10c_preflight_disk_only(){
        use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
        let p=Profile::Steam;
        let root=std::env::temp_dir().join(format!("fg-preflight-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(root.clone());let root=root.canonicalize().unwrap();
        for rel in p.paths(){let path=root.join(rel);fs::create_dir_all(path.parent().unwrap()).unwrap();fs::write(path,b"original").unwrap();}
        let manifest=root.join("fixture.tsv");capture(&root,p,&manifest).unwrap();let data=fs::read(manifest).unwrap();
        let key=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let pair=Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let sig=pair.sign(&data);let rows=verify_signed(p,&data,sig.as_ref(),pair.public_key().as_ref()).unwrap();
        let mut r=Reference{rows,kind:"SIGNED_REFERENCE_PINNED_KEY",id:sha256_hex(&data)};
        assert_eq!(check_preflight_rows(&root,p,&r,&||false).unwrap(),13);
        // Harmless fixture: bytes are never loaded as a library.
        let extra=root.join("OpenGL32.DLL");
        fs::write(&extra,b"synthetic fixture").unwrap();
        assert!(check_preflight_rows(&root,p,&r,&||false).is_err());
        assert!(check_standard_graphics_layout(&root,Profile::Gold).is_ok());
        fs::remove_file(&extra).unwrap();
        assert_eq!(check_preflight_rows(&root,p,&r,&||false).unwrap(),13);
        assert_eq!(check_preflight_rows(&root,p,&r,&||true).unwrap_err().kind(),io::ErrorKind::Interrupted);
        r.kind="OBSERVED_REFERENCE";assert!(check_preflight_rows(&root,p,&r,&||false).is_err());r.kind="SIGNED_REFERENCE_PINNED_KEY";
        fs::write(root.join("hw.dll"),b"modified").unwrap();assert!(check_preflight_rows(&root,p,&r,&||false).is_err());
        fs::write(root.join("hw.dll"),b"original").unwrap();fs::remove_file(root.join("core.dll")).unwrap();assert!(check_preflight_rows(&root,p,&r,&||false).is_err());
    }
    #[test]fn lab10d12_key_scope(){
        let primary=Some("primary");
        let lab=Some("lab");
        assert_eq!(reference_key(Profile::Gold,GOLD_LAB_MANIFEST,primary,lab),lab);
        assert_eq!(reference_key(Profile::Steam,GOLD_LAB_MANIFEST,primary,lab),primary);
        assert_eq!(reference_key(Profile::Gold,&"0".repeat(64),primary,lab),primary);
        assert_eq!(reference_key(Profile::Gold,GOLD_LAB_MANIFEST,primary,None),primary);
        assert_eq!(reference_key(Profile::Gold,&"0".repeat(64),None,lab),None);
        assert_eq!(reference_key(Profile::Steam,GOLD_LAB_MANIFEST,None,lab),None);
    }
    #[test]fn lab10d11_catalog(){
        use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
        let p=Profile::Gold;
        let root=std::env::temp_dir().join(format!("fg-catalog-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(root.clone());
        let catalog=root.join("goldclient.catalog");fs::create_dir(&catalog).unwrap();
        let doc=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair=Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let key:String=pair.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
        let a=fixture(p);
        let b=a.replace(&"a".repeat(64),&"b".repeat(64));
        let id=sha256_hex(b.as_bytes());
        fs::write(root.join("goldclient.reference.tsv"),a.as_bytes()).unwrap();
        fs::write(root.join("goldclient.reference.sig"),pair.sign(a.as_bytes()).as_ref()).unwrap();
        fs::write(catalog.join(format!("{id}.reference.tsv")),b.as_bytes()).unwrap();
        fs::write(catalog.join(format!("{id}.reference.sig")),pair.sign(b.as_bytes()).as_ref()).unwrap();
        let refs=references_with_key(&root,p,Some(&key)).unwrap();assert_eq!(refs.len(),2);
        let mut actual=Snapshot::new();
        for rel in p.paths(){actual.insert(rel,Ok(refs[0].rows[rel].clone()));}
        assert_eq!(choose_signed(&refs,&actual).unwrap().id,refs[0].id);
        for rel in p.paths(){actual.insert(rel,Ok(refs[1].rows[rel].clone()));}
        assert_eq!(choose_signed(&refs,&actual).unwrap().id,id);
        assert_eq!(finish_preflight(&root,p,&refs,&actual,&||false).unwrap(),16);
        actual.insert("hl.exe",Ok(refs[0].rows["hl.exe"].clone()));
        assert!(choose_signed(&refs,&actual).is_none());
        assert!(finish_preflight(&root,p,&refs,&actual,&||false).is_err());
        actual.insert("hl.exe",Err("MISSING"));assert!(choose_signed(&refs,&actual).is_none());
        fs::remove_file(catalog.join(format!("{id}.reference.sig"))).unwrap();
        assert!(references_with_key(&root,p,Some(&key)).is_err());
        fs::write(catalog.join(format!("{id}.reference.sig")),[0u8;64]).unwrap();
        assert!(references_with_key(&root,p,Some(&key)).is_err());
        fs::write(catalog.join(format!("{id}.reference.sig")),pair.sign(b.as_bytes()).as_ref()).unwrap();
        assert!(references_with_key(&root,p,Some(&"00".repeat(32))).is_err());
        assert!(references_with_key(&root,p,None).is_err());
        fs::remove_file(root.join("goldclient.reference.tsv")).unwrap();
        fs::remove_file(root.join("goldclient.reference.sig")).unwrap();
        assert_eq!(references_with_key(&root,p,Some(&key)).unwrap().len(),1);
        fs::remove_file(catalog.join(format!("{id}.reference.tsv"))).unwrap();
        fs::remove_file(catalog.join(format!("{id}.reference.sig"))).unwrap();
        fs::write(root.join("goldclient.observed.tsv"),a.as_bytes()).unwrap();
        let observed=references_with_key(&root,p,None).unwrap();
        assert_eq!(observed[0].kind,"OBSERVED_REFERENCE");
        assert!(choose_signed(&observed,&actual).is_none());
    }
    #[test]fn signature_roundtrip(){use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};let rng=SystemRandom::new();let doc=Ed25519KeyPair::generate_pkcs8(&rng).unwrap();let pair=Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();let data=fixture(Profile::Steam);let sig=pair.sign(data.as_bytes());let pk=UnparsedPublicKey::new(&ED25519,pair.public_key().as_ref());assert!(pk.verify(data.as_bytes(),sig.as_ref()).is_ok());assert!(pk.verify(b"modified",sig.as_ref()).is_err());}
    #[test]fn pinned_key_decoding(){assert_eq!(decode_key(&"ab".repeat(32)).unwrap(),[0xab;32]);assert!(decode_key("bad").is_err());assert!(decode_key(&"zz".repeat(32)).is_err());}
    #[test]fn signed_reference_rejections(){use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
        let rng=SystemRandom::new();let doc=Ed25519KeyPair::generate_pkcs8(&rng).unwrap();let pair=Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();let data=fixture(Profile::Steam);let sig=pair.sign(data.as_bytes());let key=pair.public_key().as_ref();
        assert!(verify_signed(Profile::Steam,data.as_bytes(),sig.as_ref(),key).is_ok());
        assert!(verify_signed(Profile::Gold,data.as_bytes(),sig.as_ref(),key).is_err());
        assert!(verify_signed(Profile::Steam,b"modified",sig.as_ref(),key).is_err());
        assert!(verify_signed(Profile::Steam,data.as_bytes(),sig.as_ref(),&[0;32]).is_err());
        assert!(verify_signed(Profile::Steam,data.as_bytes(),&sig.as_ref()[..63],key).is_err());
        let mut altered=data.clone();altered.push('x');let valid_sig=pair.sign(altered.as_bytes());assert!(verify_signed(Profile::Steam,altered.as_bytes(),valid_sig.as_ref(),key).is_err());
    }
}

#[cfg(all(test,feature="d3"))]
#[test]
#[ignore="requires explicit public signed references for both clients"]
fn d3_registry(){
    let root=std::path::PathBuf::from(std::env::var_os("FG_A10_INSTALLED").unwrap()).join("integrity");
    let mut registry=String::new();
    for p in [Profile::Steam,Profile::Gold]{
        let reference=signed_pair(&root,p,p.name(),PINNED_KEY).unwrap().unwrap();
        assert_eq!(reference.rows.len(),p.paths().len());
        registry+=&format!("{} {}\n",p.name(),reference.id);
    }
    let out=std::path::PathBuf::from(std::env::var_os("FG_A10_CANDIDATE").unwrap());
    let mut file=std::fs::OpenOptions::new().create_new(true).write(true).open(out.join("approved-integrity.tsv")).unwrap();
    std::io::Write::write_all(&mut file,registry.as_bytes()).unwrap();
    file.sync_all().unwrap();
    println!("D3 verified signed Steam and GoldClient profiles");
}
