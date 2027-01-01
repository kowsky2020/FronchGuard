//! Resource inventory, deliberately independent of authorization and the v6 wire format.
use ring::{digest::{Context,SHA256},signature::{UnparsedPublicKey,ED25519}};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{self,Read,Write},os::windows::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{Duration,Instant},thread};
const ROOTS:&[&str]=&["cstrike","valve","cstrike_hd","valve_hd","cstrike_addon","valve_addon","cstrike_downloads","valve_downloads"];
const TREES:&[&str]=&["models","sprites","sound","maps"];
const MAX_FILES:usize=20_000;
const MAX_NODES:usize=100_000;
const MAX_MANIFEST:u64=4*1024*1024;
const MAX_FILE:u64=256*1024*1024;
const MAX_BYTES:u64=4*1024*1024*1024;
const RATE:u64=32*1024*1024;
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn hex(data:&[u8])->String{data.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join("")}
fn digest(data:&[u8])->String{hex(ring::digest::digest(&SHA256,data).as_ref())}
fn profile_ok(p:&str)->bool{matches!(p,"steam"|"goldclient")}
fn component(s:&str)->bool{!s.is_empty()&&s!="."&&s!=".."&&!s.ends_with('.')&&!s.ends_with(' ')&&s.bytes().all(|x| (32..127).contains(&x)&&!b"\\/:*?\"<>|".contains(&x))}
fn extension(s:&str)->&str{s.rsplit_once('.').map_or("",|(_,e)|e)}
fn relevant(tree:&str,name:&str)->bool{match tree{"models"=>extension(name)=="mdl","sprites"=>extension(name)=="spr","sound"=>matches!(extension(name),"wav"|"mp3"),"maps"=>matches!(extension(name),"bsp"|"wad"),""=>extension(name)=="wad",_=>false}}
fn path_ok(s:&str)->bool{
    if s.len()>512||s!=s.to_ascii_lowercase(){return false;}
    let parts:Vec<_>=s.split('/').collect();
    if parts.len()<2||parts.len()>18||!ROOTS.contains(&parts[0])||!parts.iter().all(|x|component(x)){return false;}
    if parts.len()==2{return relevant("",parts[1]);}
    TREES.contains(&parts[1])&&relevant(parts[1],parts[parts.len()-1])
}
#[derive(Clone,Debug,PartialEq,Eq)]struct Row{size:u64,hash:String}
type Rows=BTreeMap<String,Row>;
fn parse(profile:&str,data:&[u8])->io::Result<Rows>{
    if !profile_ok(profile)||data.len() as u64>MAX_MANIFEST||!data.ends_with(b"\n")||!data.is_ascii()||data.contains(&b'\r'){return Err(bad("invalid manifest encoding or size"));}
    let text=std::str::from_utf8(data).map_err(|_|bad("manifest encoding"))?;
    let header=format!("FG-RESOURCES-1\t{profile}\n");let body=text.strip_prefix(header.as_str()).ok_or_else(||bad("profile/header mismatch"))?;
    let mut rows=Rows::new();let mut previous="";
    for line in body.lines(){let mut f=line.split('\t');let p=f.next().unwrap_or("");let raw=f.next().unwrap_or("");let size=raw.parse::<u64>().map_err(|_|bad("size"))?;let h=f.next().unwrap_or("");
        if !path_ok(p)||p<=previous||raw!=size.to_string()||size>MAX_FILE||h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||f.next().is_some(){return Err(bad("invalid or unordered resource entry"));}
        rows.insert(p.to_owned(),Row{size,hash:h.to_owned()});previous=p;
        if rows.len()>MAX_FILES{return Err(bad("too many resource entries"));}
    }
    if rows.is_empty(){return Err(bad("empty manifest"));}Ok(rows)
}
struct Budget<'a> { start:Instant,bytes:u64,nodes:usize,rate:u64,stop:Option<&'a dyn Fn()->bool> }
impl<'a> Budget<'a>{
    fn new(rate:u64)->Self{Self{start:Instant::now(),bytes:0,nodes:0,rate,stop:None}}
    fn time(&self)->io::Result<()>{if self.stop.is_some_and(|f|f()){return Err(io::Error::new(io::ErrorKind::Interrupted,"resource scan cancelled"));}if self.start.elapsed()>Duration::from_secs(240){Err(bad("scan time limit"))}else{Ok(())}}
    fn node(&mut self)->io::Result<()>{self.time()?;self.nodes+=1;if self.nodes>MAX_NODES{return Err(bad("inventory node limit"));}Ok(())}
    fn charge(&mut self,n:usize)->io::Result<()>{self.bytes+=n as u64;if self.bytes>MAX_BYTES{return Err(bad("scan byte limit"));}if self.rate>0{let target=Duration::from_secs_f64(self.bytes as f64/self.rate as f64);while target>self.start.elapsed(){thread::sleep((target-self.start.elapsed().min(target)).min(Duration::from_millis(25)));self.time()?;}}self.time()}
}
fn safe_meta(p:&Path)->io::Result<fs::Metadata>{let m=fs::symlink_metadata(p)?;if m.file_attributes()&0x400!=0{return Err(bad("reparse point in resource scope"));}Ok(m)}
fn optional_dir(p:&Path)->io::Result<bool>{match safe_meta(p){Ok(m) if m.is_dir()=>Ok(true),Ok(_)=>Err(bad("resource scope is not a directory")),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}}
fn add(out:&mut BTreeMap<String,PathBuf>,rel:String,path:PathBuf)->io::Result<()>{if !path_ok(&rel)||out.len()>=MAX_FILES||out.insert(rel,path).is_some(){return Err(bad("invalid, duplicate or excessive resource path"));}Ok(())}
fn walk(dir:&Path,prefix:&str,tree:&str,depth:usize,b:&mut Budget<'_>,out:&mut BTreeMap<String,PathBuf>)->io::Result<()>{
    if depth>15{return Err(bad("resource depth limit"));}
    for entry in fs::read_dir(dir)?{b.node()?;let e=entry?;let path=e.path();let name=e.file_name().into_string().map_err(|_|bad("resource name encoding"))?.to_ascii_lowercase();
        let m=safe_meta(&path)?;let rel=format!("{prefix}/{name}");
        if m.is_dir(){if !component(&name){return Err(bad("unsupported resource directory"));}walk(&path,&rel,tree,depth+1,b,out)?;}
        else if relevant(tree,&name){if !m.is_file(){return Err(bad("resource is not regular file"));}add(out,rel,path)?;}
    }Ok(())
}
fn inventory(root:&Path,b:&mut Budget<'_>)->io::Result<BTreeMap<String,PathBuf>>{
    let mut out=BTreeMap::new();
    for r in ROOTS{let dir=root.join(r);if !optional_dir(&dir)?{if *r=="cstrike"||*r=="valve"{return Err(bad("required game directory missing"));}continue;}
        for e in fs::read_dir(&dir)?{b.node()?;let e=e?;let name=e.file_name().into_string().map_err(|_|bad("resource name encoding"))?.to_ascii_lowercase();if relevant("",&name){if !safe_meta(&e.path())?.is_file(){return Err(bad("WAD is not a file"));}add(&mut out,format!("{r}/{name}"),e.path())?;}}
        for tree in TREES{let sub=dir.join(tree);if optional_dir(&sub)?{walk(&sub,&format!("{r}/{tree}"),tree,0,b,&mut out)?;}}
    }Ok(out)
}
fn fingerprint(root:&Path,p:&Path,b:&mut Budget<'_>)->io::Result<Row>{
    let rel=p.strip_prefix(root).map_err(|_|bad("resource outside root"))?;let mut walk=root.to_owned();for c in rel.components(){walk.push(c);safe_meta(&walk)?;}
    let actual=p.canonicalize()?;if !actual.starts_with(root){return Err(bad("resource outside root"));}
    let mut f=OpenOptions::new().read(true).share_mode(7).open(actual)?;let m=f.metadata()?;if !m.is_file()||m.len()>MAX_FILE{return Err(bad("resource size/type"));}
    let modified=m.modified()?;let mut ctx=Context::new(&SHA256);let mut total=0;let mut buf=vec![0;128*1024];
    loop{b.time()?;let n=f.read(&mut buf)?;if n==0{break;}total+=n as u64;if total>MAX_FILE{return Err(bad("resource size limit"));}b.charge(n)?;ctx.update(&buf[..n]);}
    let after=f.metadata()?;if total!=m.len()||after.len()!=total||after.modified()?!=modified{return Err(bad("resource changed during read"));}Ok(Row{size:total,hash:hex(ctx.finish().as_ref())})
}
fn bounded(p:&Path,max:u64)->io::Result<Vec<u8>>{if !safe_meta(p)?.is_file(){return Err(bad("reference is not a file"));}let mut data=Vec::new();File::open(p)?.take(max+1).read_to_end(&mut data)?;if data.len() as u64>max{return Err(bad("reference size"));}Ok(data)}
fn exists(p:&Path)->io::Result<bool>{match safe_meta(p){Ok(m) if m.is_file()=>Ok(true),Ok(_)=>Err(bad("invalid reference path")),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}}
fn key(s:&str)->io::Result<[u8;32]>{if s.len()!=64||!s.bytes().all(|b|b.is_ascii_hexdigit()){return Err(bad("invalid pinned key"));}let mut k=[0;32];for (i,x) in k.iter_mut().enumerate(){*x=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|bad("key hex"))?;}Ok(k)}
fn verify(profile:&str,data:&[u8],sig:&[u8],k:&[u8])->io::Result<Rows>{if k.len()!=32||sig.len()!=64||UnparsedPublicKey::new(&ED25519,k).verify(data,sig).is_err(){return Err(bad("resource signature invalid"));}parse(profile,data)}
fn ref_rows(profile:&str,dir:&Path)->io::Result<(Rows,&'static str,String)>{
    let m=dir.join(format!("{profile}.resources.reference.tsv"));let s=dir.join(format!("{profile}.resources.reference.sig"));let hm=exists(&m)?;let hs=exists(&s)?;
    if hm||hs{if !hm||!hs{return Err(bad("incomplete signed resource reference"));}let data=bounded(&m,MAX_MANIFEST)?;let sig=bounded(&s,64)?;let k=key(option_env!("FG_REFERENCE_PUB_HEX").ok_or_else(||bad("no pinned key"))?)?;return Ok((verify(profile,&data,&sig,&k)?,"SIGNED_REFERENCE_PINNED_KEY",digest(&data)));}
    let data=bounded(&dir.join(format!("{profile}.resources.observed.tsv")),MAX_MANIFEST)?;Ok((parse(profile,&data)?,"OBSERVED_REFERENCE",digest(&data)))
}
pub fn capture(root:&Path,profile:&str,out:&Path)->io::Result<()>{let mut b=Budget::new(RATE);let inventory=inventory(root,&mut b)?;let mut text=format!("FG-RESOURCES-1\t{profile}\n");for (rel,path) in inventory{let row=fingerprint(root,&path,&mut b)?;text.push_str(&format!("{rel}\t{}\t{}\n",row.size,row.hash));if text.len() as u64>MAX_MANIFEST{return Err(bad("manifest limit"));}}let rows=parse(profile,text.as_bytes())?;let mut file=OpenOptions::new().write(true).create_new(true).open(out)?;file.write_all(text.as_bytes())?;file.sync_all()?;println!("RESOURCE_CAPTURE_OBSERVED files={} bytes={} elapsed_ms={} sha256={}",rows.len(),b.bytes,b.start.elapsed().as_millis(),digest(text.as_bytes()));Ok(())}
pub fn check(root:&Path,profile:&str,dir:&Path,out:&mut impl Write)->io::Result<()>{check_inner(root,profile,dir,out,None,false).map(|_|())}
#[derive(Debug)]pub struct Summary{pub manifest:String,pub counts:[u32;6],pub bytes:u64,pub elapsed_ms:u64}
pub fn check_observed(root:&Path,profile:&str,dir:&Path,stop:&dyn Fn()->bool)->io::Result<Summary>{check_inner(root,profile,dir,&mut io::sink(),Some(stop),true)}
fn check_inner(root:&Path,profile:&str,dir:&Path,out:&mut impl Write,stop:Option<&dyn Fn()->bool>,observed_only:bool)->io::Result<Summary>{
    let mut b=Budget::new(RATE);b.stop=stop;b.time()?;
    let (rows,kind,id)=ref_rows(profile,dir)?;if observed_only&&kind!="OBSERVED_REFERENCE"{return Err(bad("LAB resource reference must remain observed"));}b.time()?;let inventory=inventory(root,&mut b)?;let mut counts=[0usize;5];
    for (rel,expected) in &rows{b.time()?;let status=match inventory.get(rel){None=>2,Some(p)=>match fingerprint(root,p,&mut b){Ok(f) if f==*expected=>0,Ok(_)=>1,Err(_)=>{b.time()?;if b.bytes>MAX_BYTES{return Err(bad("scan byte limit"));}3}}};counts[status]+=1;writeln!(out,"RESOURCE_FILE\t{rel}\t{}",["MATCH","DIFFERENT","MISSING","UNREADABLE"][status])?;}
    for rel in inventory.keys(){b.time()?;if !rows.contains_key(rel){counts[4]+=1;writeln!(out,"RESOURCE_FILE\t{rel}\tADDITIONAL")?;}}
    b.time()?;let elapsed_ms=b.start.elapsed().as_millis() as u64;writeln!(out,"RESOURCE_SUMMARY_V1\t{profile}\t{kind}\t{id}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",rows.len(),counts[0],counts[1],counts[2],counts[3],counts[4],b.bytes,elapsed_ms)?;Ok(Summary{manifest:id,counts:[rows.len() as u32,counts[0] as u32,counts[1] as u32,counts[2] as u32,counts[3] as u32,counts[4] as u32],bytes:b.bytes,elapsed_ms})
}
#[cfg(test)]mod tests{use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
fn row(p:&str)->String{format!("{p}\t1\t{}\n","a".repeat(64))}
fn manifest(p:&str,body:&str)->Vec<u8>{format!("FG-RESOURCES-1\t{p}\n{body}").into_bytes()}
#[test]fn paths(){for p in ["cstrike/models/player/a/a.mdl","valve/sound/a.wav","cstrike/maps/de_dust2.bsp","valve/halflife.wad","cstrike_downloads/sound/x.mp3"]{assert!(path_ok(p),"{p}");}for p in ["cstrike/../x.mdl","cstrike/models/../a.mdl","cstrike/models/A.mdl","cstrike/config.cfg","cstrike/models/a.dll","x/models/a.mdl","cstrike/models/a:stream.mdl"]{assert!(!path_ok(p),"{p}");}}
#[test]fn manifests(){let r=row("cstrike/models/a.mdl");assert_eq!(parse("steam",&manifest("steam",&r)).unwrap().len(),1);assert!(parse("goldclient",&manifest("steam",&r)).is_err());assert!(parse("steam",&manifest("steam",&format!("{r}{r}"))).is_err());assert!(parse("steam",&manifest("steam",&format!("{}{r}",row("valve/sound/b.wav")))).is_err());assert!(parse("steam",&manifest("steam","")).is_err());}
#[test]fn signature(){let pair=Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();let mut d=manifest("steam",&row("cstrike/models/a.mdl"));let sig=pair.sign(&d);assert!(verify("steam",&d,sig.as_ref(),pair.public_key().as_ref()).is_ok());d[0]^=1;assert!(verify("steam",&d,sig.as_ref(),pair.public_key().as_ref()).is_err());}
#[test]fn fixture(){
 let root=std::env::temp_dir().join(format!("fg-resource-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
 fs::create_dir_all(root.join("cstrike/models")).unwrap();fs::create_dir_all(root.join("valve/sound")).unwrap();
 fs::write(root.join("cstrike/models/a.mdl"),b"a").unwrap();fs::write(root.join("cstrike/models/b.mdl"),b"b").unwrap();fs::write(root.join("valve/sound/c.wav"),b"c").unwrap();fs::write(root.join("cstrike/models/ignored.cfg"),b"x").unwrap();
 let root=root.canonicalize().unwrap();let observed=root.join("steam.resources.observed.tsv");capture(&root,"steam",&observed).unwrap();
 fs::write(root.join("cstrike/models/a.mdl"),b"changed").unwrap();fs::remove_file(root.join("cstrike/models/b.mdl")).unwrap();fs::write(root.join("cstrike/models/new.mdl"),b"new").unwrap();
 let mut out=Vec::new();check(&root,"steam",&root,&mut out).unwrap();let report=String::from_utf8(out).unwrap();
 for expected in ["cstrike/models/a.mdl\tDIFFERENT","cstrike/models/b.mdl\tMISSING","cstrike/models/new.mdl\tADDITIONAL","valve/sound/c.wav\tMATCH"]{assert!(report.contains(expected),"{expected}");}
 assert!(!report.contains("ignored.cfg"));
 assert!(check_observed(&root,"steam",&root,&||true).is_err());
 let s=check_observed(&root,"steam",&root,&||false).unwrap();assert_eq!(s.counts,[3,1,1,1,0,1]);
 fs::write(root.join("steam.resources.reference.sig"),[0u8;64]).unwrap();assert!(check(&root,"steam",&root,&mut Vec::new()).is_err());fs::remove_dir_all(root).unwrap();
}
}
