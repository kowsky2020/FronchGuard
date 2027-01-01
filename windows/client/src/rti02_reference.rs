//! Offline verification of one approved disk catalogue. No game or process access.
use ring::{digest::{digest,SHA256},signature::{UnparsedPublicKey,ED25519}};
use std::{fs::File,io::{self,Read},path::Path};
const PIN: &str = "a6f0aa1b8b4f9edf0b8eb6321e0604031d18751dd5ec5dfa2fbe7fe981bc77d7";
const CATALOG: &str = "14491c1b61172824108f54481e09277ba3bae766b70d504fe2f23f8d3251cef2";
const PREFIX: &[u8] = &[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
fn sha(data:&[u8])->String {digest(&SHA256,data).as_ref().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}
fn read(path:&Path,max:usize)->io::Result<Vec<u8>> {let mut v=Vec::new();File::open(path)?.take((max+1) as u64).read_to_end(&mut v)?;if v.len()>max {return Err(io::Error::other("file too large"));} Ok(v)}
fn sextet(b:u8)->Result<u8,&'static str>{match b{b'A'..=b'Z'=>Ok(b-b'A'),b'a'..=b'z'=>Ok(b-b'a'+26),b'0'..=b'9'=>Ok(b-b'0'+52),b'+'=>Ok(62),b'/'=>Ok(63),_=>Err("invalid public key base64")}}
fn key_from_pem(pem:&[u8])->Result<[u8;32],&'static str>{
    let s=std::str::from_utf8(pem).map_err(|_|"invalid PEM")?;
    let mut lines=s.lines();
    if lines.next()!=Some("-----BEGIN PUBLIC KEY-----"){return Err("invalid PEM header");}
    let b=lines.next().ok_or("missing public key")?.as_bytes();
    if lines.next()!=Some("-----END PUBLIC KEY-----") || lines.next().is_some() || b.len()!=60 || b[59]!=b'=' {return Err("invalid PEM extent");}
    let mut der=Vec::with_capacity(44);
    for q in b[..56].chunks_exact(4){let (a,b,c,d)=(sextet(q[0])?,sextet(q[1])?,sextet(q[2])?,sextet(q[3])?);der.extend([(a<<2)|(b>>4),(b<<4)|(c>>2),(c<<6)|d]);}
    let (a,b,c)=(sextet(b[56])?,sextet(b[57])?,sextet(b[58])?);
    if c&3!=0{return Err("noncanonical base64");} der.extend([(a<<2)|(b>>4),(b<<4)|(c>>2)]);
    if der.len()!=44 || !der.starts_with(PREFIX){return Err("not Ed25519 SPKI");}
    der[12..].try_into().map_err(|_|"invalid key extent")
}
fn verify(pem:&[u8],data:&[u8],sig:&[u8],pin:&str,expected:&str)->Result<(),&'static str>{
    if sha(pem)!=pin{return Err("PUBLIC_KEY_PIN_MISMATCH");}
    let key=key_from_pem(pem)?;
    if sig.len()!=64 || UnparsedPublicKey::new(&ED25519,key).verify(data,sig).is_err(){return Err("SIGNATURE_INVALID");}
    if sha(data)!=expected{return Err("CATALOG_NOT_APPROVED_FOR_THIS_LAB");}
    Ok(())
}
pub fn verify_dir(root: &Path) -> io::Result<()> {
    let pem = read(&root.join("rti-reference.pub"), 1024)?;
    let data = read(&root.join("candidate-steam-verified.json"), 65536)?;
    let sig = read(&root.join("candidate-steam-verified.sig"), 64)?;
    verify(&pem, &data, &sig, PIN, CATALOG).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
#[cfg(test)] mod tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
 fn pem(key:&[u8])->Vec<u8>{let mut der=PREFIX.to_vec();der.extend(key);let abc=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";let mut b=Vec::new();for q in der.chunks(3){let a=q[0];let c=*q.get(1).unwrap_or(&0);let d=*q.get(2).unwrap_or(&0);b.extend([abc[(a>>2) as usize],abc[((a&3)<<4|c>>4) as usize],if q.len()>1{abc[((c&15)<<2|d>>6) as usize]}else{b'='},if q.len()>2{abc[(d&63) as usize]}else{b'='}]);}format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",String::from_utf8(b).unwrap()).into_bytes()}
 fn fixture()->(Ed25519KeyPair,Vec<u8>){let k=Ed25519KeyPair::from_seed_unchecked(&[51;32]).unwrap();let p=pem(k.public_key().as_ref());(k,p)}
 #[test]fn accepts(){let(k,p)=fixture();let d=b"fixture";assert_eq!(verify(&p,d,k.sign(d).as_ref(),&sha(&p),&sha(d)),Ok(()));}
 #[test]fn wrong_pin(){let(k,p)=fixture();let d=b"fixture";assert_eq!(verify(&p,d,k.sign(d).as_ref(),"wrong",&sha(d)),Err("PUBLIC_KEY_PIN_MISMATCH"));}
 #[test]fn altered(){let(k,p)=fixture();let d=b"fixture";assert_eq!(verify(&p,b"altered",k.sign(d).as_ref(),&sha(&p),&sha(d)),Err("SIGNATURE_INVALID"));}
 #[test]fn different_signed_catalog(){let(k,p)=fixture();let d=b"other";assert_eq!(verify(&p,d,k.sign(d).as_ref(),&sha(&p),&sha(b"fixture")),Err("CATALOG_NOT_APPROVED_FOR_THIS_LAB"));}
 #[test]fn short_signature(){let(k,p)=fixture();let d=b"fixture";assert_eq!(verify(&p,d,&k.sign(d).as_ref()[..63],&sha(&p),&sha(d)),Err("SIGNATURE_INVALID"));}
 #[test]fn bad_pem(){assert!(key_from_pem(b"not pem").is_err());}
}
