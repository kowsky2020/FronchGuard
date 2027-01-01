//! Bounded integrity-report extension. All values are client assertions, not attestation.
use std::io::{self, Read, Write};
pub const VERSION: u32 = 6;
pub const MAX_AGE_SECS: u16 = 90;
pub const ACK_NONE: u8 = 0;
pub const ACK_RECORDED: u8 = 1;
pub const ACK_REJECTED: u8 = 2;
pub const STEAM: u8 = 1;
pub const GOLD: u8 = 2;
pub const UNAVAILABLE: u8 = 0;
pub const OBSERVED: u8 = 1;
pub const SIGNED: u8 = 2;
const LEN: usize = 49;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub sample: u64, pub age_secs: u16, pub profile: u8, pub reference: u8,
    pub manifest: [u8;32], pub counts: [u8;4], // match, different, missing, unreadable
}
pub fn total(profile:u8)->Option<u16>{match profile{STEAM=>Some(13),GOLD=>Some(16),_=>None}}
pub fn valid(r:&Report)->bool {
    let Some(n)=total(r.profile) else{return false;};
    if r.sample==0 || r.age_secs>=MAX_AGE_SECS {return false;}
    match r.reference {
        UNAVAILABLE=>r.manifest==[0;32] && r.counts==[0;4],
        OBSERVED|SIGNED=>r.manifest!=[0;32] && r.counts.iter().map(|&x|u16::from(x)).sum::<u16>()==n,
        _=>false,
    }
}
pub fn hex(bytes:&[u8;32])->String {bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}
pub fn parse_hex(s:&str)->Option<[u8;32]> {
    if s.len()!=64 || !s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None;}
    let mut a=[0;32];for (i,b) in a.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?;}Some(a)
}
#[derive(Debug,PartialEq,Eq)] pub enum Frame { Empty, Report(Report), Invalid }
pub fn write(w:&mut impl Write,r:Option<&Report>)->io::Result<()> {
    let mut b=[0u8;LEN];
    if let Some(r)=r {
        if !valid(r){return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid integrity report"));}
        b[0]=1;b[1..9].copy_from_slice(&r.sample.to_be_bytes());b[9..11].copy_from_slice(&r.age_secs.to_be_bytes());b[11]=r.profile;b[12]=r.reference;b[13..45].copy_from_slice(&r.manifest);b[45..49].copy_from_slice(&r.counts);
    }
    w.write_all(&b)?;w.flush()
}
pub fn read(r:&mut impl Read)->io::Result<Frame>{
    let mut b=[0u8;LEN];r.read_exact(&mut b)?;
    if b==[0;LEN]{return Ok(Frame::Empty);}
    if b[0]!=1{return Ok(Frame::Invalid);}
    let v=Report{sample:u64::from_be_bytes(b[1..9].try_into().unwrap()),age_secs:u16::from_be_bytes(b[9..11].try_into().unwrap()),profile:b[11],reference:b[12],manifest:b[13..45].try_into().unwrap(),counts:b[45..49].try_into().unwrap()};
    Ok(if valid(&v){Frame::Report(v)}else{Frame::Invalid})
}
#[cfg(test)]mod tests{use super::*;
    fn fixture()->Report{Report{sample:1,age_secs:5,profile:STEAM,reference:SIGNED,manifest:[42;32],counts:[13,0,0,0]}}
    #[test]fn roundtrip(){let mut v=vec![];let x=fixture();write(&mut v,Some(&x)).unwrap();assert_eq!(v.len(),LEN);assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Report(x));}
    #[test]fn empty_and_truncated(){let mut v=vec![];write(&mut v,None).unwrap();assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Empty);assert!(read(&mut &v[..48]).is_err());v[48]=1;assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Invalid);}
    #[test]fn invalid_fields(){let mut v=fixture();v.counts[0]=14;assert!(!valid(&v));v=fixture();v.age_secs=90;assert!(!valid(&v));v=fixture();v.sample=0;assert!(!valid(&v));v=fixture();v.profile=GOLD;assert!(!valid(&v));}
    #[test]fn unavailable(){let mut v=fixture();v.reference=UNAVAILABLE;assert!(!valid(&v));v.counts=[0;4];v.manifest=[0;32];assert!(valid(&v));}
    #[test]fn malformed_frame(){let mut v=vec![];write(&mut v,Some(&fixture())).unwrap();v[45]=255;assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Invalid);}
    #[test]fn hash_parser(){assert_eq!(parse_hex(&hex(&[42;32])),Some([42;32]));assert!(parse_hex("x").is_none());assert!(parse_hex(&"é".repeat(32)).is_none());}
}
