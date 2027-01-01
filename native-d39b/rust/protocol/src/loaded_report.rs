//! v8: fixed-width, historical loader metadata/disk assertion. No authorization semantics.
use std::io::{self, Read, Write};
use crate::integrity_report as ir;
pub const VERSION:u32=8;
pub const LEN:usize=50;
pub const OBSERVED:u8=1;
pub const UNAVAILABLE:u8=2;
pub const ACK_NONE:u8=0;
pub const ACK_RECORDED:u8=1;
pub const ACK_REJECTED:u8=2;
// expected, observed, matched, different, incomplete, absent, unexpected core path.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Report {pub stage:u8,pub profile:u8,pub age_secs:u16,pub manifest:[u8;32],pub counts:[u16;7]}
impl Report {
    pub fn unavailable(profile:u8)->Self{Self{stage:UNAVAILABLE,profile,age_secs:0,manifest:[0;32],counts:[0;7]}}
    pub fn valid(&self)->bool{
        let Some(n)=ir::total(self.profile) else{return false;};
        if self.age_secs>=ir::MAX_AGE_SECS{return false;}
        let [expected,observed,matched,different,incomplete,absent,unexpected]=self.counts.map(u32::from);
        match self.stage {
            UNAVAILABLE=>self.manifest==[0;32]&&self.counts==[0;7],
            OBSERVED=>self.manifest!=[0;32]&&expected==u32::from(n)&&observed+absent==expected&&matched+different+incomplete==observed&&unexpected<=4096,
            _=>false,
        }
    }
    // No claim about mapped bytes; an absent DLL may be normal for a specific game state.
    pub fn status_code(&self,approved:bool)->u8{
        if self.stage==UNAVAILABLE{4}else if !approved{5}else if self.counts[3]>0||self.counts[6]>0{7}else if self.counts[4]>0||self.counts[5]>0{6}else{8}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Frame{Empty,Report(Report),Invalid}
pub fn write(w:&mut impl Write,r:Option<&Report>)->io::Result<()> {
    let mut b=[0u8;LEN];
    if let Some(r)=r{
        if !r.valid(){return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid loaded image summary"));}
        b[0]=r.stage;b[1]=r.profile;b[2..4].copy_from_slice(&r.age_secs.to_be_bytes());b[4..36].copy_from_slice(&r.manifest);
        for (i,c) in r.counts.iter().enumerate(){b[36+2*i..38+2*i].copy_from_slice(&c.to_be_bytes());}
    }
    w.write_all(&b)?;w.flush()
}
pub fn read(r:&mut impl Read)->io::Result<Frame>{
    let mut b=[0u8;LEN];r.read_exact(&mut b)?;
    if b==[0;LEN]{return Ok(Frame::Empty);}
    let mut counts=[0u16;7];for (i,c) in counts.iter_mut().enumerate(){*c=u16::from_be_bytes([b[36+2*i],b[37+2*i]]);}
    let r=Report{stage:b[0],profile:b[1],age_secs:u16::from_be_bytes([b[2],b[3]]),manifest:b[4..36].try_into().unwrap(),counts};
    Ok(if r.valid(){Frame::Report(r)}else{Frame::Invalid})
}
#[cfg(test)]mod tests{
    use super::*;
    fn sample()->Report{Report{stage:OBSERVED,profile:ir::STEAM,age_secs:0,manifest:[42;32],counts:[13,13,13,0,0,0,0]}}
    #[test]fn roundtrip(){let mut b=vec![];let r=sample();write(&mut b,Some(&r)).unwrap();assert_eq!(b.len(),LEN);assert_eq!(read(&mut b.as_slice()).unwrap(),Frame::Report(r));}
    #[test]fn empty_truncated(){let mut b=vec![];write(&mut b,None).unwrap();assert_eq!(read(&mut b.as_slice()).unwrap(),Frame::Empty);assert!(read(&mut &b[..LEN-1]).is_err());b[49]=1;assert_eq!(read(&mut b.as_slice()).unwrap(),Frame::Invalid);}
    #[test]fn partitions(){let mut r=sample();r.counts=[13,12,12,0,0,1,0];assert!(r.valid());assert_eq!(r.status_code(true),6);r.counts[5]=0;assert!(!r.valid());r.counts=[13,13,12,0,0,0,0];assert!(!r.valid());r.counts=[13,13,65535,65535,65535,0,0];assert!(!r.valid());}
    #[test]fn classification(){let mut r=sample();assert_eq!(r.status_code(true),8);assert_eq!(r.status_code(false),5);r.counts=[13,13,12,1,0,0,0];assert!(r.valid());assert_eq!(r.status_code(true),7);r.counts=[13,13,12,0,1,0,0];assert!(r.valid());assert_eq!(r.status_code(true),6);r.counts=[13,13,13,0,0,0,1];assert_eq!(r.status_code(true),7);}
    #[test]fn bounds(){let mut r=sample();r.age_secs=90;assert!(!r.valid());r=sample();r.profile=ir::GOLD;assert!(!r.valid());r=sample();r.manifest=[0;32];assert!(!r.valid());r=sample();r.counts[6]=4097;assert!(!r.valid());}
    #[test]fn unavailable(){let mut r=Report::unavailable(ir::STEAM);assert!(r.valid());assert_eq!(r.status_code(true),4);r.counts[0]=13;assert!(!r.valid());}
}
