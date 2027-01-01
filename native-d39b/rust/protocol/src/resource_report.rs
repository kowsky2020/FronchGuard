//! v7 fixed-width diagnostic extension; no authorization semantics.
use std::io::{self,Read,Write};
pub const VERSION:u32=7;
pub const ACK_NONE:u8=0;
pub const ACK_RECORDED:u8=1;
pub const ACK_REJECTED:u8=2;
pub const SCANNING:u8=1;
pub const COMPLETE:u8=2;
pub const INCOMPLETE:u8=3;
pub const UNAVAILABLE:u8=4;
pub const LEN:usize=70;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Report {pub stage:u8,pub profile:u8,pub manifest:[u8;32],pub counts:[u32;6],pub bytes:u64,pub elapsed_ms:u32}
// counts: expected, matched, different, missing, unreadable, additional.
impl Report {
    pub fn marker(stage:u8,profile:u8)->Self{Self{stage,profile,manifest:[0;32],counts:[0;6],bytes:0,elapsed_ms:0}}
    pub fn valid(&self)->bool{
        if !matches!(self.profile,1|2){return false;}
        match self.stage {
            SCANNING|INCOMPLETE|UNAVAILABLE=>*self==Self::marker(self.stage,self.profile),
            COMPLETE=>self.manifest!=[0;32] && (1..=20_000).contains(&self.counts[0]) && self.counts[1..5].iter().map(|&v|u64::from(v)).sum::<u64>()==u64::from(self.counts[0]) && self.counts[5]<=20_000 && self.bytes<=4*1024*1024*1024 && self.elapsed_ms<=240_000,
            _=>false
        }
    }
    pub fn status(&self)->&'static str {match self.stage{SCANNING=>"SCANNING",INCOMPLETE=>"INCOMPLETE",UNAVAILABLE=>"UNAVAILABLE",COMPLETE if self.counts[4]>0=>"INCOMPLETE",COMPLETE if self.counts[2]>0||self.counts[3]>0=>"OBSERVED_DIFFERENT",COMPLETE=>"OBSERVED",_=>"UNAVAILABLE"}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Frame{Empty,Report(Report),Invalid}
pub fn write(w:&mut impl Write,r:Option<&Report>)->io::Result<()> {
    let mut b=[0u8;LEN];
    if let Some(r)=r {if !r.valid(){return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid resource report"));} b[0]=r.stage;b[1]=r.profile;b[2..34].copy_from_slice(&r.manifest);for (i,n) in r.counts.iter().enumerate(){b[34+4*i..38+4*i].copy_from_slice(&n.to_be_bytes());}b[58..66].copy_from_slice(&r.bytes.to_be_bytes());b[66..70].copy_from_slice(&r.elapsed_ms.to_be_bytes());}
    w.write_all(&b)?;w.flush()
}
pub fn read(r:&mut impl Read)->io::Result<Frame>{let mut b=[0u8;LEN];r.read_exact(&mut b)?;if b==[0;LEN]{return Ok(Frame::Empty);}let mut counts=[0;6];for (i,n) in counts.iter_mut().enumerate(){*n=u32::from_be_bytes(b[34+4*i..38+4*i].try_into().unwrap());}let report=Report{stage:b[0],profile:b[1],manifest:b[2..34].try_into().unwrap(),counts,bytes:u64::from_be_bytes(b[58..66].try_into().unwrap()),elapsed_ms:u32::from_be_bytes(b[66..70].try_into().unwrap())};Ok(if report.valid(){Frame::Report(report)}else{Frame::Invalid})}
// A SCANNING marker may advance to a terminal result once. No terminal overwrite.
pub fn advances(old:Option<Report>,new:Report)->bool {new.valid() && match old {None=>true,Some(o)=>o.stage==SCANNING && new.stage!=SCANNING && o.profile==new.profile}}
#[cfg(test)]mod tests{use super::*;fn sample()->Report{Report{stage:COMPLETE,profile:1,manifest:[42;32],counts:[4185,4185,0,0,0,121],bytes:605389427,elapsed_ms:18043}}
#[test]fn wire(){let x=sample();let mut v=vec![];write(&mut v,Some(&x)).unwrap();assert_eq!(v.len(),LEN);assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Report(x));assert!(read(&mut &v[..69]).is_err());v[1]=9;assert_eq!(read(&mut v.as_slice()).unwrap(),Frame::Invalid);}
#[test]fn invariants(){let mut x=sample();assert!(x.valid());x.counts[1]+=1;assert!(!x.valid());x=sample();x.manifest=[0;32];assert!(!x.valid());x=sample();x.counts[4]=1;x.counts[1]-=1;assert_eq!(x.status(),"INCOMPLETE");x=sample();x.counts[2]=1;x.counts[1]-=1;assert_eq!(x.status(),"OBSERVED_DIFFERENT");}
#[test]fn monotonic(){let s=Report::marker(SCANNING,1);let r=sample();assert!(advances(None,s));assert!(advances(Some(s),r));assert!(!advances(Some(s),s));assert!(!advances(Some(r),r));assert!(!advances(Some(s),Report::marker(UNAVAILABLE,2)));}
}
