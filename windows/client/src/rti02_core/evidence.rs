//! Diagnostic contract only. No network, attestation, game reads or enforcement.
use super::{Report,Verdict};
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Scope { OwnFixture, GameRuntime }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Status { Match, Different, Incomplete, Unsupported, Unavailable, Invalid }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Evidence {
    pub generation:u64,
    pub scope:Scope,
    pub status:Status,
    pub expected:u16,
    pub matched:u16,
    pub different:u16,
    pub missing:u16,
    pub size_mismatch:u16,
    pub unexpected:u16,
}
impl Evidence {
    pub fn game_unavailable(generation:u64)->Self {
        Self {generation,scope:Scope::GameRuntime,status:Status::Unavailable,expected:0,matched:0,different:0,missing:0,size_mismatch:0,unexpected:0}
    }
    pub fn own_fixture(generation:u64,r:Report)->Option<Self> {
        let status=match r.verdict {Verdict::Match=>Status::Match,Verdict::Different=>Status::Different,Verdict::Incomplete=>Status::Incomplete,Verdict::UnsupportedBuild=>Status::Unsupported,Verdict::UnavailableReference=>Status::Unavailable,Verdict::InvalidInput=>Status::Invalid};
        let e=Self{generation,scope:Scope::OwnFixture,status,expected:r.expected.try_into().ok()?,matched:r.matched.try_into().ok()?,different:r.different.try_into().ok()?,missing:r.missing.try_into().ok()?,size_mismatch:r.size_mismatch.try_into().ok()?,unexpected:r.unexpected.try_into().ok()?};
        e.valid().then_some(e)
    }
    pub fn valid(&self)->bool {
        if self.generation==0 || [self.expected,self.matched,self.different,self.missing,self.size_mismatch,self.unexpected].iter().any(|n|*n>64){return false;}
        let sum=u32::from(self.matched)+u32::from(self.different)+u32::from(self.missing)+u32::from(self.size_mismatch);
        if sum!=u32::from(self.expected) || u32::from(self.matched)+u32::from(self.different)+u32::from(self.size_mismatch)+u32::from(self.unexpected)>64{return false;}
        if self.scope==Scope::GameRuntime && self.status!=Status::Unavailable{return false;} // no game evidence source in LAB06
        let gaps=u32::from(self.missing)+u32::from(self.size_mismatch)+u32::from(self.unexpected);
        match self.status {
            Status::Match=>self.expected>0 && self.matched==self.expected && gaps==0,
            Status::Different=>self.expected>0 && self.different>0,
            Status::Incomplete=>self.expected>0 && self.different==0 && gaps>0,
            Status::Unsupported|Status::Unavailable|Status::Invalid=>self.expected==0 && self.unexpected==0,
        }
    }
    // Fixed diagnostic encoding; not an authenticated wire protocol.
    pub fn encode(&self)->Option<[u8;26]> {
        if !self.valid(){return None;}
        let mut b=[0;26]; b[..4].copy_from_slice(b"FGE1");b[4..12].copy_from_slice(&self.generation.to_be_bytes());
        b[12]=match self.scope{Scope::OwnFixture=>1,Scope::GameRuntime=>2};
        b[13]=match self.status{Status::Match=>1,Status::Different=>2,Status::Incomplete=>3,Status::Unsupported=>4,Status::Unavailable=>5,Status::Invalid=>6};
        for (i,n) in [self.expected,self.matched,self.different,self.missing,self.size_mismatch,self.unexpected].iter().enumerate(){b[14+2*i..16+2*i].copy_from_slice(&n.to_be_bytes());} Some(b)
    }
    pub fn decode(b:&[u8])->Option<Self>{
        if b.len()!=26 || &b[..4]!=b"FGE1"{return None;}
        let generation=u64::from_be_bytes(b[4..12].try_into().ok()?);
        let scope=match b[12]{1=>Scope::OwnFixture,2=>Scope::GameRuntime,_=>return None};
        let status=match b[13]{1=>Status::Match,2=>Status::Different,3=>Status::Incomplete,4=>Status::Unsupported,5=>Status::Unavailable,6=>Status::Invalid,_=>return None};
        let n=|i:usize|u16::from_be_bytes([b[14+2*i],b[15+2*i]]);
        let e=Self{generation,scope,status,expected:n(0),matched:n(1),different:n(2),missing:n(3),size_mismatch:n(4),unexpected:n(5)}; e.valid().then_some(e)
    }
}
/// Local generation check only; no claim of identity, freshness or authenticity.
pub fn receive(bytes:&[u8],active_generation:u64)->Option<Evidence>{
    let e=Evidence::decode(bytes)?; (e.generation==active_generation).then_some(e)
}
#[cfg(test)] mod tests{
    use super::*;
    fn sample()->Evidence{Evidence{generation:1,scope:Scope::OwnFixture,status:Status::Match,expected:1,matched:1,different:0,missing:0,size_mismatch:0,unexpected:0}}
    #[test]fn roundtrip(){let e=sample();assert_eq!(Evidence::decode(&e.encode().unwrap()),Some(e));}
    #[test]fn no_game_match(){let mut e=sample();e.scope=Scope::GameRuntime;assert!(!e.valid());}
    #[test]fn unavailable(){let e=Evidence::game_unavailable(2);assert_eq!(receive(&e.encode().unwrap(),2),Some(e));}
    #[test]fn wrong_generation(){assert!(receive(&sample().encode().unwrap(),2).is_none());}
    #[test]fn zero_generation(){assert!(Evidence::game_unavailable(0).encode().is_none());}
    #[test]fn truncated(){assert!(Evidence::decode(&sample().encode().unwrap()[..25]).is_none());}
    #[test]fn trailing(){let mut b=sample().encode().unwrap().to_vec();b.push(0);assert!(Evidence::decode(&b).is_none());}
    #[test]fn bad_status(){let mut b=sample().encode().unwrap();b[13]=99;assert!(Evidence::decode(&b).is_none());}
    #[test]fn bad_scope(){let mut b=sample().encode().unwrap();b[12]=99;assert!(Evidence::decode(&b).is_none());}
    #[test]fn bad_count(){let mut e=sample();e.matched=2;assert!(!e.valid());}
    #[test]fn missing_not_match(){let mut e=sample();e.matched=0;e.missing=1;assert!(!e.valid());e.status=Status::Incomplete;assert!(e.valid());}
    #[test]fn mixed_difference(){let mut e=sample();e.expected=2;e.matched=0;e.different=1;e.missing=1;e.status=Status::Different;assert!(e.valid());}
    #[test]fn no_false_unavailable(){let mut e=sample();e.status=Status::Unavailable;assert!(!e.valid());}
    #[test]fn scope_tamper(){let mut b=sample().encode().unwrap();b[12]=2;assert!(Evidence::decode(&b).is_none());}
}
