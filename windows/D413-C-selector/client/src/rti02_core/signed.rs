//! Synthetic reference verification; no process access or enforcement.
use super::{BuildId, Profile, Region, Report, Verdict, Provenance, evaluate,
    MAX_REGIONS, MAX_REGION_BYTES, MAX_TOTAL_BYTES};
use ring::signature::{UnparsedPublicKey, ED25519};
const MAGIC: &[u8; 8] = b"FGRTI002";
const MAX_MANIFEST: usize = 43 + MAX_REGIONS * 8 + MAX_TOTAL_BYTES;
#[derive(Debug, PartialEq, Eq)]
pub enum Error { InvalidSignature, InvalidFormat, DuplicateBuild }
#[derive(Debug)]
pub struct VerifiedReference { build: BuildId, regions: Vec<(u32, Vec<u8>)> }
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    let (a,b) = rest.split_at_checked(n).ok_or(Error::InvalidFormat)?;
    *rest=b; Ok(a)
}
fn number(rest: &mut &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(take(rest,4)?.try_into().map_err(|_|Error::InvalidFormat)?))
}
impl VerifiedReference {
    /// The caller supplies an independently provisioned public key, not one from the manifest.
    pub fn verify(manifest: &[u8], sig: &[u8], trusted_key: &[u8;32]) -> Result<Self, Error> {
        if manifest.len() > MAX_MANIFEST || manifest.len() < 43 { return Err(Error::InvalidFormat); }
        if sig.len()!=64 || UnparsedPublicKey::new(&ED25519, trusted_key).verify(manifest,sig).is_err() {
            return Err(Error::InvalidSignature);
        }
        let mut rest=manifest;
        if take(&mut rest,8)? != MAGIC {return Err(Error::InvalidFormat);}
        let profile=match take(&mut rest,1)?[0] {1=>Profile::Steam,2=>Profile::GoldClient,_=>return Err(Error::InvalidFormat)};
        let version: [u8;32]=take(&mut rest,32)?.try_into().map_err(|_|Error::InvalidFormat)?;
        if version==[0;32] {return Err(Error::InvalidFormat);}
        let count=u16::from_be_bytes(take(&mut rest,2)?.try_into().map_err(|_|Error::InvalidFormat)?) as usize;
        if count==0 || count>MAX_REGIONS {return Err(Error::InvalidFormat);}
        let mut regions=Vec::with_capacity(count); let mut last=0; let mut total=0usize;
        for _ in 0..count {
            let id=number(&mut rest)?; let len=number(&mut rest)? as usize;
            if id<=last || len==0 || len>MAX_REGION_BYTES {return Err(Error::InvalidFormat);}
            total=total.checked_add(len).ok_or(Error::InvalidFormat)?;
            if total>MAX_TOTAL_BYTES {return Err(Error::InvalidFormat);}
            regions.push((id,take(&mut rest,len)?.to_vec())); last=id;
        }
        if !rest.is_empty() {return Err(Error::InvalidFormat);}
        Ok(Self{build:BuildId{profile,version},regions})
    }
}
#[derive(Default)]
pub struct Catalog { references: Vec<VerifiedReference> }
impl Catalog {
    pub fn insert(&mut self, reference: VerifiedReference) -> Result<(), Error> {
        if self.references.iter().any(|r|r.build==reference.build) {return Err(Error::DuplicateBuild);}
        self.references.push(reference); Ok(())
    }
    /// Signed reference provenance does not authenticate the observed data or build identity.
    pub fn compare(&self, build: BuildId, observed: &[Region<'_>]) -> Report {
        if build.version==[0;32] {return Report::empty(Verdict::InvalidInput);}
        let Some(r)=self.references.iter().find(|r|r.build==build) else {
            return Report::empty(if self.references.is_empty(){Verdict::UnavailableReference}else{Verdict::UnsupportedBuild});
        };
        let rows: Vec<_>=r.regions.iter().map(|(id,b)|Region{id:*id,bytes:b.as_slice()}).collect();
        evaluate(r.build,build,Provenance::Observed,&rows,observed)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair,KeyPair};
    const A: BuildId=BuildId{profile:Profile::Steam,version:[1;32]};
    const G: BuildId=BuildId{profile:Profile::GoldClient,version:[1;32]};
    // Public, disposable lab key; never use in production.
    fn key()->Ed25519KeyPair {Ed25519KeyPair::from_seed_unchecked(&[42;32]).unwrap()}
    fn manifest(build:BuildId)->Vec<u8>{
        let mut m=MAGIC.to_vec();m.push(if build.profile==Profile::Steam{1}else{2});m.extend(build.version);m.extend(2u16.to_be_bytes());
        for (id,b) in [(1u32,b"abc"),(2,b"def")] {m.extend(id.to_be_bytes());m.extend(3u32.to_be_bytes());m.extend(b);}
        m
    }
    fn signed(m:&[u8])->Result<VerifiedReference,Error>{let k=key();VerifiedReference::verify(m,k.sign(m).as_ref(),k.public_key().as_ref().try_into().unwrap())}
    fn catalog()->Catalog{let mut c=Catalog::default();c.insert(signed(&manifest(A)).unwrap()).unwrap();c}
    fn sample()->[Region<'static>;2]{[Region{id:1,bytes:b"abc"},Region{id:2,bytes:b"def"}]}
    #[test]fn verified_match(){assert_eq!(catalog().compare(A,&sample()).verdict,Verdict::Match);}
    #[test]fn verified_difference(){let mut a=sample();a[0].bytes=b"xyz";assert_eq!(catalog().compare(A,&a).verdict,Verdict::Different);}
    #[test]fn incomplete(){assert_eq!(catalog().compare(A,&sample()[..1]).verdict,Verdict::Incomplete);}
    #[test]fn wrong_build(){assert_eq!(catalog().compare(G,&sample()).verdict,Verdict::UnsupportedBuild);}
    #[test]fn exact_selection(){let mut c=catalog();c.insert(signed(&manifest(G)).unwrap()).unwrap();assert_eq!(c.compare(G,&sample()).verdict,Verdict::Match);}
    #[test]fn empty_catalog(){assert_eq!(Catalog::default().compare(A,&sample()).verdict,Verdict::UnavailableReference);}
    #[test]fn duplicate_build(){assert_eq!(catalog().insert(signed(&manifest(A)).unwrap()),Err(Error::DuplicateBuild));}
    #[test]fn tampered(){let k=key();let mut m=manifest(A);let s=k.sign(&m);m[12]^=1;assert_eq!(VerifiedReference::verify(&m,s.as_ref(),k.public_key().as_ref().try_into().unwrap()).unwrap_err(),Error::InvalidSignature);}
    #[test]fn wrong_key(){let m=manifest(A);let k=key();let other=Ed25519KeyPair::from_seed_unchecked(&[43;32]).unwrap();assert_eq!(VerifiedReference::verify(&m,k.sign(&m).as_ref(),other.public_key().as_ref().try_into().unwrap()).unwrap_err(),Error::InvalidSignature);}
    #[test]fn truncated_signature(){let m=manifest(A);let k=key();assert_eq!(VerifiedReference::verify(&m,&k.sign(&m).as_ref()[..63],k.public_key().as_ref().try_into().unwrap()).unwrap_err(),Error::InvalidSignature);}
    #[test]fn signed_trailing_data(){let mut m=manifest(A);m.push(0);assert_eq!(signed(&m).unwrap_err(),Error::InvalidFormat);}
    #[test]fn signed_duplicate_region(){let mut m=manifest(A);m[54..58].copy_from_slice(&1u32.to_be_bytes());assert_eq!(signed(&m).unwrap_err(),Error::InvalidFormat);}
    #[test]fn signed_truncated(){let mut m=manifest(A);m.pop();assert_eq!(signed(&m).unwrap_err(),Error::InvalidFormat);}
    #[test]fn signed_wrong_domain(){let mut m=manifest(A);m[0]=0;assert_eq!(signed(&m).unwrap_err(),Error::InvalidFormat);}
    #[test]fn zero_identity(){let mut m=manifest(A);m[9..41].fill(0);assert_eq!(signed(&m).unwrap_err(),Error::InvalidFormat);}
}
