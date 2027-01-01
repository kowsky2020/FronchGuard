//! Transport-independent verification of role-separated signed CRL envelopes.
//! LAB: no TLS state, file persistence, networking or provisioning in this crate.
//! A successful result verifies the envelope, not the CRL issuer signature itself.
//! The consumer must independently validate the embedded X.509 CRL and its metadata.
use ring::{digest, signature};
use std::io::{self, ErrorKind};

pub const MAX_CRL: usize = 4 * 1024 * 1024;
pub const MAX_BUNDLE: usize = 69 + MAX_CRL + 64;
const HEADER: usize = 69;
type Result<T> = io::Result<T>;
fn invalid(s: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidData, s) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role { ClientCrl, ServerCrl }
impl Role {
    fn magic(self) -> &'static [u8;8] {
        match self { Self::ClientCrl => b"FGCRL001", Self::ServerCrl => b"FGSRL001" }
    }
}
#[derive(Debug)]
pub struct Bundle<'a> {
    bytes: &'a [u8],
    role: Role,
    issuer: [u8;32],
    pin: [u8;32],
    number: u64,
    last: u64,
    end: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision { Unchanged, Advance }

impl<'a> Bundle<'a> {
    /// Authenticate a historical floor or candidate; this does not imply freshness.
    pub fn verify(bytes: &'a [u8], role: Role, ca: &[u8], pin: &[u8]) -> Result<Self> {
        if !(HEADER+65..=MAX_BUNDLE).contains(&bytes.len()) || pin.len()!=32 ||
            ca.is_empty() || ca.len()>65536 || &bytes[..8]!=role.magic() || bytes[8]!=1 {
            return Err(invalid("bundle envelope or role"));
        }
        let split=bytes.len()-64;
        signature::UnparsedPublicKey::new(&signature::ED25519,pin)
            .verify(&bytes[..split],&bytes[split..]).map_err(|_|invalid("bundle signature"))?;
        let n=|i:usize|u64::from_be_bytes(bytes[i..i+8].try_into().unwrap());
        let (number,last,end)=(n(9),n(17),n(25));
        let len=u32::from_be_bytes(bytes[33..37].try_into().unwrap()) as usize;
        let issuer: [u8;32]=bytes[37..69].try_into().unwrap();
        if len==0 || len>MAX_CRL || HEADER+len!=split ||
            issuer.as_slice()!=digest::digest(&digest::SHA256,ca).as_ref() ||
            number==0 || number>i64::MAX as u64 || end<=last || end-last>86400 {
            return Err(invalid("bundle issuer, size, number or time"));
        }
        Ok(Self{bytes,role,issuer,pin:pin.try_into().unwrap(),number,last,end})
    }
    pub fn number(&self)->u64 { self.number }
    pub fn last(&self)->u64 { self.last }
    pub fn end(&self)->u64 { self.end }
    pub fn crl(&self)->&'a [u8] { &self.bytes[HEADER..self.bytes.len()-64] }
    pub fn require_current(&self, now:u64)->Result<()> {
        if now<self.last || now>=self.end { return Err(invalid("CRL not current")); }
        Ok(())
    }
    /// A floor must be separately authenticated and loaded from trusted durable state.
    /// Missing floor is NOT a bootstrap decision; provisioning is separate.
    pub fn compare_current(&self, old:&Bundle<'_>, now:u64)->Result<Decision> {
        self.require_current(now)?;
        if self.role!=old.role || self.issuer!=old.issuer || self.pin!=old.pin {
            return Err(invalid("trust domain mismatch"));
        }
        if now<old.last || self.number<old.number || self.last<old.last {
            return Err(invalid("rollback"));
        }
        if self.number==old.number {
            if self.bytes!=old.bytes { return Err(invalid("conflict")); }
            return Ok(Decision::Unchanged);
        }
        Ok(Decision::Advance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    fn key()->Ed25519KeyPair { Ed25519KeyPair::from_seed_unchecked(&[37;32]).unwrap() }
    fn signed(role:Role, n:u64,last:u64,end:u64,payload:u8)->Vec<u8>{
        let k=key();
        let mut b=role.magic().to_vec(); b.push(1);
        for v in [n,last,end] { b.extend_from_slice(&v.to_be_bytes()); }
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(digest::digest(&digest::SHA256,b"ca").as_ref());
        b.push(payload);
        let sig=k.sign(&b); b.extend_from_slice(sig.as_ref()); b
    }
    #[test] fn historical_floor_and_successor(){
        let k=key();let pin=k.public_key().as_ref();
        let a=signed(Role::ServerCrl,4,10,20,1);
        let b=signed(Role::ServerCrl,5,30,40,2);
        let a=Bundle::verify(&a,Role::ServerCrl,b"ca",pin).unwrap();
        let b=Bundle::verify(&b,Role::ServerCrl,b"ca",pin).unwrap();
        assert!(a.require_current(31).is_err());
        assert_eq!(b.compare_current(&a,31).unwrap(),Decision::Advance);
        assert_eq!(b.crl(), &[2]);
        assert_eq!(b.number(),5);
        assert_eq!(b.compare_current(&b,31).unwrap(),Decision::Unchanged);
        assert!(b.require_current(40).is_err());
    }
    #[test] fn domain_signature_and_issuer(){
        let k=key();let pin=k.public_key().as_ref();
        let mut b=signed(Role::ServerCrl,5,30,40,2);
        assert!(Bundle::verify(&b,Role::ClientCrl,b"ca",pin).is_err());
        assert!(Bundle::verify(&b,Role::ServerCrl,b"other",pin).is_err());
        assert!(Bundle::verify(&b,Role::ServerCrl,b"ca",&[0;32]).is_err());
        b[69]^=1;
        assert!(Bundle::verify(&b,Role::ServerCrl,b"ca",pin).is_err());
    }
    #[test] fn rollback_conflict_future_and_metadata(){
        let k=key();let pin=k.public_key().as_ref();
        let a=signed(Role::ClientCrl,5,30,40,1);
        let a=Bundle::verify(&a,Role::ClientCrl,b"ca",pin).unwrap();
        for (n,last,end,tag) in [(4,30,40,2),(5,30,40,2),(6,29,40,2),(6,35,40,2)] {
            let b=signed(Role::ClientCrl,n,last,end,tag);
            let b=Bundle::verify(&b,Role::ClientCrl,b"ca",pin).unwrap();
            assert!(b.compare_current(&a,31).is_err());
        }
        for (n,last,end) in [(0,30,40),(1,40,40),(1,1,86402)] {
            let b=signed(Role::ClientCrl,n,last,end,1);
            assert!(Bundle::verify(&b,Role::ClientCrl,b"ca",pin).is_err());
        }
    }
}
