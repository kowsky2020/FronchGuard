//! RTI02 LAB01: pure comparison of synthetic code evidence.
//! No process access, game integration, attestation or enforcement.
use std::collections::BTreeMap;

const MAX_REGIONS: usize = 64;
const MAX_REGION_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile { Steam, GoldClient }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildId {
    pub profile: Profile,
    pub version: [u8; 32], // opaque version identity, not a verified digest
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance { Observed, Unavailable }
#[derive(Clone, Copy, Debug)]
pub struct Region<'a> {
    pub id: u32,
    pub bytes: &'a [u8],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict { Match, Different, Incomplete, UnsupportedBuild, UnavailableReference, InvalidInput }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub verdict: Verdict,
    pub expected: usize,
    pub matched: usize,
    pub different: usize,
    pub missing: usize,
    pub size_mismatch: usize,
    pub unexpected: usize,
}
impl Report {
    fn empty(verdict: Verdict) -> Self {
        Self { verdict, expected: 0, matched: 0, different: 0, missing: 0, size_mismatch: 0, unexpected: 0 }
    }
}
fn index<'a>(regions: &[Region<'a>]) -> Option<BTreeMap<u32, &'a [u8]>> {
    if regions.len() > MAX_REGIONS { return None; }
    let mut total = 0usize;
    let mut out = BTreeMap::new();
    for r in regions {
        if r.id == 0 || r.bytes.is_empty() || r.bytes.len() > MAX_REGION_BYTES { return None; }
        total = total.checked_add(r.bytes.len())?;
        if total > MAX_TOTAL_BYTES || out.insert(r.id, r.bytes).is_some() { return None; }
    }
    Some(out)
}
/// Compares caller-provided byte slices. Even Match is only a diagnostic
/// observation: the inputs are not authenticated or independently acquired.
/// Different takes precedence over incomplete coverage, which remains visible
/// in the counters. A length mismatch alone is not a comparable byte difference.
pub fn evaluate(reference_build: BuildId, observation_build: BuildId,
    provenance: Provenance, reference: &[Region<'_>], observed: &[Region<'_>]) -> Report {
    if provenance == Provenance::Unavailable {
        return Report::empty(Verdict::UnavailableReference);
    }
    if reference_build.version == [0; 32] || observation_build.version == [0; 32] {
        return Report::empty(Verdict::InvalidInput);
    }
    if reference_build != observation_build {
        return Report::empty(Verdict::UnsupportedBuild);
    }
    let Some(expected) = index(reference) else { return Report::empty(Verdict::InvalidInput); };
    let Some(actual) = index(observed) else { return Report::empty(Verdict::InvalidInput); };
    if expected.is_empty() { return Report::empty(Verdict::InvalidInput); }
    let mut report = Report::empty(Verdict::Incomplete);
    report.expected = expected.len();
    report.unexpected = actual.keys().filter(|id| !expected.contains_key(*id)).count();
    for (id, bytes) in &expected {
        match actual.get(id) {
            None => report.missing += 1,
            Some(other) if other.len() != bytes.len() => report.size_mismatch += 1,
            Some(other) if other == bytes => report.matched += 1,
            Some(_) => report.different += 1,
        }
    }
    report.verdict = if report.different > 0 { Verdict::Different }
        else if report.missing + report.size_mismatch + report.unexpected > 0 { Verdict::Incomplete }
        else { Verdict::Match };
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: BuildId = BuildId { profile: Profile::Steam, version: [1; 32] };
    const B: BuildId = BuildId { profile: Profile::Steam, version: [2; 32] };
    const G: BuildId = BuildId { profile: Profile::GoldClient, version: [1; 32] };
    fn r(id: u32, bytes: &[u8]) -> Region<'_> { Region { id, bytes } }
    fn compare(a: &[Region<'_>], b: &[Region<'_>]) -> Report { evaluate(A,A,Provenance::Observed,a,b) }
    #[test] fn equal() { let v = [r(1,b"abc"),r(2,b"def")]; let x=compare(&v,&v); assert_eq!(x.verdict,Verdict::Match); assert_eq!(x.matched,2); }
    #[test] fn changed() { let x=compare(&[r(1,b"abc")],&[r(1,b"abd")]); assert_eq!(x.verdict,Verdict::Different); assert_eq!(x.different,1); }
    #[test] fn missing() { let x=compare(&[r(1,b"abc")],&[]); assert_eq!(x.verdict,Verdict::Incomplete); assert_eq!(x.missing,1); }
    #[test] fn size() { let x=compare(&[r(1,b"abc")],&[r(1,b"a")]); assert_eq!(x.verdict,Verdict::Incomplete); assert_eq!(x.size_mismatch,1); }
    #[test] fn extra() { let x=compare(&[r(1,b"abc")],&[r(1,b"abc"),r(2,b"def")]); assert_eq!(x.verdict,Verdict::Incomplete); assert_eq!(x.unexpected,1); }
    #[test] fn version_and_profile() { let v=[r(1,b"abc")]; for build in [B,G] { assert_eq!(evaluate(A,build,Provenance::Observed,&v,&v).verdict,Verdict::UnsupportedBuild); } }
    #[test] fn unavailable() { assert_eq!(evaluate(A,A,Provenance::Unavailable,&[],&[]).verdict,Verdict::UnavailableReference); }
    #[test] fn duplicate() { let v=[r(1,b"abc"),r(1,b"def")]; assert_eq!(compare(&v,&v).verdict,Verdict::InvalidInput); }
    #[test] fn invalid_regions() { for v in [r(0,b"abc"),r(1,b"")] { assert_eq!(compare(&[v],&[v]).verdict,Verdict::InvalidInput); } assert_eq!(compare(&[],&[]).verdict,Verdict::InvalidInput); }
    #[test] fn mixed() { let x=compare(&[r(1,b"abc"),r(2,b"def"),r(3,b"ghi")],&[r(1,b"abd"),r(3,b"ghi")]); assert_eq!(x.verdict,Verdict::Different); assert_eq!((x.different,x.missing,x.matched),(1,1,1)); assert_eq!(x.expected,x.matched+x.different+x.missing+x.size_mismatch); }
    #[test] fn limits() { let v=vec![0u8;MAX_REGION_BYTES+1]; assert_eq!(compare(&[r(1,&v)],&[]).verdict,Verdict::InvalidInput); let many:Vec<_>=(1..=65).map(|i|r(i,b"x")).collect(); assert_eq!(compare(&many,&[]).verdict,Verdict::InvalidInput); let v=vec![0u8;MAX_REGION_BYTES]; let many:Vec<_>=(1..=9).map(|i|r(i,&v)).collect(); assert_eq!(compare(&many,&[]).verdict,Verdict::InvalidInput); }
    #[test] fn order_independent() { let a=[r(1,b"abc"),r(2,b"def")]; let b=[a[1],a[0]]; assert_eq!(compare(&a,&b).verdict,Verdict::Match); }
    #[test] fn unknown_identity() { let unknown=BuildId {profile: Profile::Steam,version:[0;32]}; assert_eq!(evaluate(unknown,unknown,Provenance::Observed,&[],&[]).verdict,Verdict::InvalidInput); }
}

pub mod signed;

pub mod evidence;
