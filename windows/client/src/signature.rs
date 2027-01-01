//! Local disk signature diagnostics only. No authorization decision.
use std::{ffi::c_void, fs::File, io::{self, Seek, SeekFrom}, mem::size_of, os::windows::{ffi::OsStrExt, io::AsRawHandle}, path::Path, ptr::{null, null_mut}};
use windows_sys::Win32::{Foundation::{GetLastError, SetLastError}, Security::{Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE, Catalog::*}, WinTrust::*}};

const NO_SIGNATURE: u32 = 0x800b0100;
const BAD_DIGEST: u32 = 0x80096010;
impl Signature {
    pub(crate) fn embedded_digest_mismatch(&self) -> bool {
        self.source == "EMBEDDED" && self.code == BAD_DIGEST && self.status == "HASH_MISMATCH"
    }
}
#[derive(Clone, Debug)]
pub struct Signature { pub status: &'static str, pub source: &'static str, pub code: u32, pub signer: String }
fn classify(code: u32) -> &'static str {
    match code { 0 => "VALID_LOCAL_POLICY", BAD_DIGEST => "HASH_MISMATCH", NO_SIGNATURE => "NO_EMBEDDED_SIGNATURE", 0x800b0109 => "UNTRUSTED_ROOT", 0x800b0101 => "EXPIRED", 0x800b010c => "REVOKED", _ => "NOT_VERIFIED" }
}
fn record(source: &'static str, code: u32, signer: String) -> Signature { Signature { status: classify(code), source, code, signer } }
fn wide(path: &Path) -> Vec<u16> { path.as_os_str().encode_wide().chain(Some(0)).collect() }
fn text_wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("") }
fn signer(data: &WINTRUST_DATA) -> String {
    if data.hWVTStateData.is_null() { return String::new(); }
    unsafe {
        let p = WTHelperProvDataFromStateData(data.hWVTStateData);
        if p.is_null() { return String::new(); }
        let s = WTHelperGetProvSignerFromChain(p, 0, 0, 0);
        if s.is_null() { return String::new(); }
        let c = WTHelperGetProvCertFromChain(s, 0);
        if c.is_null() || (*c).pCert.is_null() { return String::new(); }
        let n = CertGetNameStringW((*c).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null_mut(), null_mut(), 0);
        if !(2..=4096).contains(&n) { return String::new(); }
        let mut buf = vec![0u16; n as usize];
        let got = CertGetNameStringW((*c).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null_mut(), buf.as_mut_ptr(), n);
        if got != n { return String::new(); }
        String::from_utf16_lossy(&buf[..n as usize - 1])
    }
}
fn verify(data: &mut WINTRUST_DATA, source: &'static str) -> Signature {
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    // Offline/cached policy only; no claim of current revocation status.
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let code = unsafe { WinVerifyTrust(null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast::<c_void>()) } as u32;
    let name = signer(data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast::<c_void>()); }
    record(source, code, name)
}
struct Admin(isize);
impl Drop for Admin { fn drop(&mut self) { unsafe { CryptCATAdminReleaseContext(self.0, 0); } } }
struct Cat { admin: isize, cat: isize }
impl Drop for Cat { fn drop(&mut self) { unsafe { CryptCATAdminReleaseCatalogContext(self.admin, self.cat, 0); } } }
enum CatalogResult { None, Found(Signature), Error(u32) }
fn catalog(file: &mut File, path: &[u16], algorithm: &str, source: &'static str) -> CatalogResult {
    let alg = text_wide(algorithm);
    let mut admin = 0isize;
    if unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), alg.as_ptr(), null(), 0) } == 0 { return CatalogResult::Error(unsafe { GetLastError() }); }
    let admin = Admin(admin);
    let handle = file.as_raw_handle();
    // SHA-256 or SHA-1 catalog member digest, distinct from raw file SHA-256.
    let mut hash = [0u8; 64];
    let mut n = hash.len() as u32;
    if file.seek(SeekFrom::Start(0)).is_err() { return CatalogResult::Error(1); }
    if unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, handle, &mut n, hash.as_mut_ptr(), 0) } == 0 { return CatalogResult::Error(unsafe { GetLastError() }); }
    if n != (if algorithm == "SHA256" { 32 } else { 20 }) { return CatalogResult::Error(13); }
    unsafe { SetLastError(0); }
    let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), n, 0, null_mut()) };
    if cat == 0 {
        let e = unsafe { GetLastError() };
        return if matches!(e, 0 | 1168 | 259) { CatalogResult::None } else { CatalogResult::Error(e) };
    }
    // First candidate per algorithm only. A failed candidate is not proof of absence.
    let cat = Cat { admin: admin.0, cat };
    let mut info = CATALOG_INFO::default();
    info.cbStruct = size_of::<CATALOG_INFO>() as u32;
    if unsafe { CryptCATCatalogInfoFromContext(cat.cat, &mut info, 0) } == 0 { return CatalogResult::Error(unsafe { GetLastError() }); }
    if !info.wszCatalogFile.contains(&0) { return CatalogResult::Error(13); }
    let tag = text_wide(&hex(&hash[..n as usize]));
    if file.seek(SeekFrom::Start(0)).is_err() { return CatalogResult::Error(1); }
    let mut member = WINTRUST_CATALOG_INFO::default();
    member.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
    member.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
    member.pcwszMemberTag = tag.as_ptr();
    member.pcwszMemberFilePath = path.as_ptr();
    member.hMemberFile = handle;
    member.pbCalculatedFileHash = hash.as_mut_ptr();
    member.cbCalculatedFileHash = n;
    member.hCatAdmin = admin.0;
    let mut data = WINTRUST_DATA::default();
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.Anonymous.pCatalog = &mut member;
    CatalogResult::Found(verify(&mut data, source))
}
pub fn inspect(file: &mut File, path: &Path) -> io::Result<Signature> {
    let path = wide(path);
    file.seek(SeekFrom::Start(0))?;
    let mut member = WINTRUST_FILE_INFO::default();
    member.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    member.pcwszFilePath = path.as_ptr();
    member.hFile = file.as_raw_handle();
    let mut data = WINTRUST_DATA::default();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut member;
    let embedded = verify(&mut data, "EMBEDDED");
    // Never overwrite a bad embedded signature with a different trust result.
    if embedded.code != NO_SIGNATURE { return Ok(embedded); }
    let mut failure = None;
    for (alg, source) in [("SHA256", "CATALOG_SHA256"), ("SHA1", "CATALOG_SHA1")] {
        match catalog(file, &path, alg, source) {
            CatalogResult::Found(s) if s.code == 0 => return Ok(s),
            CatalogResult::Found(s) => { if failure.is_none() { failure = Some(Signature { status: "CATALOG_NOT_VERIFIED", ..s }); } },
            CatalogResult::Error(code) => { if failure.is_none() { failure = Some(Signature { status: "CATALOG_LOOKUP_INCOMPLETE", source, code, signer: String::new() }); } },
            CatalogResult::None => (),
        }
    }
    Ok(failure.unwrap_or(Signature { status: "NO_SIGNATURE_FOUND", source: "EMBEDDED_AND_CATALOG_SEARCH", ..embedded }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn zero_only_valid() { assert_eq!(classify(0), "VALID_LOCAL_POLICY"); assert_ne!(classify(1), "VALID_LOCAL_POLICY"); }
    #[test] fn mismatch_is_not_unsigned() { assert_eq!(classify(BAD_DIGEST), "HASH_MISMATCH"); }
    #[test] fn no_signature_distinct() { assert_eq!(classify(NO_SIGNATURE), "NO_EMBEDDED_SIGNATURE"); }
    #[test] fn tag_upper_hex() { assert_eq!(hex(&[0, 15, 255]), "000FFF"); }
    #[test] fn trust_failures_distinct() { assert_eq!(classify(0x800b0109), "UNTRUSTED_ROOT"); assert_eq!(classify(0x800b010c), "REVOKED"); }
}
