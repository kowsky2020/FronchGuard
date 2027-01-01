//! D16 client credential. No software provider, machine store or private export.
use ring::digest::{SHA256, digest};
use std::{io, ptr};
use windows_sys::Win32::Security::Cryptography::*;

fn check(status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("TPM/CNG 0x{:08x}", status as u32)))
    }
}
fn need(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(
            "El TPM no confirmó la protección requerida",
        ))
    }
}
fn prop(obj: usize, field: *const u16) -> io::Result<u32> {
    let mut bytes = [0; 4];
    let mut size = 0;
    check(unsafe { NCryptGetProperty(obj, field, bytes.as_mut_ptr(), 4, &mut size, 0) })?;
    need(size == 4)?;
    Ok(u32::from_le_bytes(bytes))
}
struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}
pub struct Device {
    key: Handle,
    _provider: Handle,
    pub point: [u8; 65],
}
fn name(id: &str) -> io::Result<Vec<u16>> {
    need(id.strip_prefix("client-").is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }))?;
    Ok(format!("FronchGuard-D16-{id}\0").encode_utf16().collect())
}
fn provider() -> io::Result<Handle> {
    let mut p = Handle(0);
    check(unsafe { NCryptOpenStorageProvider(&mut p.0, MS_PLATFORM_CRYPTO_PROVIDER, 0) })?;
    need(prop(p.0, NCRYPT_IMPL_TYPE_PROPERTY)? & NCRYPT_IMPL_HARDWARE_FLAG != 0)?;
    Ok(p)
}
pub fn probe() -> io::Result<()> {
    let p = provider()?;
    check(unsafe { NCryptIsAlgSupported(p.0, NCRYPT_ECDSA_P256_ALGORITHM, 0) })
}
impl Device {
    pub fn open(id: &str, create: bool) -> io::Result<Self> {
        let name = name(id)?;
        let p = provider()?;
        let mut k = Handle(0);
        unsafe {
            if create {
                check(NCryptCreatePersistedKey(
                    p.0,
                    &mut k.0,
                    NCRYPT_ECDSA_P256_ALGORITHM,
                    name.as_ptr(),
                    0,
                    0,
                ))?;
                // The platform provider defaults to non-exportable. Do not override an existing key.
                check(NCryptFinalizeKey(k.0, 0))?;
            } else {
                check(NCryptOpenKey(p.0, &mut k.0, name.as_ptr(), 0, 0))?;
            }
            need(prop(k.0, NCRYPT_EXPORT_POLICY_PROPERTY)? == 0)?;
            let mut blob = [0u8; 72];
            let mut n = 0;
            check(NCryptExportKey(
                k.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                ptr::null(),
                blob.as_mut_ptr(),
                72,
                &mut n,
                0,
            ))?;
            need(
                n == 72
                    && blob[..4] == BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes()
                    && blob[4..8] == 32u32.to_le_bytes(),
            )?;
            let mut point = [4; 65];
            point[1..].copy_from_slice(&blob[8..]);
            Ok(Self {
                key: k,
                _provider: p,
                point,
            })
        }
    }
    pub fn sign_message(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let h = digest(&SHA256, message);
        let mut raw = [0; 64];
        let mut n = 0;
        check(unsafe {
            NCryptSignHash(
                self.key.0,
                ptr::null(),
                h.as_ref().as_ptr(),
                32,
                raw.as_mut_ptr(),
                64,
                &mut n,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        need(n == 64)?;
        let sig = signature(&raw)?;
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            self.point,
        )
        .verify(message, &sig)
        .map_err(|_| io::Error::other("Firma TPM no válida"))?;
        Ok(sig)
    }
    pub fn spki(&self) -> Vec<u8> {
        let mut encoded = vec![
            0x30, 0x59, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 3, 1, 7, 3, 0x42, 0,
        ];
        encoded.extend_from_slice(&self.point);
        encoded
    }
}
fn signature(raw: &[u8; 64]) -> io::Result<Vec<u8>> {
    let mut out = vec![0x30, 0];
    for half in raw.chunks_exact(32) {
        let start = half
            .iter()
            .position(|b| *b != 0)
            .ok_or_else(|| io::Error::other("Firma vacía"))?;
        let pad = half[start] >> 7;
        out.extend_from_slice(&[2, (32 - start) as u8 + pad]);
        if pad != 0 {
            out.push(0);
        }
        out.extend_from_slice(&half[start..]);
    }
    out[1] = (out.len() - 2) as u8;
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn d16_encoding() {
        let mut b = [0; 64];
        assert!(signature(&b).is_err());
        b[31] = 0x80;
        b[63] = 1;
        assert_eq!(signature(&b).unwrap(), [48, 7, 2, 2, 0, 128, 2, 1, 1]);
        assert!(name("client-../").is_err());
    }
    #[test]
    #[ignore = "read-only provider probe"]
    fn d16_provider() {
        probe().unwrap();
    }
}
