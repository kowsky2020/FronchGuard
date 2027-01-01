//! K1.8b. Read only the current session's measured SecureBoot event.
//! A matching local log is corroboration, not a TPM quote or remote attestation.
use ring::digest::{SHA256, digest};
use windows_sys::Win32::{
    Foundation::TBS_E_INSUFFICIENT_BUFFER,
    System::TpmBaseServices::{TBS_TCGLOG_SRTM_CURRENT, Tbsi_Get_TCG_Log_Ex},
};

const LIMIT: usize = 4 * 1024 * 1024;
const SECURE_BOOT: &[u8] = b"S\0e\0c\0u\0r\0e\0B\0o\0o\0t\0";
const GLOBAL: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
const VARIABLE: u32 = 0x80000001;
const SHA256_ID: u16 = 0x000b;

#[derive(Debug, PartialEq, Copy, Clone)]
pub enum Error {
    Tbs(u32),
    Size,
    Format,
    Missing,
    Duplicate,
    Digest,
}
type Check<T> = Result<T, Error>;

pub fn current() -> Check<bool> {
    let mut n = 0u32;
    // SAFETY: TBS documents a null output with size zero as a length query.
    let status =
        unsafe { Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, std::ptr::null_mut(), &mut n) };
    if status != 0 && status != TBS_E_INSUFFICIENT_BUFFER as u32 {
        return Err(Error::Tbs(status));
    }
    if n == 0 || n as usize > LIMIT {
        return Err(Error::Size);
    }
    let mut buf = vec![0u8; n as usize];
    // SAFETY: n is the allocated buffer size. Recheck the returned byte count.
    let status = unsafe { Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, buf.as_mut_ptr(), &mut n) };
    if status != 0 {
        return Err(Error::Tbs(status));
    }
    parse(buf.get(..n as usize).ok_or(Error::Size)?)
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Format)?;
        self.0 = tail;
        Ok(head)
    }
    fn word(&mut self) -> Check<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn number(&mut self) -> Check<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn blob(&mut self) -> Check<&'a [u8]> {
        let n = self.number()?;
        self.take(n as usize)
    }
}

// TCG PC Client Platform Firmware Profile: legacy Spec ID Event03 followed
// by crypto-agile TCG_PCR_EVENT2 records. Do not search arbitrary byte strings.
fn parse(bytes: &[u8]) -> Check<bool> {
    if bytes.len() > LIMIT {
        return Err(Error::Size);
    }
    let mut c = Cursor(bytes);
    if c.number()? != 0 || c.number()? != 3 || c.take(20)? != [0; 20] {
        return Err(Error::Format);
    }
    let mut spec = Cursor(c.blob()?);
    if spec.take(16)? != b"Spec ID Event03\0" {
        return Err(Error::Format);
    }
    spec.take(8)?;
    let count = spec.number()?;
    if !(1..=16).contains(&count) {
        return Err(Error::Format);
    }
    let mut algorithms = Vec::new();
    for _ in 0..count {
        let id = spec.word()?;
        let size = spec.word()?;
        if size == 0 || size > 128 || algorithms.iter().any(|&(a, _)| a == id) {
            return Err(Error::Format);
        }
        algorithms.push((id, size));
    }
    let vendor = spec.take(1)?[0];
    spec.take(vendor as usize)?;
    if !spec.0.is_empty() || !algorithms.contains(&(SHA256_ID, 32)) {
        return Err(Error::Format);
    }
    let mut result = None;
    let mut records = 0;
    while !c.0.is_empty() {
        records += 1;
        if records > 32768 {
            return Err(Error::Size);
        }
        let pcr = c.number()?;
        let event = c.number()?;
        let hashes = c.number()?;
        if hashes == 0 || hashes > count {
            return Err(Error::Format);
        }
        let mut seen = 0u32;
        let mut sha = None;
        for _ in 0..hashes {
            let id = c.word()?;
            let index = algorithms
                .iter()
                .position(|&(a, _)| a == id)
                .ok_or(Error::Format)?;
            if seen & (1 << index) != 0 {
                return Err(Error::Format);
            }
            seen |= 1 << index;
            let data = c.take(algorithms[index].1 as usize)?;
            if id == SHA256_ID {
                sha = Some(data);
            }
        }
        let data = c.blob()?;
        if pcr != 7 || event != VARIABLE || !data.starts_with(&GLOBAL) {
            continue;
        }
        if data.get(32..52) != Some(SECURE_BOOT) {
            continue;
        }
        if data.len() != 53
            || data[16..24] != 10u64.to_le_bytes()
            || data[24..32] != 1u64.to_le_bytes()
            || data[52] > 1
        {
            return Err(Error::Format);
        }
        if result.is_some() {
            return Err(Error::Duplicate);
        }
        if sha != Some(digest(&SHA256, data).as_ref()) {
            return Err(Error::Digest);
        }
        result = Some(data[52] == 1);
    }
    result.ok_or(Error::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn header() -> Vec<u8> {
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend([0, 0, 0, 0, 0, 2, 0, 2]);
        spec.extend(2u32.to_le_bytes());
        spec.extend([4, 0, 20, 0, 11, 0, 32, 0, 0]);
        let mut h = vec![0; 28];
        h[4] = 3;
        h.extend((spec.len() as u32).to_le_bytes());
        h.extend(spec);
        h
    }
    fn record(bit: u8) -> Vec<u8> {
        let mut data = GLOBAL.to_vec();
        data.extend(10u64.to_le_bytes());
        data.extend(1u64.to_le_bytes());
        data.extend(SECURE_BOOT);
        data.push(bit);
        let mut r = 7u32.to_le_bytes().to_vec();
        r.extend(VARIABLE.to_le_bytes());
        r.extend(2u32.to_le_bytes());
        r.extend(4u16.to_le_bytes());
        r.extend([0; 20]);
        r.extend(SHA256_ID.to_le_bytes());
        r.extend(digest(&SHA256, &data).as_ref());
        r.extend((data.len() as u32).to_le_bytes());
        r.extend(data);
        r
    }
    fn log(bit: u8) -> Vec<u8> {
        [header(), record(bit)].concat()
    }
    #[test]
    fn both_states_and_multiple_banks() {
        for bit in [0, 1] {
            assert_eq!(parse(&log(bit)), Ok(bit == 1));
        }
        assert_eq!(parse(&log(2)), Err(Error::Format));
    }
    #[test]
    fn reject_mismatched_digest_and_duplicate() {
        let mut input = log(1);
        *input.last_mut().unwrap() = 0;
        assert_eq!(parse(&input), Err(Error::Digest));
        for bit in [0, 1] {
            assert_eq!(
                parse(&[log(1), record(bit)].concat()),
                Err(Error::Duplicate)
            );
        }
    }
    #[test]
    fn reject_truncation_and_trailing_junk() {
        let mut input = log(1);
        for end in 0..input.len() {
            assert!(parse(&input[..end]).is_err());
        }
        input.push(1);
        assert!(parse(&input).is_err());
        assert_eq!(parse(&vec![0; LIMIT + 1]), Err(Error::Size));
    }
    #[test]
    fn ignore_unrelated_events() {
        for offset in [0, 4, 72, 104] {
            let mut event = record(1);
            event[offset] ^= 1;
            assert_eq!(
                parse(&[header(), event.clone()].concat()),
                Err(Error::Missing)
            );
            assert_eq!(parse(&[header(), event, record(0)].concat()), Ok(false));
        }
    }
    #[test]
    fn structural_limits() {
        for offset in [0, 4, 8, 28, 32, 56, 62, 64, 66] {
            let mut data = log(1);
            data[offset] = 255;
            assert!(parse(&data).is_err(), "offset {offset}");
        }
        for offset in [8, 12, 34, 68, 88, 96] {
            let mut event = record(1);
            event[offset] = 255;
            assert!(parse(&[header(), event].concat()).is_err());
        }
    }
}
