//! D3. These fixed-width claims are carried inside the existing mTLS heartbeat.
//! A client statement is not remote attestation.
use std::io::{self, Read, Write};
pub const VERSION: u32 = 9;
pub const WINDOWS: u8 = 0xff;
pub const STARTING: u8 = 0;
pub const CURRENT: u8 = 1;
pub const MEMORY: u8 = 2;
pub const MODULE: u8 = 3;
pub const STALE: u8 = 4;
pub const PARTIAL: u8 = 5;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    pub windows: u8,
    pub runtime: u8,
}
impl Evidence {
    pub fn read(r: &mut impl Read) -> io::Result<Self> {
        let mut b = [0; 2];
        r.read_exact(&mut b)?;
        if b[1] > PARTIAL {
            return Err(invalid());
        }
        Ok(Self {
            windows: b[0],
            runtime: b[1],
        })
    }
    pub fn write(self, w: &mut impl Write) -> io::Result<()> {
        if self.runtime > PARTIAL {
            return Err(invalid());
        }
        w.write_all(&[self.windows, self.runtime])?;
        w.flush()
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "D3 invalid evidence or decision",
    )
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Decision {
    Pending,
    Ready,
    Windows,
    Profile,
    Loaded,
    Memory,
    Module,
    Timeout,
    Continuity,
    Invalid,
}
impl Decision {
    pub fn read(r: &mut impl Read, bound: bool) -> io::Result<Self> {
        use Decision::*;
        let mut b = [0];
        r.read_exact(&mut b)?;
        let d = *[
            Pending, Ready, Windows, Profile, Loaded, Memory, Module, Timeout, Continuity, Invalid,
        ]
        .get(b[0] as usize)
        .ok_or_else(invalid)?;
        if d == Ready && !bound {
            return Err(invalid());
        }
        Ok(d)
    }
    pub fn denied(self) -> bool {
        !matches!(self, Self::Pending | Self::Ready)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_evidence() {
        for runtime in 0..=255 {
            let mut data = vec![];
            let e = Evidence {
                windows: 255,
                runtime,
            };
            assert_eq!(e.write(&mut data).is_ok(), runtime <= PARTIAL);
            if runtime <= PARTIAL {
                assert_eq!(Evidence::read(&mut data.as_slice()).unwrap(), e);
            } else {
                assert!(Evidence::read(&mut &[255, runtime][..]).is_err());
            }
        }
        assert!(Evidence::read(&mut &[255][..]).is_err());
    }
    #[test]
    fn no_grant_without_binding() {
        for i in 0..=255 {
            assert_eq!(Decision::read(&mut &[i][..], true).is_ok(), i <= 9);
        }
        assert!(Decision::read(&mut &[1][..], false).is_err());
        assert!(Decision::read(&mut &[][..], true).is_err());
    }
}
