pub mod loaded_report;
pub mod resource_report;
pub mod integrity_report;
use std::io::{self, Read, Write};
use std::time::Duration;

pub const PRODUCT_NAME: &str = "FronchGuard";
pub const CLIENT_VERSION: &str = "0.1.2";
pub const PROTOCOL_VERSION: u32 = 2;
// Version 3 extends the heartbeat with bounded UDP-port telemetry. Version 2 remains supported.
pub const NATIVE_PROTOCOL_VERSION: u32 = 3;
// v4: dedicated path-proof diagnostic, never a legacy pair.
pub const PROOF_PROTOCOL_VERSION: u32 = 4;
// v5: same TLS heartbeat layout, but a session/sequence-bound UDP request is required.
pub const PROOF_REQUEST_VERSION: u32 = 5;
pub const PROBE_LABEL: &[u8] = b"EXPORTER-FronchGuard-LAB-udp-request-v1";
pub const PROBE_LEN: usize = 70;
pub fn probe_packet(tag: [u8;16]) -> [u8;PROBE_LEN] {
    let mut packet = [0u8;PROBE_LEN];
    packet[..6].copy_from_slice(b"FGP5\0\x01");
    packet[6..22].copy_from_slice(&tag);
    packet
}
pub fn is_proof_version(version: u32) -> bool {
    matches!(version, PROOF_PROTOCOL_VERSION | PROOF_REQUEST_VERSION)
}
pub const PROOF_UDP_PORT: u16 = 27024;
pub const PROOF_RELAY_PORT: u16 = 27029;
pub const PROOF_LABEL: &[u8] = b"EXPORTER-FronchGuard-LAB-path-v1";
pub fn proof_context(id: &str, nonce: &str) -> Option<Vec<u8>> {
    if !valid_code(id) || !valid_code(nonce) { return None; }
    Some([id.as_bytes(), nonce.as_bytes()].concat())
}
pub fn hex16(bytes: [u8;16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
}
pub const MAX_UDP_PORTS: usize = 16;
pub fn write_udp_ports(w: &mut impl Write, ports: &[u16]) -> io::Result<()> {
    if ports.len() > MAX_UDP_PORTS || ports.contains(&0) || ports.windows(2).any(|p| p[0] >= p[1]) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid UDP ports"));
    }
    w.write_all(&[ports.len() as u8])?;
    for p in ports { w.write_all(&p.to_be_bytes())?; }
    w.flush()
}
pub fn read_udp_ports(r: &mut impl Read) -> io::Result<Vec<u16>> {
    let n = read_status(r)? as usize;
    if n > MAX_UDP_PORTS { return Err(io::Error::new(io::ErrorKind::InvalidData, "too many UDP ports")); }
    let mut ports = Vec::with_capacity(n);
    for _ in 0..n { let mut b=[0;2]; r.read_exact(&mut b)?; ports.push(u16::from_be_bytes(b)); }
    if ports.contains(&0) || ports.windows(2).any(|p| p[0] >= p[1]) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid UDP ports"));
    }
    Ok(ports)
}
#[cfg(test)]
mod native_wire_tests {
    use super::*;
    #[test] fn roundtrip() { let mut b=Vec::new(); write_udp_ports(&mut b,&[27005,27006]).unwrap(); assert_eq!(read_udp_ports(&mut b.as_slice()).unwrap(),vec![27005,27006]); }
    #[test] fn reject_invalid() { assert!(read_udp_ports(&mut &[17][..]).is_err()); assert!(read_udp_ports(&mut &[1,0][..]).is_err()); assert!(read_udp_ports(&mut &[2,0,1,0,1][..]).is_err()); assert!(write_udp_ports(&mut Vec::new(),&[0]).is_err()); }
}

pub const AUTH_PORT: u16 = 27021;
pub const GAME_PORT: u16 = 27020;
pub const GATE_PORT: u16 = 27022;
pub const PAIR_LEN: usize = 32;
pub const PAIR_NONE: u8 = 0;
pub const PAIR_OK: u8 = 1;
pub const PAIR_DENIED: u8 = 2;
pub fn valid_code(code: &str) -> bool {
    code.len() == PAIR_LEN && code.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn write_pair(w: &mut impl Write, code: Option<&str>) -> io::Result<()> {
    match code {
        None => w.write_all(&[0])?,
        Some(c) if valid_code(c) => { w.write_all(&[1])?; w.write_all(c.as_bytes())?; }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pair code")),
    }
    w.flush()
}
pub fn read_pair(r: &mut impl Read) -> io::Result<Option<String>> {
    match read_status(r)? {
        0 => Ok(None),
        1 => {
            let mut bytes = [0; PAIR_LEN]; r.read_exact(&mut bytes)?;
            let code = String::from_utf8(bytes.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pair code"))?;
            if valid_code(&code) { Ok(Some(code)) } else { Err(io::Error::new(io::ErrorKind::InvalidData, "invalid pair code")) }
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid pair flag")),
    }
}
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(20);
pub const AUTH_GRACE_PERIOD: Duration = Duration::from_secs(15);
pub const ACCEPTED: u8 = 1;
pub const REJECTED: u8 = 2;
pub const BUSY: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState { Pending, Authorized, Expired, Rejected, Disconnected }
pub fn heartbeat_is_fresh(elapsed: Duration) -> bool { elapsed < SESSION_TIMEOUT }
pub fn protocol_is_supported(version: u32) -> bool { version == PROTOCOL_VERSION || version == NATIVE_PROTOCOL_VERSION || version == integrity_report::VERSION || version == resource_report::VERSION || version == loaded_report::VERSION || is_proof_version(version) }
pub fn sequence_is_next(last: u64, received: u64) -> bool { last.checked_add(1) == Some(received) }
pub fn write_version(w: &mut impl Write, version: u32) -> io::Result<()> {
    w.write_all(&version.to_be_bytes())?; w.flush()
}
pub fn read_version(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0; 4]; r.read_exact(&mut b)?; Ok(u32::from_be_bytes(b))
}
pub fn write_status(w: &mut impl Write, status: u8) -> io::Result<()> {
    w.write_all(&[status])?; w.flush()
}
pub fn read_status(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0; 1]; r.read_exact(&mut b)?; Ok(b[0])
}
pub fn write_sequence(w: &mut impl Write, seq: u64) -> io::Result<()> {
    w.write_all(&seq.to_be_bytes())?; w.flush()
}
pub fn read_sequence(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0; 8]; r.read_exact(&mut b)?; Ok(u64::from_be_bytes(b))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn fresh_heartbeat() { assert!(heartbeat_is_fresh(Duration::from_secs(5))); }
    #[test] fn expired_heartbeat() { assert!(!heartbeat_is_fresh(Duration::from_secs(20))); }
    #[test] fn compatible_protocol() { assert!(protocol_is_supported(2)); }
    #[test] fn incompatible_protocol() { assert!(!protocol_is_supported(1)); }
    #[test] fn sequence_order() { assert!(sequence_is_next(0, 1)); assert!(sequence_is_next(1, 2)); }
    #[test] fn sequence_replay() { assert!(!sequence_is_next(4, 4)); assert!(!sequence_is_next(4, 3)); }
    #[test] fn sequence_skip() { assert!(!sequence_is_next(4, 6)); }
    #[test] fn sequence_overflow() { assert!(!sequence_is_next(u64::MAX, 0)); }
    #[test] fn wire_roundtrip() {
        let mut b = Vec::new(); write_version(&mut b, PROTOCOL_VERSION).unwrap();
        write_status(&mut b, ACCEPTED).unwrap(); write_sequence(&mut b, 42).unwrap();
        let mut r = b.as_slice(); assert_eq!(read_version(&mut r).unwrap(), PROTOCOL_VERSION);
        assert_eq!(read_status(&mut r).unwrap(), ACCEPTED);
        assert_eq!(read_sequence(&mut r).unwrap(), 42); assert!(r.is_empty());
    }
    #[test] fn pair_roundtrip() {
        let code = "0123456789abcdef0123456789abcdef";
        let mut b = Vec::new(); write_pair(&mut b, Some(code)).unwrap(); write_pair(&mut b, None).unwrap();
        let mut r = b.as_slice(); assert_eq!(read_pair(&mut r).unwrap().as_deref(), Some(code)); assert_eq!(read_pair(&mut r).unwrap(), None);
    }
    #[test] fn pair_invalid() {
        assert!(write_pair(&mut Vec::new(), Some("bad")).is_err());
        assert!(read_pair(&mut &[1, 2][..]).is_err()); assert!(read_pair(&mut &[9][..]).is_err());
    }
    #[test] fn truncated_frame() { assert!(read_sequence(&mut &[1,2,3][..]).is_err()); }
}

#[cfg(test)]
mod proof_wire_tests {
    use super::*;
    #[test] fn context_and_versions() {
        let a="11111111111111111111111111111111";
        let b="22222222222222222222222222222222";
        assert_eq!(proof_context(a,b).unwrap(),[a.as_bytes(),b.as_bytes()].concat());
        assert_ne!(proof_context(a,b),proof_context(b,a));
        assert!(proof_context("bad",b).is_none());
        assert_eq!(hex16([0xab;16]),"abababababababababababababababab");
        for v in [2,3,4,5] { assert!(protocol_is_supported(v)); }
    }
}

#[cfg(test)]
mod request_wire_tests {
    use super::*;
    #[test] fn probe_shape_and_tags() {
        let a=probe_packet([0x42;16]);
        assert_eq!(a.len(),70);
        assert_eq!(&a[..6],b"FGP5\0\x01");
        assert_eq!(&a[6..22],&[0x42;16]);
        assert!(a[22..].iter().all(|x| *x==0));
        assert_ne!(a,probe_packet([0x43;16]));
        assert!(is_proof_version(4) && is_proof_version(5));
        assert!(!is_proof_version(3));
    }
}

pub mod admission;
