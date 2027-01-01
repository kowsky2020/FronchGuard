//! Validate the complete v8 reply before changing any local session state.
use fronchguard_protocol::{
    self as fg, integrity_report as ir, loaded_report as lr, resource_report as rr,
};
use std::{
    io::{self, Read},
    time::Duration,
};

pub(super) struct Request {
    pub seq: u64,
    pub pairing: bool,
    pub paired: bool,
    pub integrity: bool,
    pub resources: bool,
    pub loaded: bool,
}
#[derive(Debug)]
pub(super) struct Ack {
    pub pair: u8,
    pub bound: bool,
    pub integrity: u8,
    pub resources: u8,
    pub loaded: u8,
}
fn valid(sent: bool, code: u8, none: u8, ok: u8, rejected: u8) -> bool {
    if sent {
        code == ok || code == rejected
    } else {
        code == none
    }
}
pub(super) fn fresh(elapsed: Duration) -> io::Result<()> {
    if fg::heartbeat_is_fresh(elapsed) {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::TimedOut, "expired session"))
    }
}
impl Request {
    pub fn read(&self, r: &mut impl Read) -> io::Result<Ack> {
        let seq = fg::read_sequence(r)?;
        let mut rest = [0u8; 5];
        r.read_exact(&mut rest)?;
        let [pair, integrity, resources, binding, loaded] = rest;
        let allowed_pair = if self.pairing {
            matches!(pair, fg::PAIR_OK | fg::PAIR_DENIED)
        } else {
            pair == fg::PAIR_NONE
        };
        let bound = binding == 1;
        if seq == 0
            || seq != self.seq
            || !allowed_pair
            || binding > 1
            || (self.paired && self.pairing)
            || (bound && !self.paired && pair != fg::PAIR_OK)
            || (!self.paired && (self.integrity || self.resources || self.loaded))
            || !valid(
                self.integrity,
                integrity,
                ir::ACK_NONE,
                ir::ACK_RECORDED,
                ir::ACK_REJECTED,
            )
            || !valid(
                self.resources,
                resources,
                rr::ACK_NONE,
                rr::ACK_RECORDED,
                rr::ACK_REJECTED,
            )
            || !valid(
                self.loaded,
                loaded,
                lr::ACK_NONE,
                lr::ACK_RECORDED,
                lr::ACK_REJECTED,
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inconsistent session reply",
            ));
        }
        Ok(Ack {
            pair,
            bound,
            integrity,
            resources,
            loaded,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn frame(seq: u64, tail: [u8; 5]) -> Vec<u8> {
        let mut bytes = seq.to_be_bytes().to_vec();
        bytes.extend(tail);
        bytes
    }
    fn request() -> Request {
        Request {
            seq: 1,
            paired: false,
            pairing: true,
            integrity: false,
            resources: false,
            loaded: false,
        }
    }
    #[test]
    fn complete_before_commit() {
        let data = frame(1, [fg::PAIR_OK, 0, 0, 1, 0]);
        for i in 0..data.len() {
            assert!(request().read(&mut &data[..i]).is_err());
        }
        assert!(request().read(&mut data.as_slice()).unwrap().bound);
        for i in [7, 8, 9, 10, 11, 12] {
            let mut altered = data.clone();
            altered[i] = 255;
            assert!(request().read(&mut altered.as_slice()).is_err());
        }
    }
    #[test]
    fn wrong_session_or_unsolicited_ack() {
        for tail in [
            [fg::PAIR_DENIED, 0, 0, 1, 0],
            [fg::PAIR_NONE, 0, 0, 1, 0],
            [fg::PAIR_OK, 0, 1, 1, 0],
        ] {
            assert!(request().read(&mut frame(1, tail).as_slice()).is_err());
        }
        assert!(
            request()
                .read(&mut frame(2, [1, 0, 0, 1, 0]).as_slice())
                .is_err()
        );
        assert!(fresh(fg::SESSION_TIMEOUT - Duration::from_millis(1)).is_ok());
        assert!(fresh(fg::SESSION_TIMEOUT).is_err());
    }
    #[test]
    fn rejection_is_diagnostic() {
        let r = Request {
            paired: true,
            pairing: false,
            resources: true,
            loaded: true,
            integrity: true,
            ..request()
        };
        for bound in [0, 1] {
            let a = r
                .read(&mut frame(1, [0, 2, 2, bound, 2]).as_slice())
                .unwrap();
            assert_eq!(a.bound, bound == 1);
        }
        assert!(r.read(&mut frame(1, [0, 1, 0, 1, 1]).as_slice()).is_err());
    }
}
