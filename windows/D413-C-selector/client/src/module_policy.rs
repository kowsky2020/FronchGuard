//! Local compatibility policy. Never change WinTrust evidence or session authorization.
use super::{ir, lr};
use crate::{integrity::GOLD_LAB_MANIFEST, signature::Signature};
use std::{collections::BTreeMap, io};

const DLL: &str = "vstdlib_d.dll";
const SHA256: &str = "ca4e31e7e7706be102230b8aeba5385e085a4dbea29c0ce352a134c4fd50bf8b";
const SIZE: u64 = 320_288;
const ACCEPTED: &str = "ACCEPTED_GOLD_SIGNED_PROFILE";

// rel comes from the exact signed path lookup, not the loader's basename.
pub(super) fn gold_candidate(
    report: &ir::Report,
    rel: &str,
    outcome: &str,
    len: u64,
    hash: &str,
    sig: &Signature,
) -> bool {
    rel == DLL
        && outcome == "DISK_MATCH"
        && report.profile == ir::GOLD
        && report.reference == ir::SIGNED
        && report.counts == [16, 0, 0, 0]
        && Some(report.manifest) == ir::parse_hex(GOLD_LAB_MANIFEST)
        && len == SIZE
        && hash == SHA256
        && sig.embedded_digest_mismatch()
}

// A gap or unexpected profile namesake makes the closing report unavailable.
pub(super) fn accept_gold(loaded: &lr::Report) -> bool {
    loaded.stage == lr::OBSERVED
        && loaded.profile == ir::GOLD
        && loaded.valid()
        && Some(loaded.manifest) == ir::parse_hex(GOLD_LAB_MANIFEST)
        && matches!(loaded.counts, [16, 1..=16, _, 0, 0, _, 0])
}

pub(super) fn mark_accepted(counts: &mut BTreeMap<&'static str, usize>) -> io::Result<()> {
    let count = counts.get("HASH_MISMATCH").copied().unwrap_or(0);
    match count {
        0 => return Err(io::Error::other("missing signature observation")),
        1 => {
            counts.remove("HASH_MISMATCH");
        }
        _ => {
            counts.insert("HASH_MISMATCH", count - 1);
        }
    }
    counts.insert(ACCEPTED, 1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> ir::Report {
        ir::Report {
            sample: 1,
            age_secs: 0,
            profile: ir::GOLD,
            reference: ir::SIGNED,
            manifest: ir::parse_hex(GOLD_LAB_MANIFEST).unwrap(),
            counts: [16, 0, 0, 0],
        }
    }
    fn mismatch() -> Signature {
        Signature {
            status: "HASH_MISMATCH",
            source: "EMBEDDED",
            code: 0x80096010,
            signer: String::new(),
        }
    }
    #[test]
    fn only_reviewed_gold_binary() {
        let r = report();
        let s = mismatch();
        let accepts = |report: &ir::Report, sig: &Signature| {
            gold_candidate(report, DLL, "DISK_MATCH", SIZE, SHA256, sig)
        };
        assert!(accepts(&r, &s));
        for other in [
            ir::Report {
                profile: ir::STEAM,
                ..r
            },
            ir::Report {
                reference: ir::OBSERVED,
                ..r
            },
            ir::Report {
                manifest: [1; 32],
                ..r
            },
            ir::Report {
                counts: [15, 1, 0, 0],
                ..r
            },
        ] {
            assert!(!accepts(&other, &s));
        }
        for other in [
            Signature {
                source: "CATALOG",
                ..mismatch()
            },
            Signature {
                code: 0x800b010c,
                ..mismatch()
            },
            Signature {
                status: "NOT_VERIFIED",
                ..mismatch()
            },
        ] {
            assert!(!accepts(&r, &other));
        }
        for (name, outcome, len, hash) in [
            ("other/vstdlib_d.dll", "DISK_MATCH", SIZE, SHA256),
            ("vstdlib.dll", "DISK_MATCH", SIZE, SHA256),
            (DLL, "INCOMPLETE", SIZE, SHA256),
            (DLL, "DISK_DIFFERENT", SIZE, SHA256),
            (DLL, "DISK_MATCH", SIZE + 1, SHA256),
            (DLL, "DISK_MATCH", SIZE, GOLD_LAB_MANIFEST),
        ] {
            assert!(!gold_candidate(&r, name, outcome, len, hash, &s));
        }
    }
    #[test]
    fn requires_stable_observation() {
        let r = lr::Report {
            stage: lr::OBSERVED,
            profile: ir::GOLD,
            age_secs: 0,
            manifest: report().manifest,
            counts: [16, 16, 16, 0, 0, 0, 0],
        };
        assert!(accept_gold(&r));
        assert!(!accept_gold(&lr::Report::unavailable(ir::GOLD)));
        for counts in [
            [16, 16, 16, 0, 0, 0, 1],
            [16, 16, 15, 0, 1, 0, 0],
            [16, 16, 15, 1, 0, 0, 0],
            [16, 0, 0, 0, 0, 16, 0],
        ] {
            assert!(!accept_gold(&lr::Report { counts, ..r }));
        }
    }
    #[test]
    fn preserves_unrelated_failures() {
        for n in [1, 2] {
            let mut counts = BTreeMap::from([("HASH_MISMATCH", n), ("REVOKED", 1)]);
            mark_accepted(&mut counts).unwrap();
            assert_eq!(counts.get("HASH_MISMATCH").copied().unwrap_or(0), n - 1);
            assert_eq!(counts["REVOKED"], 1);
            assert_eq!(counts[ACCEPTED], 1);
        }
    }
}
