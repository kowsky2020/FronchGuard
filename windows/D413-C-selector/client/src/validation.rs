//! Additional diagnostic evidence. Never an authorization decision.
use crate::diagnostic_tool::{Probe, run};
use crate::simulation::{Access, Sources};
use std::io::Write;

#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub enum DriverLoad {
    #[default]
    Unknown,
    Audit,
    Enforced([u16; 4]),
}
#[derive(Default, Debug)]
pub struct Validation {
    pub policy_hash: Option<[u8; 32]>,
    pub sources: Sources,
    pub guard: String,
    pub ci: Option<u8>,
    pub driver: DriverLoad,
}
fn hex(s: &str) -> Option<u32> {
    let digits = s.strip_prefix("0x")?;
    if digits.len() > 8 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}
fn load(row: &str) -> Option<DriverLoad> {
    let mut fields = row.split('|');
    if !fields
        .next()?
        .eq_ignore_ascii_case("{d2bda982-ccf6-4344-ac5b-0b44427b6816}")
    {
        return None;
    }
    let version = fields
        .next()?
        .split('.')
        .map(|part| {
            if part.len() > 5 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u16>().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let version: [u16; 4] = version.try_into().ok()?;
    if version == [0; 4] || hex(fields.next()?)? != 0 {
        return None;
    }
    let options = hex(fields.next()?)?;
    if hex(fields.next()?)? != 0 || fields.next().is_some() {
        return None;
    }
    // Microsoft App Control activation event 3099, bit address 16.
    Some(if options & (1 << 16) != 0 {
        DriverLoad::Audit
    } else {
        DriverLoad::Enforced(version)
    })
}
fn parse(data: &[u8]) -> Option<Validation> {
    let line = std::str::from_utf8(data).ok()?.trim();
    if line.lines().count() != 1 || line.matches(';').count() != 1 {
        return None;
    }
    let (guard, event) = line.split_once(';')?;
    let failure = |code: &str| match Access::parse(code) {
        Some(v) if !matches!(v, Access::Read | Access::Skipped) => v,
        _ => Access::Invalid,
    };
    let mut sources = Sources {
        tool: Access::Read,
        ..Default::default()
    };
    let (guard, ci) = if let Some(reason) = guard.strip_prefix('!') {
        sources.guard = failure(reason);
        ("", "")
    } else {
        if guard.matches('|').count() != 3 {
            return None;
        }
        sources.guard = Access::Read;
        guard.rsplit_once('|')?
    };
    let ci = match ci {
        "0" => Some(0),
        "1" => Some(1),
        "2" => Some(2),
        _ => None,
    };
    if sources.guard == Access::Read && (ci.is_none() || !crate::vbs_security::valid_guard(guard)) {
        sources.guard = Access::Invalid;
    }
    let (event, hash) = event.split_once('@').unwrap_or((event, ""));
    let driver = load(event).unwrap_or_default();
    let policy_hash = if matches!(driver, DriverLoad::Enforced(_))
        && hash.len() == 64
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut digest = [0u8; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(digest)
    } else {
        None
    };
    if let Some(reason) = event.strip_prefix("!BOOT_") {
        sources.boot = failure(reason);
    } else {
        sources.boot = Access::Read;
        sources.event = if let Some(reason) = event.strip_prefix('!') {
            failure(reason)
        } else if driver == DriverLoad::Unknown {
            Access::Invalid
        } else {
            Access::Read
        };
    }
    Some(Validation {
        policy_hash,
        sources,
        guard: guard.to_owned(),
        ci,
        driver,
    })
}
fn probe(
    mut read: impl FnMut() -> Result<Vec<u8>, &'static str>,
    cancelled: impl Fn() -> bool,
) -> Validation {
    let mut result = read();
    // Only an outer timeout discards the entire frame. Never replace partial
    // results or retry a denied provider, and never combine different attempts.
    let retried = matches!(result, Err("TIEMPO_AGOTADO")) && !cancelled();
    if retried {
        result = read();
    }
    let mut evidence = match result.as_ref().ok().and_then(|data| parse(data)) {
        Some(v) => v,
        None => {
            let tool = match result {
                Err("TIEMPO_AGOTADO") => Access::Timeout,
                Err("DIRECTORIO_SISTEMA" | "HERRAMIENTA_INACCESIBLE") => Access::Unavailable,
                Ok(_) | Err("FORMATO" | "SIN_SALIDA") => Access::Invalid,
                _ => Access::Error,
            };
            Validation {
                sources: Sources {
                    tool,
                    ..Default::default()
                },
                ..Default::default()
            }
        }
    };
    evidence.sources.retried = retried;
    evidence
}
pub fn collect(cancelled: impl Fn() -> bool) -> Validation {
    let evidence = probe(|| run(Probe::Validation), cancelled);
    let _ = writeln!(
        std::io::stdout(),
        "FG K1.8 CI_POLICY={:?} DRIVER_3099={:?}",
        evidence.ci,
        evidence.driver
    );
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROW: &str =
        "2|2|2|2;{d2bda982-ccf6-4344-ac5b-0b44427b6816}|10.0.29545.0|0x0|0x80880200|0x0";
    #[test]
    fn diagnostic_failures_are_independent_and_never_retried() {
        for (text, guard, boot, event) in [
            (
                "!DENIED;!BOOT_DENIED",
                Access::Denied,
                Access::Denied,
                Access::Skipped,
            ),
            (
                "!UNAVAILABLE;!ABSENT",
                Access::Unavailable,
                Access::Read,
                Access::Absent,
            ),
            (
                "2|2|2|2;!DENIED",
                Access::Read,
                Access::Read,
                Access::Denied,
            ),
            (
                "2|2|2|2;!TIMEOUT",
                Access::Read,
                Access::Read,
                Access::Timeout,
            ),
            (
                "!TIMEOUT;!BOOT_INVALID",
                Access::Timeout,
                Access::Invalid,
                Access::Skipped,
            ),
            (
                "!private;!BOOT_READ",
                Access::Invalid,
                Access::Invalid,
                Access::Skipped,
            ),
            (
                "2|2|x|2;invalid",
                Access::Invalid,
                Access::Read,
                Access::Invalid,
            ),
        ] {
            let mut calls = 0;
            let v = probe(
                || {
                    calls += 1;
                    Ok(text.as_bytes().to_vec())
                },
                || false,
            );
            assert_eq!(calls, 1);
            assert_eq!(
                v.sources,
                Sources {
                    tool: Access::Read,
                    guard,
                    boot,
                    event,
                    retried: false
                }
            );
            assert_eq!(v.driver, DriverLoad::Unknown);
            if guard == Access::Read {
                assert_eq!(v.ci, Some(2));
            }
        }
        let (_, event) = ROW.split_once(';').unwrap();
        let v = parse(format!("!DENIED;{event}").as_bytes()).unwrap();
        assert_eq!(v.ci, None);
        assert_eq!(v.driver, DriverLoad::Enforced([10, 0, 29545, 0]));
    }
    #[test]
    fn only_whole_timeout_retries_once_unless_cancelled() {
        for cancelled in [true, false] {
            for recover in [true, false] {
                let mut calls = 0;
                let v = probe(
                    || {
                        calls += 1;
                        if calls == 2 && recover {
                            Ok(ROW.as_bytes().to_vec())
                        } else {
                            Err("TIEMPO_AGOTADO")
                        }
                    },
                    || cancelled,
                );
                assert_eq!(calls, if cancelled { 1 } else { 2 });
                assert_eq!(v.sources.retried, !cancelled);
                if recover && !cancelled {
                    assert_eq!(v.sources.tool, Access::Read);
                    assert_eq!(v.ci, Some(2));
                    assert_eq!(v.driver, DriverLoad::Enforced([10, 0, 29545, 0]));
                } else {
                    assert_eq!(v.sources.tool, Access::Timeout);
                    assert_eq!(v.sources.guard, Access::Skipped);
                    assert_eq!(v.ci, None);
                }
            }
        }
        for (input, expected) in [
            (Err("HERRAMIENTA_INACCESIBLE"), Access::Unavailable),
            (Ok(b"bad".to_vec()), Access::Invalid),
            (Err("CONSULTA_FALLIDA"), Access::Error),
        ] {
            let mut one = Some(input);
            let v = probe(|| one.take().unwrap(), || false);
            assert_eq!(v.sources.tool, expected);
            assert!(!v.sources.retried);
        }
    }
    #[test]
    fn hash_requires_an_enforced_event_and_exact_hex() {
        let hex = "aB".repeat(32);
        let read = |s: &str| parse(s.as_bytes()).unwrap().policy_hash;
        assert_eq!(read(&format!("{ROW}@{hex}")), Some([0xab; 32]));
        for s in [
            ROW.to_string(),
            format!("{ROW}@{hex}0"),
            format!("{ROW}@{hex}@{hex}"),
            format!("{ROW}@{}", "ZZ".repeat(32)),
            format!("{}@{hex}", ROW.replace("8088", "8089")),
            format!("{}@{hex}", ROW.replace("d2bd", "0000")),
        ] {
            assert_eq!(read(&s), None);
        }
    }
    #[test]
    fn activation() {
        let r = parse(ROW.as_bytes()).unwrap();
        assert_eq!(r.guard, "2|2|2");
        assert_eq!(r.ci, Some(2));
        assert_eq!(r.driver, DriverLoad::Enforced([10, 0, 29545, 0]));
        assert_eq!(
            parse(ROW.replace("8088", "8089").as_bytes())
                .unwrap()
                .driver,
            DriverLoad::Audit
        );
    }
    #[test]
    fn reject_wrong_or_incomplete_event() {
        for input in [
            ROW.replace("d2bd", "0000"),
            ROW.replace("29545", "bad"),
            ROW.replace("10.0.", "+10.0."),
            ROW.replace("29545", "65536"),
            ROW.replace("0x0", "0x+0"),
            ROW.replace("8088", "08088"),
            ROW.replace("0x0", "0x1"),
            ROW.replace("8088", "ZZZZ"),
            format!("{ROW}|extra"),
        ] {
            assert_eq!(parse(input.as_bytes()).unwrap().driver, DriverLoad::Unknown);
        }
    }
    #[test]
    fn partial_access_keeps_only_available_evidence() {
        let (guard, event) = ROW.split_once(';').unwrap();
        for has_guard in [false, true] {
            for has_event in [false, true] {
                let data = format!(
                    "{};{}",
                    if has_guard { guard } else { "|||" },
                    if has_event { event } else { "-" }
                );
                let v = parse(data.as_bytes()).unwrap();
                assert_eq!(v.guard, if has_guard { "2|2|2" } else { "||" });
                assert_eq!(v.ci, has_guard.then_some(2));
                assert_eq!(
                    v.driver,
                    if has_event {
                        DriverLoad::Enforced([10, 0, 29545, 0])
                    } else {
                        DriverLoad::Unknown
                    }
                );
            }
        }
    }
    #[test]
    fn no_fabricated_evidence() {
        assert!(parse(ROW.repeat(2).as_bytes()).is_none());
        let r = parse(b"|||;-").unwrap();
        assert_eq!(r.ci, None);
        assert_eq!(r.driver, DriverLoad::Unknown);
    }
}
