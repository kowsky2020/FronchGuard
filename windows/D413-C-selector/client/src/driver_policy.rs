//! K1.5. Evidence for the Windows inbox driver policy, never a session decision.
use crate::{
    diagnostic_tool::{self, Probe},
    security_events::{Event, record},
};
use std::{io::Write, time::Instant};
use windows_sys::{
    Win32::System::{
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        SystemInformation::{
            OSVERSIONINFOEXW, VER_PRODUCT_TYPE, VerSetConditionMask, VerifyVersionInfoW,
        },
        SystemServices::{VER_EQUAL, VER_NT_WORKSTATION},
        WindowsProgramming::{
            CODEINTEGRITY_OPTION_ENABLED as KMCI,
            CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED as AUDIT,
            CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED as HVCI,
        },
    },
    core::w,
};

fn setting(status: u32, size: u32, value: u32) -> Option<bool> {
    match (status, size, value) {
        (0, 4, 0) => Some(false),
        (0, 4, 1) => Some(true),
        _ => None,
    }
}
fn configured() -> Option<bool> {
    let mut value = 0u32;
    let mut size = 4;
    // SAFETY: static terminated strings and a writable DWORD of the supplied length.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Control\\CI\\Config"),
            w!("VulnerableDriverBlocklistEnable"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    setting(status, size, value)
}
// Restrict inference to Windows clients. Failure never confirms a client.
fn workstation() -> bool {
    let mut info = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        wProductType: VER_NT_WORKSTATION as u8,
        ..Default::default()
    };
    // SAFETY: only wProductType is selected. No OS version comparison.
    unsafe {
        let mask = VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL as u8);
        VerifyVersionInfoW(&mut info, VER_PRODUCT_TYPE, mask) != 0
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
enum Policy {
    Active(u64),
    Inactive,
    Unknown(&'static str),
}
fn parse(data: &[u8]) -> Policy {
    let text = std::str::from_utf8(data).unwrap_or("").trim();
    match text {
        "DENIED" => Policy::Unknown("PERMISOS"),
        "UNAVAILABLE" => Policy::Unknown("SIN_CITOOL"),
        "ABSENT" => Policy::Unknown("NO_IDENTIFICADA"),
        "DUPLICATE" => Policy::Unknown("DUPLICADA"),
        "FAILED" => Policy::Unknown("CONSULTA_FALLIDA"),
        "INACTIVE" => Policy::Inactive,
        _ => match text
            .strip_prefix("ACTIVE|")
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
        {
            Some(v) if v > 0 => Policy::Active(v),
            _ => Policy::Unknown("FORMATO_O_IDENTIDAD"),
        },
    }
}

#[derive(Debug, PartialEq, Copy, Clone)]
enum Evidence {
    Loaded,
    Audit,
    Reported,
    Inferred,
    Conflict,
    Unknown,
}
fn evaluate(policy: Policy, client: bool, bits: Option<u32>, cfg: Option<bool>) -> Evidence {
    let inferred = client && bits.is_some_and(|b| b & (KMCI | HVCI | AUDIT) == (KMCI | HVCI));
    match policy {
        Policy::Active(_) => Evidence::Reported,
        Policy::Inactive if inferred => Evidence::Conflict,
        Policy::Inactive => Evidence::Unknown,
        Policy::Unknown("DUPLICADA") => Evidence::Conflict,
        Policy::Unknown(_) if inferred && cfg != Some(false) => Evidence::Inferred,
        _ => Evidence::Unknown,
    }
}

use crate::validation::{DriverLoad, Validation};
// Microsoft Download Center 108667. Equality confirms only this published
// revision, never that the OS copy contains every rule or is the latest.
const REFERENCE: [u16; 4] = [10, 0, 29545, 0];
fn loaded_code(driver: DriverLoad, date: u32) -> &'static str {
    use crate::windows_updates::{END_EXCLUSIVE, START};
    match driver {
        DriverLoad::Enforced(_) if date >= END_EXCLUSIVE => "EXPIRED",
        DriverLoad::Enforced(_) if date < START => "UNKNOWN",
        DriverLoad::Enforced(REFERENCE) => "MATCHED",
        DriverLoad::Enforced(_) => "OTHER_VERSION",
        _ => "UNKNOWN",
    }
}

fn packed_version(parts: [u16; 4]) -> u64 {
    parts
        .into_iter()
        .fold(0, |word, part| (word << 16) | u64::from(part))
}
const MAX_POLICY: u64 = 4 * 1024 * 1024;
fn compare_file(input: impl std::io::Read, expected: [u8; 32]) -> Option<bool> {
    use std::io::Read;
    let mut bytes = Vec::new();
    input.take(MAX_POLICY + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_POLICY {
        return None;
    }
    Some(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref() == expected)
}
fn system_policy(expected: [u8; 32]) -> Option<bool> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const REPARSE: u32 = 0x400;
    const OPEN_REPARSE: u32 = 0x00200000;
    let dir = diagnostic_tool::system_dir().ok()?.join("CodeIntegrity");
    if dir.symlink_metadata().ok()?.file_attributes() & REPARSE != 0 {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE)
        .open(dir.join("driversipolicy.p7b"))
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.file_attributes() & REPARSE != 0 || m.len() > MAX_POLICY {
        return None;
    }
    compare_file(f, expected)
}
fn bound_code(
    v: &Validation,
    date: u32,
    file: impl FnOnce([u8; 32]) -> Option<bool>,
    live: impl FnOnce() -> Policy,
) -> &'static str {
    let code = loaded_code(v.driver, date);
    if code != "MATCHED" {
        return code;
    }
    match v.policy_hash.and_then(file) {
        None => "FILE_UNKNOWN",
        Some(false) => "FILE_CHANGED",
        Some(true) => match live_code(v.driver, date, live) {
            "ACTIVE_MATCH" => "FILE_ACTIVE",
            "LIVE_DENIED" => "FILE_DENIED",
            code => code,
        },
    }
}
fn live_code(driver: DriverLoad, date: u32, read: impl FnOnce() -> Policy) -> &'static str {
    // Only compare a corroborated load with a current, signed system policy.
    let code = loaded_code(driver, date);
    if code != "MATCHED" {
        return code;
    }
    match read() {
        Policy::Active(v) if v == packed_version(REFERENCE) => "ACTIVE_MATCH",
        Policy::Inactive | Policy::Active(_) | Policy::Unknown("DUPLICADA" | "NO_IDENTIFICADA") => {
            "CONFLICT"
        }
        Policy::Unknown("PERMISOS") => "LIVE_DENIED",
        Policy::Unknown("TIEMPO_AGOTADO") => "LIVE_TIMEOUT",
        Policy::Unknown(_) => "LOAD_ONLY",
    }
}
// The Windows client enforces the blocklist with running HVCI. This path is
// limited to a matching current-boot load, policy hash and supported revision.
// A contrary direct reading, a refresh or a timeout must never take this path.
fn corroborated_blocklist(code:&'static str,evidence:Evidence,ci:&str)->&'static str{
    if code=="FILE_DENIED" && evidence==Evidence::Loaded && matches!(ci,"NATIVE_CI"|"ON"){
        "HVCI_BLOCKLIST"
    }else{code}
}
#[test]
fn d3_blocklist_requires_correlated_evidence(){
    for code in ["CONFLICT","FILE_CHANGED","FILE_UNKNOWN","LIVE_TIMEOUT","OTHER_VERSION","EXPIRED","LOAD_ONLY"]{
        assert_eq!(corroborated_blocklist(code,Evidence::Loaded,"ON"),code);
    }
    for state in [Evidence::Inferred,Evidence::Unknown,Evidence::Audit,Evidence::Conflict]{
        assert_eq!(corroborated_blocklist("FILE_DENIED",state,"ON"),"FILE_DENIED");
    }
    assert_eq!(corroborated_blocklist("FILE_DENIED",Evidence::Loaded,"REVIEW"),"FILE_DENIED");
    assert_eq!(corroborated_blocklist("FILE_DENIED",Evidence::Loaded,"NATIVE_CI"),"HVCI_BLOCKLIST");
}
fn query_live() -> Policy {
    match diagnostic_tool::run_bounded(Probe::DriverPolicy, std::time::Duration::from_millis(1500))
    {
        Ok(data) => parse(&data),
        Err(reason) => Policy::Unknown(reason),
    }
}
fn corroborate(evidence: Evidence, shared: Option<(&Validation, bool)>) -> Evidence {
    match shared {
        Some((
            Validation {
                driver: DriverLoad::Audit,
                ..
            },
            _,
        )) => Evidence::Audit,
        Some((
            Validation {
                driver: DriverLoad::Enforced(_),
                ci: Some(2),
                ..
            },
            true,
        )) if evidence == Evidence::Inferred => Evidence::Loaded,
        _ => evidence,
    }
}
pub fn diagnose(
    attempt: Option<&mut crate::simulation::Evaluation>,
    bits: Option<u32>,
    shared: Option<(&Validation, bool)>,
    date: u32,
) {
    let journal = attempt.is_some();
    use Event::*;
    let start = Instant::now();
    let cfg = configured();
    let client = workstation();
    let (label, event) = match cfg {
        Some(true) => ("SI", K15_CFG_ON),
        Some(false) => ("NO", K15_CFG_OFF),
        None => ("INDETERMINADO", K15_CFG_UNKNOWN),
    };
    let micros = start.elapsed().as_micros();
    let mut policy = if journal {
        Policy::Unknown("NO_CONSULTADA")
    } else {
        match diagnostic_tool::run(Probe::DriverPolicy) {
            Ok(data) => parse(&data),
            Err(reason) => Policy::Unknown(reason),
        }
    };
    let evidence = corroborate(evaluate(policy, client, bits, cfg), shared);
    let result = match evidence {
        Evidence::Loaded => "CARGADA_SIN_AUDITORIA",
        Evidence::Audit => "AUDITORIA",
        Evidence::Reported => "POLITICA_ACTIVA",
        Evidence::Inferred => "INFERIDO_POR_HVCI",
        Evidence::Conflict => "CONFLICTO",
        Evidence::Unknown => "INDETERMINADO",
    };
    if let Some(attempt) = attempt {
        attempt.report(
            "DRIVERS",
            match evidence {
                Evidence::Loaded => shared.map_or("UNKNOWN", |(v, _)| {
                    let observed=bound_code(v, date, system_policy, || {
                        policy = query_live();
                        policy
                    });
                    if cfg!(feature="d3"){corroborated_blocklist(observed,evidence,attempt.readings()[5].reason)}else{observed}
                }),
                Evidence::Audit => "AUDIT",
                Evidence::Inferred => "INFERRED",
                Evidence::Conflict => "CONFLICT",
                _ if cfg == Some(true) => "CONFIGURED",
                _ if cfg == Some(false) => "CONFIG_OFF",
                _ => "UNKNOWN",
            },
        );
        record(event);
        record(match evidence {
            Evidence::Loaded => K18_DRIVER_LOADED,
            Evidence::Audit => K18_DRIVER_AUDIT,
            Evidence::Inferred => K15_DRIVER_INFERRED,
            Evidence::Conflict => K15_DRIVER_CONFLICT,
            _ => K15_DRIVER_UNKNOWN,
        });
    }
    let _ = writeln!(
        std::io::stdout(),
        "FG K1.5 DIAGNOSTICO configuracion={label} cliente_confirmado={client} citool={policy:?} evidencia={result} us_local={micros}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    const ON: Option<u32> = Some(KMCI | HVCI);
    #[cfg(feature = "d3")]
    #[test]
    fn d7_driver_chain_requires_current_consistent_evidence() {
        use crate::windows_updates::{START, END_EXCLUSIVE};
        let live = [
            Policy::Active(packed_version(REFERENCE)),
            Policy::Unknown("PERMISOS"),
            Policy::Inactive,
            Policy::Unknown("TIEMPO_AGOTADO"),
            Policy::Active(0),
            Policy::Unknown("DUPLICADA"),
        ];
        let mut accepted = [0usize; 2];
        for bits in [ON, None, Some(KMCI), Some(KMCI | HVCI | AUDIT)] {
            for cfg in [Some(true), Some(false), None] {
                for client in [true, false] {
                    let initial = evaluate(Policy::Unknown("NO_CONSULTADA"), client, bits, cfg);
                    for driver in [DriverLoad::Enforced(REFERENCE), DriverLoad::Audit,
                                   DriverLoad::Unknown, DriverLoad::Enforced([10, 0, 29546, 0])] {
                        for ci in [Some(2), Some(1), None] {
                            let v = Validation { driver, ci, policy_hash: Some([5; 32]), ..Default::default() };
                            for hvci in [true, false] {
                                let evidence = corroborate(initial, Some((&v, hvci)));
                                for date in [START - 1, START, END_EXCLUSIVE - 1, END_EXCLUSIVE] {
                                    for file in [Some(true), Some(false), None] {
                                        for (index, policy) in live.iter().enumerate() {
                                            let result = if evidence == Evidence::Loaded {
                                                let code = bound_code(&v, date, |_| file, || *policy);
                                                corroborated_blocklist(code, evidence, "NATIVE_CI")
                                            } else { "UNKNOWN" };
                                            let expected = bits == ON && cfg != Some(false) && client
                                                && driver == DriverLoad::Enforced(REFERENCE) && ci == Some(2)
                                                && hvci && (START..END_EXCLUSIVE).contains(&date)
                                                && file == Some(true) && index < 2;
                                            let pass = matches!(result, "FILE_ACTIVE" | "HVCI_BLOCKLIST");
                                            assert_eq!(pass, expected);
                                            if pass {
                                                assert_eq!(result, ["FILE_ACTIVE", "HVCI_BLOCKLIST"][index]);
                                                accepted[index] += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(accepted, [4, 4]);
    }
    #[test]
    fn file_comparison_is_bounded_and_never_sufficient() {
        let bytes = b"synthetic policy";
        let hash: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .try_into()
            .unwrap();
        let mut v = Validation {
            driver: DriverLoad::Enforced(REFERENCE),
            ..Default::default()
        };
        let never = || panic!("unexpected live query");
        assert_eq!(
            bound_code(&v, 20261218, |_| panic!(), never),
            "FILE_UNKNOWN"
        );
        v.policy_hash = Some(hash);
        assert_eq!(
            bound_code(&v, 20261218, |h| compare_file(&b"changed"[..], h), never),
            "FILE_CHANGED"
        );
        assert_eq!(compare_file(std::io::empty(), hash), None);
        assert_eq!(compare_file(std::io::repeat(0), hash), None);
        let check = |p| bound_code(&v, 20261218, |h| compare_file(&bytes[..], h), || p);
        assert_eq!(
            check(Policy::Active(packed_version(REFERENCE))),
            "FILE_ACTIVE"
        );
        assert_eq!(check(Policy::Unknown("PERMISOS")), "FILE_DENIED");
        assert_eq!(check(Policy::Inactive), "CONFLICT");
        assert_eq!(check(Policy::Active(1)), "CONFLICT");
        assert_eq!(check(Policy::Unknown("TIEMPO_AGOTADO")), "LIVE_TIMEOUT");
    }
    #[test]
    fn live_identity_version_and_status_must_agree() {
        let v = DriverLoad::Enforced(REFERENCE);
        for (input, expected) in [
            ("ACTIVE|2814751703367680", "ACTIVE_MATCH"),
            ("ACTIVE|2814751703367681", "CONFLICT"),
            ("ACTIVE|2814751703367679", "CONFLICT"),
            ("ACTIVE|+2814751703367680", "LOAD_ONLY"),
            ("INACTIVE", "CONFLICT"),
            ("ABSENT", "CONFLICT"),
            ("DUPLICATE", "CONFLICT"),
            ("DENIED", "LIVE_DENIED"),
            ("UNAVAILABLE", "LOAD_ONLY"),
            ("INVALID", "LOAD_ONLY"),
        ] {
            assert_eq!(live_code(v, 20261218, || parse(input.as_bytes())), expected);
        }
        assert_eq!(
            live_code(v, 20261218, || Policy::Unknown("TIEMPO_AGOTADO")),
            "LIVE_TIMEOUT"
        );
        for (driver, date) in [
            (DriverLoad::Unknown, 20261218),
            (DriverLoad::Audit, 20261218),
            (v, 20270112),
            (DriverLoad::Enforced([10, 0, 29546, 0]), 20261218),
        ] {
            assert_ne!(
                live_code(driver, date, || panic!("unexpected probe")),
                "ACTIVE_MATCH"
            );
        }
    }
    #[test]
    fn match_only_reviewed_driver_revision() {
        for version in [
            [10, 0, 29544, 0],
            [10, 0, 29546, 0],
            [10, 0, 29545, 1],
            [11, 0, 29545, 0],
        ] {
            assert_eq!(
                loaded_code(DriverLoad::Enforced(version), 20261217),
                "OTHER_VERSION"
            );
        }
        let v = DriverLoad::Enforced([10, 0, 29545, 0]);
        assert_eq!(loaded_code(v, 20261216), "UNKNOWN");
        assert_eq!(loaded_code(v, 20261217), "MATCHED");
        assert_eq!(loaded_code(v, 20270112), "EXPIRED");
        for absent in [DriverLoad::Audit, DriverLoad::Unknown] {
            assert_eq!(loaded_code(absent, 20261217), "UNKNOWN");
        }
    }
    #[test]
    fn require_current_and_boot_evidence() {
        let mut v = Validation {
            driver: DriverLoad::Enforced([10, 0, 29545, 0]),
            ci: Some(2),
            ..Default::default()
        };
        assert_eq!(
            corroborate(Evidence::Inferred, Some((&v, true))),
            Evidence::Loaded
        );
        assert_eq!(
            corroborate(Evidence::Unknown, Some((&v, true))),
            Evidence::Unknown
        );
        assert_eq!(
            corroborate(Evidence::Inferred, Some((&v, false))),
            Evidence::Inferred
        );
        v.ci = Some(1);
        assert_eq!(
            corroborate(Evidence::Inferred, Some((&v, true))),
            Evidence::Inferred
        );
        v.driver = DriverLoad::Audit;
        assert_eq!(
            corroborate(Evidence::Inferred, Some((&v, true))),
            Evidence::Audit
        );
    }
    const DENIED: Policy = Policy::Unknown("PERMISOS");
    #[test]
    fn strict_setting() {
        assert_eq!(setting(0, 4, 1), Some(true));
        assert_eq!(setting(0, 4, 0), Some(false));
        for (s, n, v) in [(5, 4, 1), (2, 4, 0), (0, 1, 1), (0, 4, 2)] {
            assert_eq!(setting(s, n, v), None);
        }
    }
    #[test]
    fn configuration_is_not_enforcement() {
        for flags in [
            None,
            Some(0),
            Some(KMCI),
            Some(HVCI),
            Some(KMCI | HVCI | AUDIT),
        ] {
            assert_eq!(evaluate(DENIED, true, flags, Some(true)), Evidence::Unknown);
        }
    }
    #[test]
    fn bounded_inference() {
        assert_eq!(evaluate(DENIED, true, ON, Some(true)), Evidence::Inferred);
        assert_eq!(evaluate(DENIED, false, ON, Some(true)), Evidence::Unknown);
        assert_eq!(evaluate(DENIED, true, ON, Some(false)), Evidence::Unknown);
    }
    #[test]
    fn policy_identity_required() {
        for row in [
            "ABSENT",
            "FAILED",
            "INVALID",
            "DENIED",
            "ACTIVE|0",
            "ACTIVE|",
            "ACTIVE|1\nACTIVE|2",
            "ACTIVE|18446744073709551616",
        ] {
            assert!(matches!(parse(row.as_bytes()), Policy::Unknown(_)));
        }
    }
    #[test]
    fn policy_version() {
        let active = parse(b"ACTIVE|2814751463178240\r\n");
        assert_eq!(active, Policy::Active(2814751463178240));
        assert_eq!(evaluate(active, true, None, None), Evidence::Reported);
    }
    #[test]
    fn inactive_or_conflicting() {
        assert_eq!(
            evaluate(parse(b"INACTIVE"), true, ON, None),
            Evidence::Conflict
        );
        assert_eq!(
            evaluate(Policy::Inactive, true, None, None),
            Evidence::Unknown
        );
        assert_eq!(
            evaluate(parse(b"DUPLICATE"), true, ON, None),
            Evidence::Conflict
        );
    }
}
