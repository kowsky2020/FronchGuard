//! K1.4. Observe Windows kernel code integrity enforcement, not the integrity
//! of individual images. The separate CIM policy is diagnostic only.
use crate::{
    diagnostic_tool,
    security_events::{Event, record},
};
use std::{io::Write, time::Instant};
use windows_sys::{
    Wdk::System::SystemInformation::SystemCodeIntegrityInformation,
    Win32::System::{
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        WindowsProgramming as ci,
    },
    core::w,
};
type Info = ci::SYSTEM_CODEINTEGRITY_INFORMATION;
const SIZE: u32 = size_of::<Info>() as u32;
type Query = unsafe extern "system" fn(i32, *mut std::ffi::c_void, u32, *mut u32) -> i32;

#[derive(Debug, PartialEq)]
enum Failure {
    Unavailable,
    Status(i32),
    Format,
}

fn decode(status: i32, returned: u32, info: Info) -> Result<u32, Failure> {
    if status != 0 {
        return Err(Failure::Status(status));
    }
    if returned != SIZE || info.Length != SIZE {
        return Err(Failure::Format);
    }
    Ok(info.CodeIntegrityOptions)
}

fn query() -> Result<u32, Failure> {
    let mut info = Info {
        Length: SIZE,
        CodeIntegrityOptions: 0,
    };
    let mut returned = 0;
    // SAFETY: ntdll is already loaded for the process lifetime. Resolve the documented
    // signature at runtime. Both output buffers remain valid for the call.
    let status = unsafe {
        let module = GetModuleHandleW(w!("ntdll.dll"));
        if module.is_null() {
            return Err(Failure::Unavailable);
        }
        let address = GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast())
            .ok_or(Failure::Unavailable)?;
        let call: Query = std::mem::transmute(address);
        call(
            SystemCodeIntegrityInformation,
            (&raw mut info).cast(),
            SIZE,
            &mut returned,
        )
    };
    decode(status, returned, info)
}

fn policy(value: &str) -> &'static str {
    match value {
        "0" => "DESACTIVADA",
        "1" => "AUDITORIA",
        "2" => "APLICADA",
        _ => "INDETERMINADO",
    }
}

#[derive(PartialEq, Debug)]
enum State {
    Enabled,
    Disabled,
    Review,
    Unknown,
}
// winternl.h documents the contiguous range from ENABLED through HVCI_IUM_ENABLED.
pub(crate) const SDK_FLAGS: u32 = (ci::CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED << 1) - 1;
// Record what the API says independently of the policy verdict. Unknown bits
// cannot change the meaning of the documented enforcement bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Signals {
    pub enforced: bool,
    pub hvci: bool,
    pub audit: bool,
    pub extra: u32,
}
pub(crate) fn signals(bits: u32) -> Signals {
    Signals {
        enforced: bits & ci::CODEINTEGRITY_OPTION_ENABLED != 0,
        hvci: bits & ci::CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED != 0,
        audit: bits & ci::CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED != 0,
        extra: bits & !SDK_FLAGS,
    }
}
fn classify(flags: u32) -> State {
    use ci::*;
    const REVIEW: u32 = CODEINTEGRITY_OPTION_TESTSIGN
        | CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED
        | CODEINTEGRITY_OPTION_TEST_BUILD
        | CODEINTEGRITY_OPTION_PREPRODUCTION_BUILD
        | CODEINTEGRITY_OPTION_FLIGHT_BUILD
        | CODEINTEGRITY_OPTION_FLIGHTING_ENABLED;
    // Preserve uncertainty for future SDK bits or inconsistent runtime evidence.
    if flags & !SDK_FLAGS != 0 {
        return State::Unknown;
    }
    let native = signals(flags);
    if !native.hvci && flags & CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED != 0 {
        return State::Unknown;
    }
    if !native.enforced {
        if native.hvci {
            return State::Unknown;
        }
        return State::Disabled;
    }
    if flags & REVIEW != 0 {
        return State::Review;
    }
    State::Enabled
}

pub fn options() -> Option<u32> {
    query().ok()
}

// Corroborate the two documented enforcement signals only. Keep the independent
// unknown-bit assessment and do not use this result for authorization.
fn corroborated(bits: u32, policy: Option<u8>) -> bool {
    policy == Some(2)
        && classify(bits & SDK_FLAGS) == State::Enabled
        && bits & ci::CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED == 0
}
fn report_code(bits: Option<u32>, policy: Option<u8>) -> &'static str {
    let Some(bits) = bits else { return "UNKNOWN" };
    // A second source confirming enforcement cannot classify future SDK flags.
    match classify(bits & SDK_FLAGS) {
        State::Review => "REVIEW",
        State::Enabled if bits & !SDK_FLAGS == 0 => "ON",
        State::Enabled if corroborated(bits, policy) => "UNMAPPED",
        State::Enabled => "EXTRA",
        State::Disabled if bits & !SDK_FLAGS == 0 => "OFF",
        _ => "UNKNOWN",
    }
}
fn cross_check(bits: Option<u32>, policy: Option<u8>, hvci: &str) -> &'static str {
    if let Some(native) = bits.map(signals) {
        if matches!(
            (hvci, native.hvci),
            ("ON", false) | ("OFF" | "STOPPED", true)
        ) {
            return "KERNEL_MISMATCH";
        }
    }
    report_code(bits, policy)
}
// Classify enforcement separately from the meaning of additional option bits.
// Limit this path to the reviewed extra mask and independent active HVCI evidence.
fn enforcement(bits:Option<u32>,policy:Option<u8>,hvci:&str)->&'static str{
    let code=cross_check(bits,policy,hvci);
    if code=="UNMAPPED" && hvci=="ON" && bits.is_some_and(|n|{
        let s=signals(n);
        s.enforced && s.hvci && !s.audit && s.extra==0xc000 && corroborated(n,policy)
    }){"NATIVE_CI"}else{code}
}
#[test]
fn d3_corroborated_ci_requires_all_signals(){
    assert_eq!(enforcement(Some(0xc401),Some(2),"ON"),"NATIVE_CI");
    for (bits,policy,hvci) in [(0xc401,None,"ON"),(0xc401,Some(1),"ON"),(0xc401,Some(2),"OFF"),
        (0xc001,Some(2),"ON"),(0xc403,Some(2),"ON"),(0xcc01,Some(2),"ON"),(0x1c401,Some(2),"ON"),
        (0xc400,Some(2),"ON"),(0xc401,Some(2),"UNKNOWN")]{
        assert_ne!(enforcement(Some(bits),policy,hvci),"NATIVE_CI");
    }
}
pub fn diagnose(
    attempt: Option<&mut crate::simulation::Evaluation>,
    shared_policy: Option<u8>,
) -> Option<u32> {
    use Event::*;
    use ci::*;
    let start = Instant::now();
    let mut out = std::io::stdout();
    let result = query();
    let micros = start.elapsed().as_micros();
    let state = match result {
        Ok(bits) => {
            let native = signals(bits);
            let extra = native.extra;
            if extra != 0 {
                let _ = writeln!(out, "FG K1.4 OPCIONES_SIN_CLASIFICAR={extra:#010x}");
            }
            let _ = writeln!(
                out,
                "FG K1.4 NATIVO kmci={} hvci_kernel={} hvci_auditoria={} us={micros}",
                native.enforced, native.hvci, native.audit
            );
            classify(bits)
        }
        Err(ref e) => {
            let _ = writeln!(out, "FG K1.4 NATIVO INDETERMINADO motivo={e:?}");
            State::Unknown
        }
    };
    let label = match state {
        State::Enabled => "ACTIVA",
        State::Disabled => "INACTIVA",
        State::Review => "ACTIVA_CON_RESERVAS",
        State::Unknown => "INDETERMINADO",
    };
    let _ = writeln!(out, "FG K1.4 DIAGNOSTICO EVALUACION_KMCI={label}");
    if let Some(attempt) = attempt {
        if shared_policy == Some(2) {
            record(K18_CI_POLICY_ENFORCED);
        }
        attempt.report(
            "KMCI",
            (if cfg!(feature="d3"){enforcement}else{cross_check})(
                result.as_ref().ok().copied(),
                shared_policy,
                attempt.readings()[4].reason,
            ),
        );
        // Preserve the actual enforcement bit separately from the evaluation.
        if let Ok(bits) = result {
            record(if bits & CODEINTEGRITY_OPTION_ENABLED != 0 {
                K14_KMCI_ENABLED
            } else {
                K14_KMCI_DISABLED
            });
            if bits & !SDK_FLAGS != 0 {
                record(K14_KMCI_EXTRA_FLAGS);
            } else if state == State::Unknown {
                record(K14_KMCI_CONFLICT);
            } else if state == State::Review {
                record(K14_KMCI_REVIEW);
            }
        } else {
            record(K14_KMCI_UNKNOWN);
        }
        return result.ok();
    }
    match diagnostic_tool::device_guard() {
        Ok((_, value)) => {
            let _ = writeln!(out, "FG K1.4 POLITICA_CIM={}", policy(&value));
        }
        Err(reason) => {
            let _ = writeln!(out, "FG K1.4 POLITICA_CIM=INDETERMINADO motivo={reason}");
        }
    }
    result.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ci::*;
    #[test]
    fn enforcement_is_distinct_from_policy_and_unknown_options() {
        for bits in 0..=0xffff {
            let s = signals(bits);
            assert_eq!(s.enforced, bits & 1 != 0);
            assert_eq!(s.hvci, bits & 0x400 != 0);
            assert_eq!(s.audit, bits & 0x800 != 0);
            assert_eq!(s.extra, bits & 0xc000);
            if report_code(Some(bits), Some(2)) == "ON" {
                assert!(s.enforced && s.extra == 0);
            }
        }
        assert_eq!(report_code(Some(0x1001), Some(2)), "UNKNOWN");
        assert_eq!(report_code(Some(0x1401), Some(2)), "ON");
        assert_eq!(report_code(None, Some(2)), "UNKNOWN");
    }
    #[test]
    fn compare_hvci_runtime_independently_of_extra_bits() {
        for extra in [0, 0xc000] {
            assert_eq!(
                cross_check(Some(1 | extra), Some(2), "ON"),
                "KERNEL_MISMATCH"
            );
            for stopped in ["STOPPED", "OFF"] {
                assert_eq!(
                    cross_check(Some(0x401 | extra), Some(2), stopped),
                    "KERNEL_MISMATCH"
                );
            }
        }
        assert_eq!(cross_check(Some(0xc401), Some(2), "ON"), "UNMAPPED");
        assert_eq!(cross_check(None, Some(2), "ON"), "UNKNOWN");
        assert_eq!(cross_check(Some(0x401), Some(2), "ON"), "ON");
    }
    #[test]
    fn no_unmapped_option_can_pass() {
        assert_eq!(report_code(Some(0x401), Some(2)), "ON");
        assert_eq!(report_code(Some(0xc401), Some(2)), "UNMAPPED");
        assert_eq!(report_code(Some(0xc401), None), "EXTRA");
        assert_eq!(
            report_code(Some(0xc401 | CODEINTEGRITY_OPTION_TESTSIGN), Some(2)),
            "REVIEW"
        );
        for bit in 14..32 {
            for policy in [None, Some(0), Some(1), Some(2)] {
                assert_ne!(report_code(Some(0x401 | (1 << bit)), policy), "ON");
            }
        }
    }
    #[test]
    fn additional_options_remain_unknown() {
        let local = 0xc401;
        assert_eq!(classify(local), State::Unknown);
        assert!(corroborated(local, Some(2)));
        for p in [None, Some(0), Some(1)] {
            assert!(!corroborated(local, p));
        }
        for bit in [
            CODEINTEGRITY_OPTION_TESTSIGN,
            CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED,
            CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED,
        ] {
            assert!(!corroborated(local | bit, Some(2)));
        }
        assert!(!corroborated(0xc400, Some(2)));
    }
    #[test]
    fn size_and_status() {
        let make = |length| Info {
            Length: length,
            CodeIntegrityOptions: 1,
        };
        assert_eq!(decode(0, SIZE, make(SIZE)), Ok(1));
        assert_eq!(decode(-1, SIZE, make(SIZE)), Err(Failure::Status(-1)));
        assert_eq!(decode(0, 0, make(SIZE)), Err(Failure::Format));
        assert_eq!(decode(0, SIZE, make(4)), Err(Failure::Format));
    }
    #[test]
    fn separate_kernel_and_user() {
        assert_eq!(classify(0), State::Disabled);
        assert_eq!(classify(CODEINTEGRITY_OPTION_UMCI_ENABLED), State::Disabled);
        assert_eq!(
            classify(CODEINTEGRITY_OPTION_ENABLED | CODEINTEGRITY_OPTION_UMCI_AUDITMODE_ENABLED),
            State::Enabled
        );
    }
    #[test]
    fn hvci_audit_is_separate() {
        let audit = CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED;
        assert_eq!(classify(audit), State::Disabled);
        assert_eq!(
            classify(audit | CODEINTEGRITY_OPTION_ENABLED),
            State::Enabled
        );
        assert_eq!(
            classify(CODEINTEGRITY_OPTION_ENABLED | CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED),
            State::Enabled
        );
    }
    #[test]
    fn uncertain() {
        assert_eq!(
            classify(CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED),
            State::Unknown
        );
        assert_eq!(classify(0x80000001), State::Unknown);
    }
    #[test]
    fn special_modes_require_review() {
        for flag in [
            CODEINTEGRITY_OPTION_TESTSIGN,
            CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED,
            CODEINTEGRITY_OPTION_TEST_BUILD,
            CODEINTEGRITY_OPTION_PREPRODUCTION_BUILD,
            CODEINTEGRITY_OPTION_FLIGHT_BUILD,
            CODEINTEGRITY_OPTION_FLIGHTING_ENABLED,
        ] {
            assert_eq!(classify(CODEINTEGRITY_OPTION_ENABLED | flag), State::Review);
        }
    }
    #[test]
    fn policy_is_distinct() {
        assert_eq!(policy("0"), "DESACTIVADA");
        assert_eq!(policy("1"), "AUDITORIA");
        assert_eq!(policy("2"), "APLICADA");
        for invalid in ["", "3", "2|0"] {
            assert_eq!(policy(invalid), "INDETERMINADO");
        }
    }
}
