//! LAB10-D2-K1.1b. Read-only diagnostics, never a session decision.
use crate::security_events::{Event, record};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, GetLastError},
        System::{
            Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
            SystemInformation::{
                FirmwareTypeBios as FIRMWARE_TYPE_BIOS, FirmwareTypeUefi as FIRMWARE_TYPE_UEFI,
                GetFirmwareType,
            },
            WindowsProgramming::GetFirmwareEnvironmentVariableW,
        },
    },
    core::w,
};

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
enum State {
    On,
    Off,
    Unknown(&'static str, u32),
}
use State::*;

fn error(code: u32) -> State {
    match code {
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => Unknown("PERMISOS", code),
        _ => Unknown("WIN32", code),
    }
}

fn evaluate(
    firmware: Result<i32, u32>,
    read: impl FnOnce() -> Result<(u32, u8), u32>,
) -> (State, State) {
    match firmware {
        Ok(FIRMWARE_TYPE_UEFI) => (
            On,
            match read() {
                Ok((1, 1)) => On,
                Ok((1, 0)) => Off,
                Ok(_) => Unknown("RESPUESTA_INVALIDA", 0),
                Err(code) => error(code),
            },
        ),
        Ok(FIRMWARE_TYPE_BIOS) => (Off, Unknown("BIOS", 0)),
        Ok(_) => (
            Unknown("FIRMWARE_DESCONOCIDO", 0),
            Unknown("SIN_UEFI_CONFIRMADO", 0),
        ),
        Err(code) => (error(code), Unknown("SIN_UEFI_CONFIRMADO", 0)),
    }
}

fn secure_boot() -> Result<(u32, u8), u32> {
    let mut byte = 0u8;
    // UEFI global SecureBoot is a UINT8. Strings are NUL terminated and
    // the output pointer is valid for one byte. Do not enable privileges.
    let size = unsafe {
        GetFirmwareEnvironmentVariableW(
            w!("SecureBoot"),
            w!("{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
            (&raw mut byte).cast(),
            1,
        )
    };
    if size == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok((size, byte))
    }
}

fn windows_state() -> Result<(u32, u32), u32> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: static NUL-terminated names and a writable DWORD of the supplied size.
    // REG_BINARY (even four bytes) is not accepted. RegGetValueW returns its own status.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"),
            w!("UEFISecureBootEnabled"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    if status == 0 {
        Ok((size, value))
    } else {
        Err(status)
    }
}

fn compare(
    uefi: State,
    direct: State,
    read: impl FnOnce() -> Result<(u32, u32), u32>,
) -> (State, State) {
    if uefi != On {
        return (direct, Unknown("SIN_UEFI_CONFIRMADO", 0));
    }
    let reported = match read() {
        Ok((4, 1)) => On,
        Ok((4, 0)) => Off,
        Ok(_) => Unknown("RESPUESTA_INVALIDA", 0),
        Err(code) => error(code),
    };
    // A Windows report alone cannot promote an unavailable firmware reading.
    match (direct, reported) {
        (On, Off) | (Off, On) => (Unknown("CONFLICTO", 0), reported),
        _ => (direct, reported),
    }
}

// A measured event corroborates the Windows state only for a permission failure.
// Never substitute an older boot or infer "off" from missing evidence.
fn reconcile(
    uefi: State,
    checked: State,
    reported: State,
    measured: Option<bool>,
) -> (State, &'static str) {
    if uefi != On {
        return (Unknown("SIN_UEFI_CONFIRMADO", 0), "UNKNOWN");
    }
    if matches!(checked, Unknown("CONFLICTO", _))
        || [checked, reported]
            .iter()
            .any(|s| matches!((*s, measured), (On, Some(false)) | (Off, Some(true))))
    {
        return (Unknown("CONFLICTO", 0), "CONFLICT");
    }
    match (checked, reported, measured) {
        (On, _, _) => (On, "ON"),
        (Off, _, _) => (Off, "OFF"),
        (Unknown("PERMISOS", _), On, Some(true)) => (On, "MEASURED_ON"),
        (Unknown("PERMISOS", _), Off, Some(false)) => (Off, "MEASURED_OFF"),
        (_, On, _) => (checked, "REPORTED_ON"),
        (_, Off, _) => (checked, "REPORTED_OFF"),
        _ => (checked, "UNKNOWN"),
    }
}

pub fn diagnose(attempt: Option<&mut crate::simulation::Evaluation>) {
    let journal = attempt.is_some();
    use Event::*;
    use std::io::Write;
    let mut kind = 0;
    // SAFETY: valid output storage, consumed only on success.
    let firmware = if unsafe { GetFirmwareType(&mut kind) } == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(kind)
    };
    let (uefi, direct) = evaluate(firmware, secure_boot);
    let measured = if uefi == On {
        let start = std::time::Instant::now();
        let measured = crate::measured_boot::current();
        let _ = writeln!(
            std::io::stdout(),
            "FG K1.8b PCR7={measured:?} us={}",
            start.elapsed().as_micros()
        );
        if journal {
            record(match measured {
                Ok(true) => K18B_MEASURED_ON,
                Ok(false) => K18B_MEASURED_OFF,
                Err(_) => K18B_MEASURED_UNKNOWN,
            });
        }
        measured.ok()
    } else {
        None
    };
    let (checked, reported) = compare(uefi, direct, windows_state);
    let (secure, boot_code) = reconcile(uefi, checked, reported, measured);
    if let Some(attempt) = attempt {
        attempt.report(
            "UEFI",
            match uefi {
                On => "ON",
                Off => "OFF",
                _ => "UNKNOWN",
            },
        );
        attempt.report("BOOT", boot_code);
    }
    let (label, reason, code, event) = match reported {
        On => ("ACTIVO", "DWORD_1", 0, K11B_WINDOWS_ON),
        Off => ("INACTIVO", "DWORD_0", 0, K11B_WINDOWS_OFF),
        Unknown(reason, code) => ("INDETERMINADO", reason, code, K11B_WINDOWS_UNKNOWN),
    };
    if journal {
        record(event);
        if boot_code == "CONFLICT" {
            record(K11B_CONFLICT);
        }
    }
    let _ = writeln!(
        std::io::stdout(),
        "FG K1.1b DIAGNOSTICO SECURE_BOOT_WINDOWS {label} fuente=UEFISecureBootEnabled motivo={reason} win32={code} firmware={direct:?}"
    );
    for (name, state, events) in [
        ("UEFI", uefi, [K11_UEFI_OK, K11_UEFI_OFF, K11_UEFI_UNKNOWN]),
        (
            "SECURE_BOOT",
            secure,
            [
                K11_SECURE_BOOT_OK,
                K11_SECURE_BOOT_OFF,
                K11_SECURE_BOOT_UNKNOWN,
            ],
        ),
    ] {
        let (idx, status, reason, code) = match state {
            On => (0, "CUMPLE", "ACTIVO", 0),
            Off => (1, "NO_CUMPLE", "INACTIVO", 0),
            Unknown(reason, code) => (2, "INDETERMINADO", reason, code),
        };
        if journal {
            record(events[idx]);
        }
        let _ = writeln!(
            std::io::stdout(),
            "FG K1.1b DIAGNOSTICO {name} {status} motivo={reason} win32={code}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measured_requires_agreement_and_uefi() {
        for (state, bit, code) in [(On, true, "MEASURED_ON"), (Off, false, "MEASURED_OFF")] {
            for err in [5, 1314] {
                assert_eq!(reconcile(On, error(err), state, Some(bit)), (state, code));
                assert_eq!(reconcile(On, error(err), state, Some(!bit)).1, "CONFLICT");
                for (u, d, r, m) in [
                    (Off, error(err), state, Some(bit)),
                    (On, error(err), error(5), Some(bit)),
                    (On, error(err), state, None),
                    (On, error(203), state, Some(bit)),
                ] {
                    assert!(matches!(reconcile(u, d, r, m).0, Unknown(..)));
                }
            }
            assert_eq!(reconcile(On, state, state, Some(!bit)).1, "CONFLICT");
            assert_eq!(
                reconcile(On, Unknown("CONFLICTO", 0), state, Some(bit)).1,
                "CONFLICT"
            );
        }
    }
    #[test]
    fn windows_report_is_separate_from_firmware() {
        for (raw, state) in [(0, Off), (1, On)] {
            for code in [5, 1314] {
                assert_eq!(
                    compare(On, error(code), || Ok((4, raw))),
                    (error(code), state)
                );
            }
            assert_eq!(compare(On, state, || Ok((4, raw))), (state, state));
        }
    }
    #[test]
    fn disagreement_is_inconclusive() {
        for (direct, raw, reported) in [(On, 0, Off), (Off, 1, On)] {
            assert_eq!(
                compare(On, direct, || Ok((4, raw))),
                (Unknown("CONFLICTO", 0), reported)
            );
        }
    }
    #[test]
    fn malformed_missing_or_denied_registry() {
        for input in [
            Ok((3, 1)),
            Ok((4, 2)),
            Ok((0, 0)),
            Err(2),
            Err(5),
            Err(1630),
        ] {
            for direct in [On, Off, error(1314)] {
                let (result, report) = compare(On, direct, || input);
                assert_eq!(result, direct);
                assert!(matches!(report, Unknown(..)));
            }
        }
    }
    #[test]
    fn no_registry_without_uefi() {
        for kind in [Off, error(5)] {
            let (_, report) = compare(kind, error(5), || panic!("unexpected registry read"));
            assert!(matches!(report, Unknown(..)));
        }
    }
    #[test]
    fn f01_skip_variable_without_uefi() {
        for kind in [Ok(FIRMWARE_TYPE_BIOS), Ok(0), Ok(99), Err(5)] {
            let (firmware, secure) = evaluate(kind, || panic!("unexpected firmware read"));
            if kind == Ok(FIRMWARE_TYPE_BIOS) {
                assert_eq!(firmware, Off);
            } else {
                assert!(matches!(firmware, Unknown(..)));
            }
            assert!(matches!(secure, Unknown(..)));
        }
    }
    #[test]
    fn f02_exact_byte() {
        for (byte, expected) in [(0, Off), (1, On)] {
            assert_eq!(
                evaluate(Ok(FIRMWARE_TYPE_UEFI), || Ok((1, byte))),
                (On, expected)
            );
        }
    }
    #[test]
    fn denied_is_not_disabled() {
        for code in [ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD] {
            assert_eq!(
                evaluate(Ok(FIRMWARE_TYPE_UEFI), || Err(code)),
                (On, Unknown("PERMISOS", code))
            );
        }
    }
    #[test]
    fn invalid_or_missing_is_unknown() {
        for input in [Ok((0, 0)), Ok((2, 1)), Ok((1, 2)), Err(203)] {
            assert!(matches!(
                evaluate(Ok(FIRMWARE_TYPE_UEFI), || input),
                (On, Unknown(..))
            ));
        }
    }
}
