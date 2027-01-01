//! K1.3. Configuration is never used as proof of runtime state.
use crate::{
    diagnostic_tool,
    security_events::{Event, record},
};
use std::{io::Write, time::Instant};
use windows_sys::{
    Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
    core::{PCWSTR, w},
};
type Flag = Option<bool>;
#[derive(Debug, PartialEq, Clone, Copy)]
struct Snapshot {
    v_cfg: Flag,
    h_cfg: Flag,
    v_run: Flag,
    h_run: Flag,
}

fn decode(status: u32, size: u32, value: u32) -> Flag {
    match (status, size, value) {
        (0, 4, 0) => Some(false),
        (0, 4, 1) => Some(true),
        _ => None,
    }
}
// Only static, terminated Windows strings from local() are passed here.
unsafe fn read(key: PCWSTR, name: PCWSTR) -> Flag {
    let mut value = 0u32;
    let mut size = 4;
    // SAFETY: both strings are NUL terminated, and the buffer holds one DWORD.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    decode(status, size, value)
}
fn local() -> Snapshot {
    // SAFETY: w! creates static terminated strings.
    unsafe {
        Snapshot {
            v_cfg: read(
                w!("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"),
                w!("EnableVirtualizationBasedSecurity"),
            ),
            h_cfg: read(
                w!(
                    "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"
                ),
                w!("Enabled"),
            ),
            v_run: None,
            h_run: read(
                w!("SYSTEM\\CurrentControlSet\\Control\\CI\\State"),
                w!("HVCIEnabled"),
            ),
        }
    }
}
fn services(text: &str) -> Flag {
    if text == "0" {
        return Some(false);
    }
    let mut found = false;
    for item in text.split(',') {
        match item {
            "2" => found = true,
            "1" | "3" | "4" | "5" | "6" | "7" => (),
            _ => return None,
        }
    }
    Some(found)
}
fn parse(data: &[u8]) -> Result<Snapshot, &'static str> {
    let text = std::str::from_utf8(data).map_err(|_| "FORMATO")?.trim();
    let mut fields = text.split('|');
    let (v_cfg, v_run) = match fields.next() {
        Some("0") => (Some(false), Some(false)),
        Some("1") => (Some(true), Some(false)),
        Some("2") => (Some(true), Some(true)),
        _ => return Err("ESTADO_INVALIDO"),
    };
    let h_cfg = services(fields.next().ok_or("FORMATO")?);
    let h_run = services(fields.next().ok_or("FORMATO")?);
    if fields.next().is_some() {
        return Err("FORMATO");
    }
    Ok(Snapshot {
        v_cfg,
        h_cfg,
        v_run,
        h_run,
    })
}
pub(crate) fn valid_guard(row:&str)->bool {
    parse(row.as_bytes()).is_ok_and(|v| v.h_cfg.is_some() && v.h_run.is_some())
}
fn runtime(reg: Snapshot, cim: Option<Snapshot>) -> (&'static str, &'static str) {
    let v = cim.and_then(|s| s.v_run);
    let h = cim.and_then(|s| s.h_run);
    if matches!(
        (h, reg.h_run),
        (Some(true), Some(false)) | (Some(false), Some(true))
    ) || (v == Some(false) && h.or(reg.h_run) == Some(true))
    {
        return ("CONFLICTO", "CONFLICTO");
    }
    let active = h.or(reg.h_run);
    let vbs = match v {
        Some(true) => "ACTIVO_CIM",
        Some(false) => "INACTIVO_CIM",
        None if active == Some(true) => "INFERIDO_POR_HVCI",
        None => "INDETERMINADO",
    };
    (vbs, label(active))
}
fn label(value: Flag) -> &'static str {
    match value {
        Some(true) => "SI",
        Some(false) => "NO",
        None => "INDETERMINADO",
    }
}
fn log(value: Flag, events: [Event; 3]) {
    record(
        events[match value {
            Some(true) => 0,
            Some(false) => 1,
            None => 2,
        }],
    );
}
pub fn diagnose(attempt: Option<&mut crate::simulation::Evaluation>, shared: Option<&str>) -> bool {
    let journal = attempt.is_some();
    use Event::*;
    let start = Instant::now();
    let reg = local();
    let mut out = std::io::stdout();
    let cim = if journal {
        log(
            reg.v_cfg,
            [K13_VBS_CFG_ON, K13_VBS_CFG_OFF, K13_VBS_CFG_UNKNOWN],
        );
        log(
            reg.h_cfg,
            [K13_HVCI_CFG_ON, K13_HVCI_CFG_OFF, K13_HVCI_CFG_UNKNOWN],
        );
        log(
            reg.h_run,
            [K13_HVCI_RUNNING, K13_HVCI_STOPPED, K13_HVCI_UNKNOWN],
        );
        shared.and_then(|row| parse(row.as_bytes()).ok())
    } else {
        match diagnostic_tool::device_guard().and_then(|(data, _)| parse(data.as_bytes())) {
            Ok(d) => {
                let _ = writeln!(
                    out,
                    "FG K1.3 CIM vbs_config={} hvci_config={} vbs_ejecucion={} hvci_ejecucion={}",
                    label(d.v_cfg),
                    label(d.h_cfg),
                    label(d.v_run),
                    label(d.h_run)
                );
                Some(d)
            }
            Err(e) => {
                let _ = writeln!(out, "FG K1.3 CIM INDETERMINADO motivo={e}");
                None
            }
        }
    };
    let (v, h) = runtime(reg, cim);
    if let Some(attempt) = attempt {
        record(match v {
            "ACTIVO_CIM" => K18_VBS_RUNNING,
            "INACTIVO_CIM" => K18_VBS_STOPPED,
            "INFERIDO_POR_HVCI" => K13_VBS_INFERRED,
            _ => K13_VBS_UNKNOWN,
        });
        attempt.report(
            "VBS",
            match v {
                "ACTIVO_CIM" => "ON",
                "INACTIVO_CIM" => "OFF",
                "CONFLICTO" => "CONFLICT",
                "INFERIDO_POR_HVCI" => "INFERRED",
                _ if reg.v_cfg == Some(true) => "CONFIGURED",
                _ if reg.v_cfg == Some(false) => "CONFIG_OFF",
                _ => "UNKNOWN",
            },
        );
        attempt.report(
            "HVCI",
            match h {
                "CONFLICTO" => "CONFLICT",
                "SI" => "ON",
                "NO" if reg.h_cfg == Some(true) => "STOPPED",
                "NO" => "OFF",
                _ if reg.h_cfg == Some(true) => "CONFIGURED",
                _ => "UNKNOWN",
            },
        );
    }
    let _ = writeln!(
        out,
        "FG K1.3 LOCAL vbs_config={} hvci_config={} CI_HVCIEnabled={}",
        label(reg.v_cfg),
        label(reg.h_cfg),
        label(reg.h_run)
    );
    let _ = writeln!(
        out,
        "FG K1.3 DIAGNOSTICO vbs_ejecucion={v} hvci_ejecucion={h} ms={}",
        start.elapsed().as_millis()
    );
    v == "ACTIVO_CIM" && h == "SI" && cim.is_some_and(|d| d.h_run == Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn registry(h: Flag) -> Snapshot {
        Snapshot {
            v_cfg: Some(true),
            h_cfg: Some(true),
            v_run: None,
            h_run: h,
        }
    }
    #[test]
    fn strict_dword() {
        assert_eq!(decode(0, 4, 1), Some(true));
        assert_eq!(decode(0, 4, 0), Some(false));
        for (s, n, v) in [(5, 4, 1), (2, 4, 0), (0, 1, 1), (0, 4, 2)] {
            assert_eq!(decode(s, n, v), None);
        }
    }
    #[test]
    fn configured_only() {
        let d = parse(b"1|1,2|1").unwrap();
        assert_eq!((d.v_cfg, d.h_cfg), (Some(true), Some(true)));
        assert_eq!(runtime(registry(None), Some(d)), ("INACTIVO_CIM", "NO"));
    }
    #[test]
    fn running_multiple_services() {
        let d = parse(b"2|2,1|1,2,3\r\n").unwrap();
        assert_eq!(runtime(registry(Some(true)), Some(d)), ("ACTIVO_CIM", "SI"));
        assert_eq!(services("3"), Some(false));
    }
    #[test]
    fn vbs_independent() {
        assert_eq!(
            runtime(registry(Some(false)), Some(parse(b"2|0|0").unwrap())),
            ("ACTIVO_CIM", "NO")
        );
        assert_eq!(
            runtime(registry(Some(false)), None),
            ("INDETERMINADO", "NO")
        );
    }
    #[test]
    fn unavailable() {
        assert_eq!(
            runtime(registry(None), None),
            ("INDETERMINADO", "INDETERMINADO")
        );
        assert_eq!(
            runtime(registry(Some(true)), None),
            ("INFERIDO_POR_HVCI", "SI")
        );
    }
    #[test]
    fn conflicts() {
        for row in ["0|0|2", "1|2|2", "2|2|0"] {
            assert_eq!(
                runtime(registry(Some(true)), Some(parse(row.as_bytes()).unwrap())),
                ("CONFLICTO", "CONFLICTO")
            );
        }
    }
    #[test]
    fn invalid() {
        for row in ["3|2|2", "2|2", "2|2|2|2", "2|2|2\n2|2|2"] {
            assert!(parse(row.as_bytes()).is_err());
        }
        for list in ["", "0,2", "2,", "8", "x"] {
            assert_eq!(services(list), None);
        }
    }
}
