//! K1.2 diagnostic only. Storage readiness is not general WMI readiness.
use crate::diagnostic_tool::{self, LIMIT, Probe};
use crate::security_events::{Event, record};
use std::{io::Write, time::Instant};
use windows_sys::Win32::{
    Foundation::TBS_E_TPM_NOT_FOUND,
    System::TpmBaseServices::{
        TPM_DEVICE_INFO, TPM_VERSION_12, TPM_VERSION_20, Tbsi_GetDeviceInfo,
    },
};
type Check<T> = Result<T, &'static str>;

fn device() -> Result<u32, u32> {
    let mut info = TPM_DEVICE_INFO::default();
    // SAFETY: the SDK output structure is writable for its exact size.
    let status =
        unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, (&raw mut info).cast()) };
    if status == 0 {
        Ok(info.tpmVersion)
    } else {
        Err(status)
    }
}

fn details() -> Check<Vec<u8>> {
    diagnostic_tool::run(Probe::Tpm)
}

#[derive(Debug, PartialEq)]
struct Report {
    initialized: bool,
    storage: bool,
    recovery: bool,
    attestation: Option<bool>,
}

fn parse(data: &[u8]) -> Check<Report> {
    if data.len() as u64 > LIMIT || data.contains(&0) {
        return Err("FORMATO");
    }
    // Match whole labels. Fold only the accented letters in the supported
    // Spanish labels (UTF-8, OEM 850 or Windows-1252).
    let mut ascii = Vec::new();
    let mut iter = data.iter().copied();
    while let Some(b) = iter.next() {
        ascii.push(match b {
            0xc3 => match iter.next() {
                Some(0xa1) => b'a',
                Some(0xb3) => b'o',
                _ => b'?',
            },
            0xa0 | 0xe1 => b'a',
            0xa2 | 0xf3 => b'o',
            _ => b,
        });
    }
    let text = String::from_utf8_lossy(&ascii);
    let field = |names: [&str; 2]| {
        let mut values = text.lines().filter_map(|line| {
            let (name, value) = line.trim().strip_prefix('-')?.trim().split_once(':')?;
            names
                .iter()
                .any(|n| name.trim().eq_ignore_ascii_case(n))
                .then_some(value.trim())
        });
        let value = values.next();
        if values.next().is_some() {
            return Err("DUPLICADO");
        }
        Ok(value)
    };
    let flag = |names| match field(names)? {
        Some("True" | "Verdadero") => Ok(Some(true)),
        Some("False" | "Falso") => Ok(Some(false)),
        None => Ok(None),
        _ => Err("BOOLEANO_INVALIDO"),
    };
    let required = |names| flag(names)?.ok_or("CAMPO_AUSENTE");
    if !required(["TPM Present", "TPM presente"])? {
        return Err("CONFLICTO");
    }
    match field(["TPM Version", "Version de TPM"])? {
        Some("2.0") => (),
        Some(_) => return Err("CONFLICTO"),
        None => return Err("CAMPO_AUSENTE"),
    }
    Ok(Report {
        initialized: required(["Is Initialized", "Se ha inicializado"])?,
        storage: required(["Ready For Storage", "Esta listo para el almacenamiento"])?,
        recovery: required([
            "Clear Needed To Recover",
            "Requiere un borrado para la recuperacion",
        ])?,
        attestation: flag(["Ready For Attestation", "Esta listo para la atestacion"])?,
    })
}

fn evaluate(version: Result<u32, u32>, read: impl FnOnce() -> Check<Vec<u8>>) -> Check<Report> {
    match version {
        Ok(TPM_VERSION_20) => parse(&read()?),
        Ok(TPM_VERSION_12) => Err("TPM_1_2"),
        Ok(_) => Err("VERSION_DESCONOCIDA"),
        Err(code) if code == TBS_E_TPM_NOT_FOUND as u32 => Err("SIN_TPM_COMPATIBLE"),
        Err(_) => Err("ERROR_TBS"),
    }
}

fn verdict(result: &Check<Report>) -> (&'static str, Event) {
    use Event::*;
    match result {
        Ok(r) if r.storage && (!r.initialized || r.recovery) => ("CONFLICTO", K12_TPM_UNKNOWN),
        Ok(r) if r.storage => ("LISTO_ALMACENAMIENTO", K12_TPM20_STORAGE_READY),
        Ok(_) => ("NO_LISTO_ALMACENAMIENTO", K12_TPM_NOT_READY),
        Err(reason @ ("TPM_1_2" | "SIN_TPM_COMPATIBLE")) => (reason, K12_TPM_INCOMPATIBLE),
        Err(reason) => (reason, K12_TPM_UNKNOWN),
    }
}

pub fn diagnose(attempt: Option<&mut crate::simulation::Evaluation>) {
    let journal = attempt.is_some();
    let start = Instant::now();
    let version = device();
    let (present, label) = match version {
        Ok(TPM_VERSION_20) => ("SI", "2.0"),
        Ok(TPM_VERSION_12) => ("SI", "1.2"),
        Err(code) if code == TBS_E_TPM_NOT_FOUND as u32 => ("NO_COMPATIBLE", "-"),
        _ => ("INDETERMINADO", "-"),
    };
    let report = evaluate(version, details);
    let (reason, event) = verdict(&report);
    if let Some(attempt) = attempt {
        attempt.report("TPM",match event {
            Event::K12_TPM20_STORAGE_READY=>"STORAGE",
            Event::K12_TPM_NOT_READY=>"NOT_READY",
            Event::K12_TPM_INCOMPATIBLE=>"INCOMPATIBLE",
            _ if reason=="CONFLICTO"=>"CONFLICT",_=>"UNKNOWN"
        });
    }
    let status = match event {
        Event::K12_TPM20_STORAGE_READY => "CUMPLE",
        Event::K12_TPM_NOT_READY | Event::K12_TPM_INCOMPATIBLE => "NO_CUMPLE",
        _ => "INDETERMINADO",
    };
    if journal {
        record(event);
    }
    let _ = writeln!(
        std::io::stdout(),
        "FG K1.2 DIAGNOSTICO TPM presente={present} version={label} TBS={:#010x} TPM20_ALMACENAMIENTO={status} motivo={reason} ms={}",
        version.err().unwrap_or(0),
        start.elapsed().as_millis()
    );
    if let Ok(r) = report {
        let att = match r.attestation {
            Some(true) => "true",
            Some(false) => "false",
            None => "INDETERMINADO",
        };
        let _ = writeln!(
            std::io::stdout(),
            "FG K1.2 TPMTOOL inicializado={} almacenamiento={} atestacion={att} requiere_recuperacion={}",
            r.initialized,
            r.storage,
            r.recovery
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const ES: &str = "-TPM presente: Verdadero\r\n-Versión de TPM: 2.0\n-Se ha inicializado: Verdadero\n-Está listo para el almacenamiento: Verdadero\n-Está listo para la atestación: Falso\n-Requiere un borrado para la recuperación: Falso";
    const EN: &str = "-TPM Present: True\n-TPM Version: 2.0\n-Is Initialized: True\n-Ready For Storage: True\n-Clear Needed To Recover: False";
    fn status(text: &str) -> &'static str {
        verdict(&parse(text.as_bytes())).0
    }
    #[test]
    fn spanish_encodings() {
        for (a, o) in [(0xa0, 0xa2), (0xe1, 0xf3)] {
            let bytes: Vec<_> = ES
                .chars()
                .map(|c| match c {
                    'á' => a,
                    'ó' => o,
                    _ => c as u8,
                })
                .collect();
            assert_eq!(parse(&bytes), parse(ES.as_bytes()));
        }
        assert_eq!(status(ES), "LISTO_ALMACENAMIENTO");
        assert_eq!(parse(ES.as_bytes()).unwrap().attestation, Some(false));
    }
    #[test]
    fn ready_without_attestation_field() {
        assert_eq!(status(EN), "LISTO_ALMACENAMIENTO");
    }
    #[test]
    fn not_ready() {
        assert_eq!(
            status(&EN.replace("Storage: True", "Storage: False")),
            "NO_LISTO_ALMACENAMIENTO"
        );
    }
    #[test]
    fn conflicts() {
        for text in [
            EN.replace("Present: True", "Present: False"),
            EN.replace("2.0", "1.2"),
            EN.replace("Initialized: True", "Initialized: False"),
            EN.replace("Recover: False", "Recover: True"),
        ] {
            assert_eq!(status(&text), "CONFLICTO");
        }
    }
    #[test]
    fn rejects_ambiguous_data() {
        for text in [
            String::new(),
            EN.repeat(100),
            EN.replace("True", "?"),
            EN.replace("Storage", "Other"),
            format!("{EN}\n-TPM Version: 2.0"),
            format!("{EN}\0"),
        ] {
            assert!(parse(text.as_bytes()).is_err());
        }
    }
    #[test]
    fn no_tool_without_confirmed_20() {
        for (input, expected) in [
            (Ok(TPM_VERSION_12), "TPM_1_2"),
            (Ok(0), "VERSION_DESCONOCIDA"),
            (Err(TBS_E_TPM_NOT_FOUND as u32), "SIN_TPM_COMPATIBLE"),
            (Err(5), "ERROR_TBS"),
        ] {
            assert_eq!(evaluate(input, || panic!()), Err(expected));
        }
    }
    #[test]
    fn tool_errors_unknown() {
        for reason in [
            "HERRAMIENTA_INACCESIBLE",
            "TIEMPO_AGOTADO",
            "CONSULTA_FALLIDA",
        ] {
            assert!(matches!(
                verdict(&evaluate(Ok(TPM_VERSION_20), || Err(reason))).1,
                Event::K12_TPM_UNKNOWN
            ));
        }
    }
}
