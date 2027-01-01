//! K1.6. Offline diagnostic of the Windows client monthly cumulative level.
//! The table is part of the Worker. No external policy or update operations.
use crate::security_events::{Event, record};
use std::{io::Write, time::Instant};
use windows_sys::{
    Wdk::System::SystemServices::RtlGetVersion,
    Win32::{
        Foundation::SYSTEMTIME,
        System::{
            Registry::{
                HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
                RegGetValueW,
            },
            SystemInformation::*,
        },
    },
    core::w,
};

pub(crate) const CATALOG: &str = "2026-12-OOB.1";
pub(crate) const START: u32 = 20261217;
pub(crate) const END_EXCLUSIVE: u32 = 20270112;
struct Branch {
    release: &'static str,
    build: u32,
    monthly: u32,
    kb: u32,
    known: &'static [(u32, u32)],
}
// Microsoft Windows 11 release history, Home/Pro GAC, reviewed 2026-12-17.
// Never apply a UBR threshold to another build or to a hotpatch channel.
const BRANCHES: &[Branch] = &[
    Branch {
        release: "25H2",
        build: 26200,
        monthly: 10248,
        kb: 5135566,
        known: &[(10251, 5143579), (10253, 5143899)],
    },
    Branch {
        release: "26H2",
        build: 26300,
        monthly: 10248,
        kb: 5135566,
        known: &[(10251, 5143579), (10253, 5143899)],
    },
    Branch {
        release: "26H1",
        build: 28000,
        monthly: 3779,
        kb: 5135564,
        known: &[(3782, 5143578), (3784, 5143901)],
    },
];
type Check<T> = Result<T, &'static str>;
struct Os {
    sku: u32,
    release: String,
    build: u32,
    ubr: u32,
}

fn edition(sku: u32) -> Option<&'static str> {
    match sku {
        PRODUCT_CORE => Some("Home"),
        PRODUCT_CORE_N => Some("Home_N"),
        PRODUCT_CORE_SINGLELANGUAGE => Some("Home_Single_Language"),
        PRODUCT_PROFESSIONAL => Some("Pro"),
        PRODUCT_PROFESSIONAL_N => Some("Pro_N"),
        _ => None,
    }
}

fn current_version(name: &str) -> Check<String> {
    let mut buf = [0u16; 32];
    let mut bytes = size_of_val(&buf) as u32;
    let field = match name {
        "release" => w!("DisplayVersion"),
        "build" => w!("CurrentBuildNumber"),
        _ => return Err("CAMPO"),
    };
    // SAFETY: static NUL-terminated names, size expressed in bytes of writable UTF-16 storage.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            field,
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return Err("REGISTRO_INACCESIBLE");
    }
    if bytes < 4 || bytes as usize > size_of_val(&buf) || bytes % 2 != 0 {
        return Err("FORMATO");
    }
    let units = &buf[..bytes as usize / 2];
    let value =
        String::from_utf16(units.strip_suffix(&[0]).ok_or("FORMATO")?).map_err(|_| "FORMATO")?;
    if !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("FORMATO");
    }
    Ok(value)
}
fn revision() -> Check<u32> {
    let mut value = 0u32;
    let mut bytes = 4;
    // SAFETY: RegGetValueW receives one writable DWORD and static strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            w!("UBR"),
            RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &mut bytes,
        )
    };
    if status != 0 || bytes != 4 {
        return Err("UBR_INACCESIBLE");
    }
    Ok(value)
}
fn identify() -> Check<Os> {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    let mut sku = 0;
    // SAFETY: SDK-sized output buffers live for both synchronous API calls.
    if unsafe { RtlGetVersion(&mut version) } != 0 {
        return Err("VERSION_INACCESIBLE");
    }
    if (version.dwMajorVersion, version.dwMinorVersion) != (10, 0) {
        return Err("PRODUCTO_DESCONOCIDO");
    }
    if unsafe { GetProductInfo(10, 0, 0, 0, &mut sku) } == 0 {
        return Err("EDICION_INACCESIBLE");
    }
    let build = version.dwBuildNumber;
    if current_version("build")? != build.to_string() {
        return Err("CONFLICTO_BUILD");
    }
    Ok(Os {
        sku,
        release: current_version("release")?,
        build,
        ubr: revision()?,
    })
}
pub(crate) fn today() -> u32 {
    let mut t = SYSTEMTIME::default();
    // SAFETY: GetSystemTime fills a SYSTEMTIME in UTC.
    unsafe { GetSystemTime(&mut t) };
    u32::from(t.wYear) * 10000 + u32::from(t.wMonth) * 100 + u32::from(t.wDay)
}
#[derive(Debug, PartialEq)]
enum Outcome {
    BaseOnly(u32),
    Security(u32),
    Below,
    EndOfSupport,
    Unknown(&'static str),
}
fn evaluate(os: &Os, date: u32) -> Outcome {
    use Outcome::*;
    if date < START {
        return Unknown("FECHA_ANTERIOR");
    }
    if date >= END_EXCLUSIVE {
        return Unknown("CATALOGO_VENCIDO");
    }
    if edition(os.sku).is_none() {
        return Unknown("EDICION_NO_CUBIERTA");
    }
    if os.release == "24H2" && os.build == 26100 {
        return EndOfSupport;
    }
    let Some(row) = BRANCHES
        .iter()
        .find(|b| b.release == os.release && b.build == os.build)
    else {
        return Unknown("RAMA_NO_CUBIERTA");
    };
    if os.ubr < row.monthly {
        return Below;
    }
    if os.ubr == row.monthly {
        return BaseOnly(row.kb);
    }
    match row.known.iter().find(|(ubr, _)| *ubr == os.ubr) {
        Some((_, kb)) => Security(*kb),
        None => Unknown("REVISION_NO_CATALOGADA"),
    }
}
pub fn diagnose(attempt: Option<&mut crate::simulation::Evaluation>, date: u32) -> Option<u32> {
    use Event::*;
    let start = Instant::now();
    let mut out = std::io::stdout();
    let result = match identify() {
        Ok(os) => {
            let _ = writeln!(
                out,
                "FG K1.6 LOCAL edicion={} rama={} build={}.{}",
                edition(os.sku).unwrap_or("OTRA"),
                os.release,
                os.build,
                os.ubr
            );
            evaluate(&os, date)
        }
        Err(e) => Outcome::Unknown(e),
    };
    let reference = match result {
        Outcome::Security(kb) | Outcome::BaseOnly(kb) => {
            let _ = writeln!(out, "FG K1.6 REFERENCIA_BUILD=KB{kb}");
            Some(kb)
        }
        _ => None,
    };
    let (state, reason, event) = match result {
        Outcome::Security(_) => ("CUMPLE", "NIVEL_SEGURIDAD_OOB", K19E_SECURITY_MATCH),
        Outcome::BaseOnly(_) => ("INDETERMINADO", "SOLO_MENSUAL", K16_MONTHLY_MATCH),
        Outcome::Below => ("NO_CUMPLE", "REVISION_INFERIOR", K16_MONTHLY_BELOW),
        Outcome::EndOfSupport => ("NO_CUMPLE", "FIN_SOPORTE_EDICION", K16_UNSUPPORTED),
        Outcome::Unknown(e) => ("INDETERMINADO", e, K16_UPDATES_UNKNOWN),
    };
    if let Some(attempt) = attempt {
        attempt.report(
            "UPDATES",
            match reason {
                "NIVEL_SEGURIDAD_OOB" => "SECURITY",
                "SOLO_MENSUAL" => "BASE_ONLY",
                "REVISION_INFERIOR" => "BELOW",
                "FIN_SOPORTE_EDICION" => "UNSUPPORTED",
                "CATALOGO_VENCIDO" => "EXPIRED",
                _ => "UNKNOWN",
            },
        );
        record(event);
    }
    let _ = writeln!(
        out,
        "FG K1.6 DIAGNOSTICO ACUMULATIVA_SO={state} motivo={reason} catalogo={CATALOG} utc={date} us={}",
        start.elapsed().as_micros()
    );
    reference
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::*;
    fn home() -> Os {
        Os {
            sku: PRODUCT_CORE,
            release: "26H2".into(),
            build: 26300,
            ubr: 10251,
        }
    }
    #[test]
    fn december_reference_across_editions_and_dates() {
        // Independent snapshot from the Windows 11 release history, 2026-12-17.
        // Do not derive expected KB numbers or dates from BRANCHES.
        for (release, build, revisions) in [
            (
                "25H2",
                26200,
                [(10248, 5135566), (10251, 5143579), (10253, 5143899)],
            ),
            (
                "26H2",
                26300,
                [(10248, 5135566), (10251, 5143579), (10253, 5143899)],
            ),
            (
                "26H1",
                28000,
                [(3779, 5135564), (3782, 5143578), (3784, 5143901)],
            ),
        ] {
            for sku in [
                PRODUCT_CORE,
                PRODUCT_CORE_N,
                PRODUCT_CORE_SINGLELANGUAGE,
                PRODUCT_PROFESSIONAL,
                PRODUCT_PROFESSIONAL_N,
            ] {
                for (ubr, kb) in revisions {
                    let os = Os {
                        sku,
                        build,
                        release: release.into(),
                        ubr,
                    };
                    for date in [20261217, 20261231, 20270101, 20270111] {
                        let expected = if kb == 5135566 || kb == 5135564 {
                            BaseOnly(kb)
                        } else {
                            Security(kb)
                        };
                        assert_eq!(evaluate(&os, date), expected);
                    }
                    assert_eq!(evaluate(&os, 20261216), Unknown("FECHA_ANTERIOR"));
                    assert_eq!(evaluate(&os, 20270112), Unknown("CATALOGO_VENCIDO"));
                }
                let mut os = Os {
                    sku,
                    build,
                    release: release.into(),
                    ubr: revisions[0].0 - 1,
                };
                assert_eq!(evaluate(&os, 20270112), Unknown("CATALOGO_VENCIDO"));
                os.ubr = revisions[0].0 + 1;
                assert_eq!(evaluate(&os, 20261217), Unknown("REVISION_NO_CATALOGADA"));
            }
        }
    }
    #[test]
    fn monthly_boundaries() {
        for row in BRANCHES {
            let mut os = Os {
                build: row.build,
                release: row.release.into(),
                ubr: row.monthly - 1,
                ..home()
            };
            assert_eq!(evaluate(&os, START), Below);
            os.ubr += 1;
            assert_eq!(evaluate(&os, START), BaseOnly(row.kb));
            for &(revision, kb) in row.known {
                os.ubr = revision;
                assert_eq!(evaluate(&os, START), Security(kb));
            }
        }
    }
    #[test]
    fn exact_release_and_build() {
        let mut os = home();
        os.release = "25H2".into();
        assert!(matches!(evaluate(&os, START), Unknown(_)));
        os.build = 28000;
        assert!(matches!(evaluate(&os, START), Unknown(_)));
    }
    #[test]
    fn no_future_guess() {
        let os = Os {
            ubr: 99999,
            ..home()
        };
        assert_eq!(evaluate(&os, START), Unknown("REVISION_NO_CATALOGADA"));
    }
    #[test]
    fn catalog_window() {
        assert_eq!(evaluate(&home(), 20261216), Unknown("FECHA_ANTERIOR"));
        assert_eq!(evaluate(&home(), 20270111), Security(5143579));
        assert_eq!(evaluate(&home(), 20270112), Unknown("CATALOGO_VENCIDO"));
    }
    #[test]
    fn support_depends_on_edition() {
        let mut os = Os {
            build: 26100,
            release: "24H2".into(),
            ..home()
        };
        assert_eq!(evaluate(&os, START), EndOfSupport);
        os.sku = PRODUCT_ENTERPRISE;
        assert!(matches!(evaluate(&os, START), Unknown(_)));
    }
    #[test]
    fn unknown_skus() {
        for sku in [0, PRODUCT_ENTERPRISE, PRODUCT_STANDARD_SERVER] {
            assert_eq!(
                evaluate(&Os { sku, ..home() }, START),
                Unknown("EDICION_NO_CUBIERTA")
            );
        }
    }
    #[test]
    fn different_revision_scales() {
        let os = Os {
            build: 28000,
            release: "26H1".into(),
            ubr: 3779,
            sku: PRODUCT_PROFESSIONAL,
        };
        assert_eq!(evaluate(&os, START), BaseOnly(5135564));
        assert_eq!(
            evaluate(
                &Os {
                    ubr: 3779,
                    ..home()
                },
                START
            ),
            Below
        );
    }
}
