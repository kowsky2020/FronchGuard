use std::time::Instant;
#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "FG-K17/1 BEGIN 8
FG-K17/1 UEFI ON
FG-K17/1 BOOT REPORTED_ON
FG-K17/1 TPM STORAGE
FG-K17/1 VBS INFERRED
FG-K17/1 HVCI ON
FG-K17/1 KMCI EXTRA
FG-K17/1 DRIVERS INFERRED
FG-K17/1 UPDATES MONTHLY
FG-K17/1 END 8";
    fn sample(text: &str) -> Report {
        let mut r = Report::default();
        for line in text.lines() {
            r.line(line);
        }
        r
    }
    #[test]
    fn handles_mixed_evidence() {
        let r = sample(SAMPLE);
        assert!(r.complete);
        assert_eq!(
            r.rows.map(|row| row.unwrap().0),
            [
                UI_GREEN, AMBER, UI_GREEN, AMBER, UI_GREEN, AMBER, AMBER, UI_GREEN
            ]
        );
        for (id, code) in [
            ("UEFI", "OFF"),
            ("BOOT", "OFF"),
            ("HVCI", "STOPPED"),
            ("TPM", "NOT_READY"),
            ("UPDATES", "BELOW"),
            ("KMCI", "OFF"),
        ] {
            assert_eq!(decode(id, code).unwrap().0, RED);
        }
        for id in IDS {
            assert_eq!(decode(id, "UNKNOWN").unwrap().0, AMBER);
        }
    }
    #[test]
    fn validated_report_preserves_limits() {
        let data = SAMPLE
            .replace("VBS INFERRED", "VBS ON")
            .replace("KMCI EXTRA", "KMCI ENFORCED_EXTRA")
            .replace("DRIVERS INFERRED", "DRIVERS LOADED");
        let r = sample(&data);
        assert!(r.complete);
        assert_eq!(r.rows[1].unwrap().0, AMBER);
        assert!(r.rows[5].unwrap().2.contains("sin clasificar"));
        assert!(r.rows[6].unwrap().2.contains("este arranque"));
        for id in ["VBS", "HVCI", "DRIVERS", "BOOT"] {
            assert_eq!(decode(id, "CONFLICT").unwrap().0, AMBER);
        }
    }
    #[test]
    fn boot_evidence_and_retries() {
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            for (value, color) in [
                ("MEASURED_ON", UI_GREEN),
                ("CONFLICT", AMBER),
                ("MEASURED_OFF", RED),
                ("REPORTED_ON", AMBER),
                ("UNKNOWN", AMBER),
            ] {
                g.security.new_session();
                for line in SAMPLE.replace("REPORTED_ON", value).lines() {
                    g.line(line);
                }
                assert!(g.security.report.complete);
                assert_eq!(g.security.report.rows[1].unwrap().0, color);
                assert!(!g.fault && !g.tls && !g.paired && !g.was_active && !g.supervision);
            }
        }
    }
    #[test]
    fn validation_matrix_both_profiles() {
        let positive = ["ON", "ON", "STORAGE", "ON", "ON", "ON", "LOADED", "MONTHLY"];
        let adverse = [
            "OFF",
            "OFF",
            "NOT_READY",
            "OFF",
            "STOPPED",
            "OFF",
            "AUDIT",
            "BELOW",
        ];
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            for changed in 0..=8 {
                for unknown in [false, true] {
                    g.security.new_session();
                    g.line("FG-K17/1 BEGIN 8");
                    for (i, id) in IDS.iter().enumerate() {
                        let code = if i != changed {
                            positive[i]
                        } else if unknown {
                            "UNKNOWN"
                        } else {
                            adverse[i]
                        };
                        g.line(&format!("FG-K17/1 {id} {code}"));
                    }
                    g.line("FG-K17/1 END 8");
                    assert!(g.security.report.complete);
                    for (i, r) in g.security.report.rows.iter().enumerate() {
                        assert_eq!(r.unwrap().0 == UI_GREEN, i != changed);
                    }
                    assert!(!g.tls && !g.paired && !g.was_active && !g.fault && !g.supervision);
                }
            }
        }
    }
    #[test]
    fn compatibility_matrix_without_authorization_changes() {
        // Independent reference labels. Masking a result changes observability,
        // never the known synthetic machine state. Do not derive expectations
        // from classify(), the GUI colors or a previous attempt.
        const GOOD: [&str; 8] = [
            "ON",
            "MEASURED_ON",
            "STORAGE",
            "ON",
            "ON",
            "ENFORCED_EXTRA",
            "LOADED",
            "MONTHLY",
        ];
        const LIMITED: [&str; 8] = [
            "UNKNOWN",
            "REPORTED_ON",
            "UNKNOWN",
            "INFERRED",
            "CONFIGURED",
            "EXTRA",
            "INFERRED",
            "EXPIRED",
        ];
        const BAD: [&str; 8] = [
            "OFF",
            "MEASURED_OFF",
            "NOT_READY",
            "OFF",
            "STOPPED",
            "OFF",
            "AUDIT",
            "BELOW",
        ];
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            let mut replay =
                |codes: [&str; 8], expected: Decision, unknown: usize, failed: usize| {
                    g.security.new_session();
                    g.line("FG-K17/1 BEGIN 8");
                    for (id, code) in IDS.iter().zip(codes) {
                        g.line(&format!("FG-K17/1 {id} {code}"));
                    }
                    g.line(&format!("FG-K19/1 K1.9-SIM-1 {} true", expected.code()));
                    g.line("FG-K17/1 END 8");
                    let r = &g.security.report;
                    assert!(
                        r.complete && !r.invalid && r.simulation_saved == Some(true),
                        "{codes:?}"
                    );
                    let count = |status| {
                        r.evaluation
                            .readings()
                            .iter()
                            .filter(|v| v.status == status)
                            .count()
                    };
                    assert_eq!(
                        (count(Status::Unknown), count(Status::Fail)),
                        (unknown, failed)
                    );
                    for (row, reading) in r.rows.iter().zip(r.evaluation.readings()) {
                        assert_eq!(
                            row.unwrap().0,
                            match reading.status {
                                Status::Pass => UI_GREEN,
                                Status::Fail => RED,
                                Status::Unknown => AMBER,
                            }
                        );
                    }
                    assert!(!g.tls && !g.paired && !g.was_active && !g.fault && !g.supervision);
                    assert_eq!(g.steam, Some(steam));
                };
            for mask in 0u16..256 {
                let masked = std::array::from_fn(|i| {
                    if mask & (1 << i) == 0 {
                        GOOD[i]
                    } else {
                        LIMITED[i]
                    }
                });
                let missing = mask.count_ones() as usize;
                replay(
                    masked,
                    if mask == 0 {
                        Decision::Continue
                    } else {
                        Decision::DenyUnknown
                    },
                    missing,
                    0,
                );
                // Keep a confirmed negative visible amid any subset of other gaps.
                for i in 0..8 {
                    if mask & (1 << i) != 0 {
                        continue;
                    }
                    let mut changed = masked;
                    changed[i] = BAD[i];
                    if i == 6 {
                        // A policy in audit mode does not establish system-wide absence of blocking.
                        replay(changed, Decision::DenyUnknown, missing + 1, 0);
                    } else {
                        replay(changed, Decision::DenyFailed, missing, 1);
                    }
                }
            }
            // Recover from the fully masked report with each supported positive variant.
            for boot in ["ON", "MEASURED_ON"] {
                for ci in ["ON", "ENFORCED_EXTRA"] {
                    let mut restored = GOOD;
                    restored[1] = boot;
                    restored[5] = ci;
                    replay(restored, Decision::Continue, 0, 0);
                }
            }
        }
    }
    #[test]
    fn simulated_denial_preserves_session_and_auth_loss() {
        for steam in [true, false] {
            for (hvci, decision) in [
                ("ON", "DENEGARIA_INDETERMINADO"),
                ("STOPPED", "DENEGARIA_INCUMPLIMIENTO"),
            ] {
                let mut g = Gui::new(PathBuf::new());
                g.steam = Some(steam);
                g.security.new_session();
                g.line("GAME SUPERVISED: pid=10");
                g.line("AUTHENTICATED (mTLS)");
                g.line("GAME PAIR accepted");
                g.line("HEARTBEAT ACK seq=1");
                let beat = g.beat;
                assert!(beat.is_some() && g.was_active);
                let frame = SAMPLE.replace("MONTHLY","SECURITY").replace("HVCI ON", &format!("HVCI {hvci}")).replace(
                    "FG-K17/1 END 8",
                    &format!("FG-K19C/1 READ DENIED DENIED SKIPPED false\nFG-K19/1 K1.9-SIM-5 {decision} true\nFG-K17/1 END 8"),
                );
                for line in frame.lines() {
                    g.line(line);
                }
                assert!(
                    g.security.report.complete
                        && g.tls
                        && g.paired
                        && g.supervision
                        && g.was_active
                        && !g.fault
                );
                assert_eq!(g.beat, beat);
                g.line("AUTH lost: disconnected");
                for line in frame.lines() {
                    g.line(line);
                }
                assert!(!g.tls && !g.paired && g.beat.is_none());
            }
        }
    }
    #[test]
    fn restricted_readings_do_not_prove_failure() {
        let frame = SAMPLE.replace("REPORTED_ON", "MEASURED_ON").replace(
            "FG-K17/1 END 8",
            "FG-K19/1 K1.9-SIM-1 DENEGARIA_INDETERMINADO true\nFG-K17/1 END 8",
        );
        let r = sample(&frame);
        assert!(
            r.complete
                && r.evaluation
                    .readings()
                    .iter()
                    .all(|v| v.status != Status::Fail)
        );
        for scale in [1.0, 1.5, 2.0] {
            check_layout(&frame, scale);
        }
    }
    #[test]
    fn simulation_does_not_change_session_even_if_logging_fails() {
        let mixed = SAMPLE.replace("HVCI ON", "HVCI STOPPED").replace(
            "FG-K17/1 END 8",
            "FG-K19/1 K1.9-SIM-1 DENEGARIA_INCUMPLIMIENTO false\nFG-K17/1 END 8",
        );
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            g.security.new_session();
            for line in mixed.lines() {
                g.line(line);
            }
            assert!(g.security.report.complete);
            assert_eq!(g.security.report.simulation_saved, Some(false));
            assert!(!g.tls && !g.paired && !g.was_active && !g.fault && !g.supervision);
            g.security.new_session();
            assert_eq!(g.security.report.simulation_saved, None);
        }
        check_layout(&mixed, 2.0);
    }
    #[test]
    fn source_details_are_optional_strict_and_advisory() {
        let marker = "FG-K19C/1 READ DENIED DENIED SKIPPED false";
        let data = SAMPLE.replace(
            "FG-K17/1 END 8",
            &format!("{marker}\nFG-K19/1 K1.9-SIM-1 DENEGARIA_INDETERMINADO true\nFG-K17/1 END 8"),
        );
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            for (details, tool) in [
                (marker, Access::Read),
                (
                    "FG-K19C/1 TIMEOUT SKIPPED SKIPPED SKIPPED true",
                    Access::Timeout,
                ),
                ("", Access::Skipped),
            ] {
                g.security.new_session();
                for line in data.replace(marker, details).lines() {
                    g.line(line);
                }
                let r = &g.security.report;
                assert!(r.complete && !r.invalid && !g.fault && !g.tls && !g.paired);
                assert_eq!(r.evaluation.sources.tool, tool);
                assert_eq!(r.evaluation.decision(false), Decision::DenyUnknown);
            }
        }
        for bad in [
            data.replace(marker, &format!("{marker}\n{marker}")),
            data.replace("K19C/1", "K19C/2"),
            data.replace("DENIED", "private"),
            data.replace("SKIPPED", "READ"),
            data.replace("false", "0"),
            SAMPLE.replace("FG-K17/1 END 8", &format!("{marker}\nFG-K17/1 END 8")),
        ] {
            assert!(sample(&bad).invalid);
        }
        for scale in [1.0, 1.5, 2.0] {
            check_layout(&data, scale);
        }
    }
    #[test]
    fn all_three_state_combinations_in_both_profiles() {
        // The driver policy has no conclusive negative in this vocabulary.
        // Audit therefore represents a second form of insufficient evidence.
        let codes = [
            ["ON", "OFF", "UNKNOWN"],
            ["ON", "OFF", "UNKNOWN"],
            ["STORAGE", "NOT_READY", "UNKNOWN"],
            ["ON", "OFF", "UNKNOWN"],
            ["ON", "STOPPED", "UNKNOWN"],
            ["ON", "OFF", "UNKNOWN"],
            ["FILE_ACTIVE", "AUDIT", "UNKNOWN"],
            ["SECURITY", "BELOW", "EXPIRED"],
        ];
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            for n in 0..3usize.pow(8) {
                let mut k = n;
                let states: [usize; 8] = std::array::from_fn(|_| {
                    let digit = k % 3;
                    k /= 3;
                    digit
                });
                let [uefi, boot, tpm, vbs, hvci, kmci, _, updates] = states;
                let failure = [uefi, tpm, hvci, kmci, updates].contains(&1)
                    || (uefi == 0 && boot == 1)
                    || (vbs == 1 && hvci != 0);
                let expected = if failure {
                    "DENEGARIA_INCUMPLIMIENTO"
                } else if n == 0 {
                    "CONTINUARIA"
                } else {
                    "DENEGARIA_INDETERMINADO"
                };
                g.security.new_session();
                g.line("FG-K17/1 BEGIN 8");
                for ((id, options), state) in IDS.iter().zip(codes).zip(states) {
                    g.line(&format!("FG-K17/1 {id} {}", options[state]));
                }
                g.line("FG-K19C/1 READ READ READ READ false");
                g.line(&format!("FG-K19/1 K1.9-SIM-5 {expected} true"));
                g.line("FG-K17/1 END 8");
                assert!(
                    g.security.report.complete && !g.security.report.legacy,
                    "{states:?}"
                );
                assert!(!g.tls && !g.paired && !g.fault && !g.supervision && !g.was_active);
            }
        }
    }
    #[test]
    fn integral_report_requires_sources_and_reconciles_conflicts() {
        let data=SAMPLE.replace("REPORTED_ON","MEASURED_ON").replace("VBS INFERRED","VBS ON")
            .replace("KMCI EXTRA","KMCI ON").replace("DRIVERS INFERRED","DRIVERS FILE_ACTIVE").replace("MONTHLY","SECURITY")
            .replace("FG-K17/1 END 8","FG-K19C/1 READ READ READ READ false\nFG-K19/1 K1.9-SIM-5 CONTINUARIA true\nFG-K17/1 END 8");
        let v4 = data
            .replace("SIM-5", "SIM-4")
            .replace("FILE_ACTIVE", "ACTIVE_MATCH");
        assert!(sample(&v4).complete && sample(&v4).legacy);
        assert!(sample(&v4.replace("SIM-4", "SIM-5")).invalid);
        let previous = data
            .replace("SIM-5", "SIM-3")
            .replace("FILE_ACTIVE", "MATCHED");
        assert!(sample(&previous).complete && sample(&previous).legacy);
        assert!(sample(&previous.replace("SIM-3", "SIM-5")).invalid);
        let legacy = data
            .replace("SIM-5", "SIM-2")
            .replace("KMCI ON", "KMCI ENFORCED_EXTRA")
            .replace("FILE_ACTIVE", "LOADED")
            .replace("SECURITY", "MONTHLY");
        assert!(sample(&legacy).legacy && sample(&legacy).complete);
        assert!(sample(&legacy.replace("SIM-2", "SIM-3")).invalid);
        assert!(sample(&data.replace("SIM-5", "SIM-2")).invalid);
        for (before, after) in [
            ("KMCI ON", "KMCI UNMAPPED"),
            ("FILE_ACTIVE", "OTHER_VERSION"),
            ("FILE_ACTIVE", "EXPIRED"),
            ("FILE_ACTIVE", "FILE_DENIED"),
            ("FILE_ACTIVE", "FILE_UNKNOWN"),
            ("FILE_ACTIVE", "FILE_CHANGED"),
            ("FILE_ACTIVE", "LIVE_TIMEOUT"),
            ("FILE_ACTIVE", "LOAD_ONLY"),
            ("SECURITY", "BASE_ONLY"),
        ] {
            let changed = data.replace(before, after);
            assert!(sample(&changed).invalid);
            let uncertain = changed.replace("CONTINUARIA", "DENEGARIA_INDETERMINADO");
            let r = sample(&uncertain);
            assert!(r.complete && !r.legacy);
            assert_eq!(
                r.rows
                    .iter()
                    .flatten()
                    .filter(|row| row.0 == UI_GREEN)
                    .count(),
                7
            );
            check_layout(&uncertain, 2.);
        }
        let denied = data.replace("READ READ READ READ", "READ DENIED DENIED SKIPPED");
        assert!(sample(&denied).invalid);
        assert!(sample(&data.replace("FG-K19C/1 READ READ READ READ false\n", "")).invalid);
        let unknown = denied.replace("CONTINUARIA", "DENEGARIA_INDETERMINADO");
        let expired = data
            .replace("SECURITY", "EXPIRED")
            .replace("CONTINUARIA", "DENEGARIA_INDETERMINADO");
        let fail = unknown
            .replace("TPM STORAGE", "TPM INCOMPATIBLE")
            .replace("DENEGARIA_INDETERMINADO", "DENEGARIA_INCUMPLIMIENTO");
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            for (frame, n) in [
                (&data, 8),
                (&unknown, 6),
                (&expired, 7),
                (&fail, 5),
                (&data, 8),
            ] {
                g.security.new_session();
                for line in frame.lines() {
                    g.line(line);
                }
                let r = &g.security.report;
                assert!(
                    r.complete
                        && !r.invalid
                        && !r.legacy
                        && !g.fault
                        && !g.paired
                        && !g.tls
                        && !g.supervision
                );
                assert_eq!(
                    r.rows
                        .iter()
                        .flatten()
                        .filter(|row| row.0 == UI_GREEN)
                        .count(),
                    n
                );
            }
        }
        for scale in [1., 1.5, 2.] {
            check_layout(&unknown, scale);
        }
    }
    #[test]
    fn simulation_requires_consistent_marker() {
        let marker = "FG-K19/1 K1.9-SIM-1 DENEGARIA_INDETERMINADO true";
        let frame = SAMPLE.replace("FG-K17/1 END 8", &format!("{marker}\nFG-K17/1 END 8"));
        assert_eq!(sample(SAMPLE).simulation_saved, None);
        assert_eq!(sample(&frame).simulation_saved, Some(true));
        for bad in [
            format!("{marker}\n{SAMPLE}"),
            frame.replace(marker, &format!("{marker}\n{marker}")),
            frame.replace("SIM-1", "SIM-2"),
            frame.replace("true", "1"),
            frame.replace("DENEGARIA_INDETERMINADO", "CONTINUARIA"),
        ] {
            assert!(sample(&bad).invalid);
        }
    }
    #[test]
    fn rejects_invalid_frames() {
        for bad in [
            SAMPLE.replace("BOOT", "UEFI"),
            SAMPLE.replace("UEFI ON", "UEFI private-data"),
            SAMPLE.replace("BEGIN 8", "BEGIN 7"),
            SAMPLE.replace("END 8", ""),
            SAMPLE.replace("K17/1", "K17/2"),
            SAMPLE.repeat(2),
        ] {
            assert!(!sample(&bad).complete);
        }
    }
    #[test]
    fn session_does_not_authorize_or_inherit() {
        for steam in [true, false] {
            let mut g = Gui::new(PathBuf::new());
            g.steam = Some(steam);
            g.security.new_session();
            for line in SAMPLE.lines() {
                g.line(line);
            }
            assert!(g.security.report.complete);
            assert!(!g.tls && !g.paired && !g.was_active && !g.fault && !g.supervision);
            g.security.new_session();
            g.line("FG-K17/1 BEGIN 8");
            g.line("FG-K17/1 UEFI ON");
            g.security.finish_session();
            assert!(
                g.security.error.is_some() && g.security.report.rows.iter().all(Option::is_none)
            );
        }
    }
    #[test]
    fn release_verification_remains_required() {
        assert!(check(Path::new("nonexistent-k17-test-directory")).is_err());
    }
    #[test]
    fn manual_result_cannot_replace_new_session() {
        let (tx, rx) = mpsc::channel();
        let mut p = Panel {
            manual: Some(rx),
            ..Default::default()
        };
        tx.send(Ok(sample(SAMPLE))).unwrap();
        p.new_session();
        p.poll();
        assert!(p.session && !p.report.complete && p.updated.is_none());
    }
    #[test]
    fn headless_layout() {
        check_layout(SAMPLE, 1.0);
    }
    fn check_layout(data: &str, scale: f32) {
        let ctx = egui::Context::default();
        ui_theme(&ctx);
        let mut g = Gui::new(PathBuf::new());
        g.paths = [String::new(), String::new()];
        g.security.report = sample(data);
        g.security.updated = Some(Instant::now());
        for width in [500., 570., 600., 620.] {
            for open in [false, true] {
                g.security.open = open;
                let mut input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(width, 800.),
                    )),
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(scale);
                let output = ctx.run(input, |ctx| g.render(ctx));
                assert_eq!(ctx.pixels_per_point(), scale);
                let mut labels = Vec::new();
                for clipped in output.shapes {
                    if let egui::Shape::Text(t) = clipped.shape {
                        let rect = t.visual_bounding_rect();
                        assert!(
                            rect.right() <= width + 1.0,
                            "{} at {:?}",
                            t.galley.text(),
                            rect
                        );
                        labels.push(t.galley.text().to_string());
                    }
                }
                assert!(
                    labels.iter().any(|t| t == "Seguridad de Windows"),
                    "{labels:?}"
                );
                if open {
                    for name in NAMES {
                        assert!(
                            labels.iter().any(|t| t == name),
                            "{name} missing in {labels:?}"
                        );
                    }
                }
            }
        }
    }
    #[test]
    #[ignore = "Requires a locally captured --fg-security-check transcript"]
    fn captured_worker_output() {
        let data = std::env::var("FG_TEST_K17").unwrap();
        let report = sample(&data);
        assert!(report.complete && !report.invalid);
        assert!(report.rows.iter().all(Option::is_some));
        for scale in [1.0, 1.5, 2.0] {
            check_layout(&data, scale);
        }
    }
}

#[cfg(test)]
use crate::simulation::Status;
use crate::simulation::{Access, Decision, Evaluation, Evidence, IDS, POLICY, Sources};
const NAMES: [&str; 8] = [
    "Arranque UEFI",
    "Secure Boot",
    "TPM 2.0",
    "Seguridad basada en virtualización (VBS)",
    "Integridad de memoria (HVCI)",
    "Integridad del kernel",
    "Controladores vulnerables",
    "Actualizaciones de Windows",
];
const AMBER: Color32 = Color32::from_rgb(246, 191, 99);
const RED: Color32 = Color32::from_rgb(252, 128, 128);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Row(Color32, &'static str, &'static str);

// Only fixed messages reach the screen. Session output is never copied into a row.
fn decode(id: &str, code: &str) -> Option<Row> {
    let (color, status, detail) = match (id, code) {
        ("UEFI", "ON") => (UI_GREEN, "UEFI", "Windows inició en modo UEFI."),
        ("UEFI", "OFF") => (RED, "BIOS", "Windows inició en modo BIOS heredado."),
        ("BOOT", "ON") => (
            UI_GREEN,
            "Activo",
            "La variable de arranque del firmware confirma Secure Boot.",
        ),
        ("BOOT", "OFF") => (
            RED,
            "Inactivo",
            "El firmware informa que Secure Boot está desactivado.",
        ),
        ("BOOT", "MEASURED_ON") => (
            UI_GREEN,
            "Activo al arrancar",
            "La medición de Secure Boot de esta sesión en PCR 7 coincide con el estado activo que informa Windows.",
        ),
        ("BOOT", "MEASURED_OFF") => (
            RED,
            "Inactivo al arrancar",
            "La medición de esta sesión en PCR 7 y Windows indican que Secure Boot estaba desactivado.",
        ),
        ("BOOT", "REPORTED_ON") => (
            AMBER,
            "Windows indica activo",
            "Windows informa Secure Boot activo. Falta comprobarlo directamente en el firmware.",
        ),
        ("BOOT", "REPORTED_OFF") => (
            AMBER,
            "Windows indica inactivo",
            "Windows informa Secure Boot inactivo. No se pudo confirmar en el firmware.",
        ),
        ("TPM", "STORAGE") => (
            UI_GREEN,
            "Listo para almacenamiento",
            "TPM 2.0 inicializado y disponible para almacenamiento. La atestación se evalúa por separado.",
        ),
        ("TPM", "NOT_READY") => (
            RED,
            "Sin preparar",
            "Windows detectó el TPM, pero no está listo para almacenamiento.",
        ),
        ("TPM", "INCOMPATIBLE") => (
            RED,
            "Sin TPM 2.0 compatible",
            "Windows no detectó un TPM compatible con la versión 2.0.",
        ),
        ("VBS", "ON") => (
            UI_GREEN,
            "En ejecución",
            "DeviceGuard confirma que la seguridad basada en virtualización está en ejecución.",
        ),
        ("VBS", "OFF") => (
            RED,
            "Sin ejecutar",
            "DeviceGuard informa que VBS no se está ejecutando.",
        ),
        ("VBS", "INFERRED") => (
            AMBER,
            "Inferido por HVCI",
            "La integridad de memoria está activa. Falta una lectura directa de la ejecución de VBS.",
        ),
        ("HVCI", "ON") => (
            UI_GREEN,
            "En ejecución",
            "El indicador de ejecución de Windows confirma la integridad de memoria.",
        ),
        ("HVCI", "OFF") => (
            RED,
            "Inactiva",
            "Windows informa que la integridad de memoria está detenida.",
        ),
        ("HVCI", "STOPPED") => (
            RED,
            "Sin ejecutar",
            "La integridad de memoria está configurada pero no se está ejecutando.",
        ),
        ("KMCI", "ON") => (
            UI_GREEN,
            "Activa",
            "Windows aplica integridad de código en modo kernel. No certifica cada controlador.",
        ),
        ("KMCI", "OFF") => (
            RED,
            "Inactiva",
            "Windows informa que la integridad de código en modo kernel está inactiva.",
        ),
        ("KMCI", "KERNEL_MISMATCH") => (
            AMBER,
            "Lecturas incompatibles",
            "El indicador de HVCI del kernel no coincide con el estado de ejecución informado por Windows. Volvé a comprobar.",
        ),
        ("KMCI","NATIVE_CI") if cfg!(feature="d3") => (
            UI_GREEN,"Aplicación confirmada","El kernel y DeviceGuard confirman la protección. Opciones adicionales 0xC000 sin clasificar."),
        ("DRIVERS","HVCI_BLOCKLIST") if cfg!(feature="d3") => (
            UI_GREEN,"Corroborada por HVCI","HVCI en ejecución, carga del arranque y huella coincidentes. CiTool denegó la consulta directa."),
        ("KMCI", "UNMAPPED") => (
            AMBER,
            "Activa con reservas",
            "Windows aplica la integridad de código y DeviceGuard confirma la política. Quedan opciones del kernel sin identificar.",
        ),
        ("KMCI", "ENFORCED_EXTRA") => (
            UI_GREEN,
            "Aplicación confirmada",
            "Windows indica KMCI activa y DeviceGuard confirma la aplicación de la política. Siguen sin clasificar opciones adicionales del kernel.",
        ),
        ("KMCI", "EXTRA") => (
            AMBER,
            "Activa con reservas",
            "KMCI está activa. Windows devolvió opciones adicionales sin clasificar.",
        ),
        ("KMCI", "REVIEW") => (
            AMBER,
            "Revisar",
            "KMCI está activa en un modo que requiere revisión.",
        ),
        ("DRIVERS", "FILE_ACTIVE") => (
            UI_GREEN,
            "Política corroborada",
            "El archivo coincide con la huella del evento 3099. CiTool confirma la aplicación de la versión de referencia.",
        ),
        ("DRIVERS", "FILE_DENIED") => (
            AMBER,
            "Carga corroborada",
            "La huella del archivo coincide con la carga de este arranque. Windows denegó la consulta de la política activa.",
        ),
        ("DRIVERS", "FILE_UNKNOWN") => (
            AMBER,
            "Huella sin confirmar",
            "Falta una huella válida o no se pudo leer el archivo de la política de Windows.",
        ),
        ("DRIVERS", "FILE_CHANGED") => (
            AMBER,
            "Huella diferente",
            "El archivo difiere de la carga registrada. Puede haber una actualización pendiente. No se confirmó la política activa.",
        ),
        ("DRIVERS", "ACTIVE_MATCH") => (
            UI_GREEN,
            "Aplicación corroborada",
            "CiTool y el evento 3099 coinciden en la política de Microsoft y su versión de referencia. No se certifica el contenido de cada regla.",
        ),
        ("DRIVERS", "LIVE_DENIED") => (
            AMBER,
            "Carga sin confirmar ahora",
            "La versión cargada coincide con la referencia. Windows denegó la consulta de la política actual. No hace falta elevar permisos para jugar.",
        ),
        ("DRIVERS", "LIVE_TIMEOUT") => (
            AMBER,
            "Consulta agotada",
            "Se registró la carga de la versión de referencia. CiTool no respondió a tiempo.",
        ),
        ("DRIVERS", "LOAD_ONLY") => (
            AMBER,
            "Solo carga observada",
            "Se registró la carga de la versión de referencia. No se pudo verificar su aplicación actual.",
        ),
        ("DRIVERS", "MATCHED") => (
            UI_GREEN,
            "Versión corroborada",
            "El evento 3099 de este arranque indica aplicación sin auditoría de la versión 10.0.29545.0. Coincide con la referencia publicada. No garantiza que sea la más reciente.",
        ),
        ("DRIVERS", "OTHER_VERSION") => (
            AMBER,
            "Otra versión",
            "La política cargada no coincide con la versión de referencia. Una versión distinta requiere verificación.",
        ),
        ("DRIVERS", "EXPIRED") => (
            AMBER,
            "Referencia vencida",
            "Venció el plazo de revisión de la lista de controladores del diagnóstico.",
        ),
        ("DRIVERS", "LOADED") => (
            UI_GREEN,
            "Carga corroborada",
            "Windows registró la carga de la política de Microsoft sin auditoría en este arranque. HVCI y la política de integridad están activos. No se verificó la última versión de la lista.",
        ),
        ("DRIVERS", "AUDIT") => (
            AMBER,
            "En auditoría",
            "El registro de carga indica auditoría. No se confirmó el bloqueo efectivo.",
        ),
        ("DRIVERS", "INFERRED") => (
            AMBER,
            "Inferido por HVCI",
            "Se infiere la aplicación de la lista integrada de Microsoft. No se confirmó la versión de la política.",
        ),
        ("VBS" | "DRIVERS" | "HVCI", "CONFIGURED") => (
            AMBER,
            "Solo configuración",
            "La opción está habilitada. No se pudo verificar su ejecución.",
        ),
        ("VBS" | "DRIVERS", "CONFIG_OFF") => (
            AMBER,
            "Opción desactivada",
            "La opción local figura desactivada. Falta comprobar el estado efectivo.",
        ),
        ("UPDATES", "SECURITY") => (
            UI_GREEN,
            "Revisión corroborada",
            "La compilación cubre la corrección de seguridad del 10 de diciembre de 2026. No se comprueban otros productos ni reinicios pendientes.",
        ),
        ("UPDATES", "BASE_ONLY") => (
            AMBER,
            "Solo nivel mensual",
            "Se reconoce la revisión mensual pero falta confirmar la actualización de seguridad extraordinaria para esta rama.",
        ),
        ("UPDATES", "MONTHLY") => (
            UI_GREEN,
            "Nivel mensual cubierto",
            "La compilación cubre la acumulativa mensual. Pueden faltar correcciones posteriores. No se verifican otros productos ni reinicios pendientes.",
        ),
        ("UPDATES", "BELOW") => (
            RED,
            "Revisión anterior",
            "La revisión instalada es anterior a la acumulativa mensual de referencia.",
        ),
        ("UPDATES", "UNSUPPORTED") => (
            RED,
            "Sin soporte",
            "La versión de esta edición de Windows terminó su período de soporte.",
        ),
        ("UPDATES", "EXPIRED") => (
            AMBER,
            "Catálogo vencido",
            "Se necesita una referencia de actualizaciones más reciente.",
        ),
        ("BOOT" | "DRIVERS" | "TPM" | "VBS" | "HVCI" | "KMCI", "CONFLICT") => (
            AMBER,
            "Datos contradictorios",
            "Las fuentes de Windows no coinciden. Volvé a comprobar.",
        ),
        (_, "UNKNOWN") => (
            AMBER,
            "Sin confirmar",
            "No hay evidencia suficiente. Puede faltar acceso o una referencia compatible.",
        ),
        _ => return None,
    };
    Some(Row(color, status, detail))
}

fn parse_sources(line: &str) -> Option<Sources> {
    let mut fields = line.strip_prefix("FG-K19C/1 ")?.split(' ');
    let s = Sources {
        tool: Access::parse(fields.next()?)?,
        guard: Access::parse(fields.next()?)?,
        boot: Access::parse(fields.next()?)?,
        event: Access::parse(fields.next()?)?,
        retried: fields.next()?.parse().ok()?,
    };
    if fields.next().is_some() || s.tool == Access::Skipped {
        return None;
    }
    let ran = s.tool == Access::Read;
    if (s.guard != Access::Skipped) != ran
        || (s.boot != Access::Skipped) != ran
        || (s.event != Access::Skipped) != (s.boot == Access::Read)
    {
        return None;
    }
    Some(s)
}
fn source_message(s: Access) -> &'static str {
    match s {
        Access::Read => "Lectura realizada",
        Access::Skipped => "Sin consulta",
        Access::Denied => "Acceso denegado",
        Access::Unavailable => "Fuente no disponible",
        Access::Absent => "Sin coincidencias en la consulta",
        Access::Invalid => "Datos incompletos o inválidos",
        Access::Timeout => "Tiempo de espera agotado",
        Access::Error => "Error de consulta",
    }
}
#[derive(Default)]
struct Report {
    legacy: bool,
    evaluation: Evaluation,
    simulation_saved: Option<bool>,
    rows: [Option<Row>; 8],
    count: usize,
    complete: bool,
    invalid: bool,
}
impl Report {
    fn line(&mut self, line: &str) {
        if self.invalid {
            return;
        }
        if line.starts_with("FG-K19C/") {
            if self.count == 9
                && !self.complete
                && self.evaluation.sources.tool == Access::Skipped
                && self.simulation_saved.is_none()
            {
                if let Some(s) = parse_sources(line) {
                    self.evaluation.sources = s;
                    return;
                }
            }
            *self = Self {
                invalid: true,
                ..Default::default()
            };
            return;
        }
        if line.starts_with("FG-K19/") {
            let v1 = line.starts_with("FG-K19/1 K1.9-SIM-1 ");
            let v2 = line.starts_with("FG-K19/1 K1.9-SIM-2 ");
            let v3 = line.starts_with("FG-K19/1 K1.9-SIM-3 ");
            self.legacy = v1 || v2 || v3 || line.starts_with("FG-K19/1 K1.9-SIM-4 ");
            let policy = if v1 {
                "K1.9-SIM-1"
            } else if v2 {
                "K1.9-SIM-2"
            } else if v3 {
                "K1.9-SIM-3"
            } else if self.legacy {
                "K1.9-SIM-4"
            } else {
                POLICY
            };
            let compatible = self.evaluation.compatible(policy);
            let has_sources = self.evaluation.sources.tool != Access::Skipped;
            if self.count == 9 && has_sources {
                self.evaluation.reconcile();
                for ((row, id), reading) in self
                    .rows
                    .iter_mut()
                    .zip(IDS)
                    .zip(self.evaluation.readings())
                {
                    if reading.reason == "CONFLICT" {
                        *row = decode(id, "CONFLICT");
                    }
                }
            }
            let decision = if self.legacy {
                self.evaluation.rows_decision()
            } else {
                self.evaluation.decision(false)
            }
            .code();
            let prefix = format!("FG-K19/1 {policy} {decision} ");
            if self.count == 9
                && compatible
                && (has_sources || v1)
                && !self.complete
                && self.simulation_saved.is_none()
            {
                if let Some(saved) = line
                    .strip_prefix(&prefix)
                    .and_then(|s| s.parse::<bool>().ok())
                {
                    self.simulation_saved = Some(saved);
                    return;
                }
            }
            *self = Self {
                invalid: true,
                ..Default::default()
            };
            return;
        }
        if !line.starts_with("FG-K17/") {
            return;
        }
        let valid = match line.strip_prefix("FG-K17/1 ") {
            Some("BEGIN 8") if self.count == 0 => {
                self.count = 1;
                true
            }
            Some("END 8")
                if self.count == 9
                    && !self.complete
                    && (self.evaluation.sources.tool == Access::Skipped
                        || self.simulation_saved.is_some()) =>
            {
                self.complete = true;
                true
            }
            Some(body) if (1..=8).contains(&self.count) => {
                let i = self.count - 1;
                let row = body
                    .split_once(' ')
                    .filter(|(id, _)| *id == IDS[i])
                    .and_then(|(id, code)| {
                        self.evaluation.add(id, code);
                        decode(id, code)
                    });
                self.rows[i] = row;
                self.count += 1;
                row.is_some()
            }
            _ => false,
        };
        if !valid {
            *self = Self {
                invalid: true,
                ..Default::default()
            };
        }
    }
}

type ResultSet = Result<Report, &'static str>;
const INCOMPLETE: &str = "No se recibieron los ocho resultados. Volvé a comprobar.";
fn check(root: &Path) -> ResultSet {
    let mut w = Worker::spawn(root, &["--fg-security-check"], false).map_err(|_| {
        "No se pudo verificar la instalación de FronchGuard o iniciar la comprobación. Revisá la versión instalada."
    })?;
    drop(w.child.stdin.take());
    let start = Instant::now();
    let mut report = Report::default();
    loop {
        match w.child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(INCOMPLETE);
                }
                // stdout and stderr readers may still be draining after process exit.
                while let Ok(line) = w.rx.recv_timeout(Duration::from_millis(300)) {
                    report.line(&line);
                }
                return if report.complete {
                    Ok(report)
                } else {
                    Err(INCOMPLETE)
                };
            }
            Ok(None) if start.elapsed() < Duration::from_secs(12) => {
                if let Ok(line) = w.rx.recv_timeout(Duration::from_millis(30)) {
                    report.line(&line);
                }
            }
            _ => {
                let _ = w.child.kill();
                let _ = w.child.wait();
                return Err("La consulta no terminó a tiempo. Volvé a comprobar.");
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Panel {
    pub(super) open: bool,
    report: Report,
    manual: Option<Receiver<ResultSet>>,
    error: Option<&'static str>,
    session: bool,
    updated: Option<Instant>,
}
impl Panel {
    pub(super) fn new_session(&mut self) {
        *self = Self {
            session: true,
            open: self.open,
            ..Default::default()
        };
    }
    pub(super) fn line(&mut self, line: &str) {
        if !self.session {
            return;
        }
        self.report.line(line);
        if self.report.complete {
            self.updated = Some(Instant::now());
            self.session = false;
        }
        if self.report.invalid {
            self.finish_session();
        }
    }
    pub(super) fn finish_session(&mut self) {
        if self.session {
            self.session = false;
            self.report = Report::default();
            self.error = Some(INCOMPLETE);
        }
    }
    fn start(&mut self, root: &Path) {
        if self.manual.is_some() || self.session {
            return;
        }
        let (tx, rx) = mpsc::channel();
        *self = Self {
            manual: Some(rx),
            open: true,
            ..Default::default()
        };
        let root = root.to_owned();
        thread::spawn(move || {
            let _ = tx.send(check(&root));
        });
    }
    pub(super) fn poll(&mut self) {
        let Some(rx) = &self.manual else { return };
        match rx.try_recv() {
            Ok(Ok(report)) => {
                self.report = report;
                self.updated = Some(Instant::now());
            }
            Ok(Err(msg)) => self.error = Some(msg),
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => self.error = Some(INCOMPLETE),
        }
        self.manual = None;
    }
    pub(super) fn show(&mut self, ui: &mut egui::Ui, root: &Path, busy: bool) {
        ui.horizontal(|ui| {
            if ui.add(egui::Button::new(ui_bold("‹  Volver",14.0).color(UI_TEXT)).min_size(Vec2::new(100.0,36.0))).clicked() {
                self.open = false;
            }
        });
        ui.add_space(5.0);
        ui.label(
            ui_bold("Seguridad de Windows",25.0).color(UI_TEXT),
        );
        ui.label(
            RichText::new(if cfg!(feature="d3"){"Revisá las ocho comprobaciones de seguridad antes de jugar. FronchGuard consulta el estado de tu equipo sin modificar Windows."}else{"Consultá el estado de las protecciones de tu equipo. Esta consulta no modifica Windows ni determina el acceso."})
                .size(14.0)
                .color(UI_MUTED),
        );
        let running = self.manual.is_some() || self.session;
        let mut summary = "Aún no realizaste la comprobación de tu equipo.".to_string();
        if let Some(t) = self.updated {
            let n = self
                .report
                .rows
                .iter()
                .flatten()
                .filter(|r| r.0 == UI_GREEN)
                .count();
            summary = format!(
                "{n} de 8 comprobaciones favorables · Hace {} s",
                t.elapsed().as_secs()
            );
        }
        if running {
            summary = "Comprobando seguridad de Windows…".into();
        }
        ui.horizontal_wrapped(|ui| {
            if running {
                ui.spinner();
            }
            ui.label(RichText::new(summary).size(13.0).color(UI_BLUE));
        });
        ui_card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            for (i, name) in NAMES.iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                let Row(color, status, _) =
                    self.report.rows[i].unwrap_or(Row(UI_MUTED, "Sin comprobar", ""));
                ui_signal(ui, name, status, color);
            }
        });
        if self.report.complete {
            if let Some(saved) = self.report.simulation_saved {
                let evaluation = &self.report.evaluation;
                #[cfg(feature="d3")]
                let (color,text)=match crate::admission::windows(evaluation.clone()){
                    Ok(_)=>(UI_GREEN,"Las ocho comprobaciones de seguridad tienen un resultado favorable."),
                    Err(_) if evaluation.decision(false)==Decision::DenyFailed=>(RED,"Hay requisitos de seguridad que requieren atención antes de iniciar el juego."),
                    Err(_)=>(AMBER,"No se pudo confirmar el cumplimiento de todos los requisitos. Volvé a comprobar. Esto no es una sanción."),
                };
                #[cfg(not(feature="d3"))]
                let (color, text) = match evaluation.decision(false) {
                    Decision::Continue => (UI_GREEN, "Continuaría con los controles de sesión."),
                    Decision::DenyFailed => {
                        (RED, "Se impediría el inicio por requisitos incumplidos.")
                    }
                    Decision::DenyUnknown => (
                        AMBER,
                        "La simulación no puede confirmar todos los requisitos. No se detectó un incumplimiento.",
                    ),
                    Decision::Cancelled => (UI_MUTED, "Consulta cancelada."),
                };
                ui.label(
                    RichText::new(if cfg!(feature="d3"){"Resultado de seguridad"}else{"Resultado informativo"})
                        .size(12.0)
                        .color(UI_BLUE)
                        .strong(),
                );
                if self.report.legacy {
                    ui.colored_label(
                        AMBER,
                        "El informe corresponde a una versión anterior. Actualizá FronchGuard y repetí la comprobación.",
                    );
                } else {
                    ui.colored_label(color, text);
                }
                for (kind, label) in [
                    (Evidence::Failed, "Incumplidos"),
                    (Evidence::Conflict, "Datos contradictorios"),
                    (Evidence::Partial, "Evidencia parcial"),
                    (Evidence::Unavailable, "Sin datos suficientes"),
                    (Evidence::Expired, "Referencia vencida"),
                ] {
                    let names: Vec<_> = NAMES
                        .iter()
                        .copied()
                        .zip(evaluation.readings())
                        .filter_map(|(name, r)| (r.evidence() == kind).then_some(name))
                        .collect();
                    if !names.is_empty() {
                        ui.label(format!("{label} · {}", names.join(", ")));
                    }
                }
                let s = evaluation.sources;
                if evaluation.readings()[6].reason == "FILE_DENIED" {
                    ui.label("El archivo coincide con la carga de este arranque. Windows no permitió verificar si la política sigue activa. No necesitás cambiar permisos.");
                }
                if s.tool != Access::Skipped {
                    if s.retried {
                        ui.label("La consulta se repitió una vez al agotar el tiempo de espera.");
                    }
                    for (label, state) in [
                        ("Consulta conjunta", s.tool),
                        ("DeviceGuard", s.guard),
                        ("Hora de arranque", s.boot),
                        ("Evento 3099", s.event),
                    ] {
                        if state != Access::Read && state != Access::Skipped {
                            ui.label(format!("{label} · {}", source_message(state)));
                        }
                    }
                    if s.tool == Access::Read && s.boot != Access::Read {
                        ui.label("Sin hora de arranque no se consultó el evento 3099.");
                    }
                }
                if !saved {
                    ui.colored_label(AMBER, "No se pudo guardar el resultado local de la comprobación.");
                }
            }
        }
        if let Some(msg) = self.error {
            ui.colored_label(AMBER, msg);
        }
        if busy {
            ui.label("Podés repetir la consulta cuando termine la sesión.");
        }
        let text = if self.updated.is_some() || self.error.is_some() {
            "Volver a comprobar"
        } else {
            "Comprobar mi equipo"
        };
        ui.add_enabled_ui(!busy && !running, |ui| {
            if ui.add_sized([ui.available_width(),48.0],
                egui::Button::new(ui_bold(text,15.0).color(Color32::WHITE)).fill(UI_PRIMARY)
            ).clicked() {
                self.start(root);
            }
        });
        if self.report.complete {
            ui.collapsing("Detalles de las comprobaciones", |ui| {
                let sources = [
                    "GetFirmwareType",
                    "SecureBoot · Windows · Arranque medido (PCR 7)",
                    "TBS · TpmTool",
                    "Win32_DeviceGuard · VBS",
                    "Win32_DeviceGuard · CI · HVCIEnabled",
                    "SystemCodeIntegrityInformation · DeviceGuard",
                    "CI · HVCI · Evento 3099",
                    "Compilación · UBR · Catálogo local",
                ];
                for ((name, row), source) in NAMES.iter().zip(self.report.rows).zip(sources) {
                    if let Some(Row(color, _, detail)) = row {
                        ui.label(RichText::new(*name).strong().color(color));
                        ui.label(detail);
                        ui.label(RichText::new(source).size(11.0).color(UI_MUTED));
                        ui.add_space(4.0);
                    }
                }
            });
        }
    }
}
