//! K1.9 is advisory. This module has no session, process or authorization APIs.
pub const IDS: [&str; 8] = [
    "UEFI", "BOOT", "TPM", "VBS", "HVCI", "KMCI", "DRIVERS", "UPDATES",
];
pub const POLICY: &str = "K1.9-SIM-5";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Status {
    Pass,
    Fail,
    Unknown,
}

// Explanation of the reconciled result, never a second authorization policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Confirmed,
    Failed,
    Partial,
    Conflict,
    Unavailable,
    Expired,
}

#[derive(Debug, Clone, Copy)]
pub struct Reading {
    pub status: Status,
    pub reason: &'static str,
}
impl Reading {
    pub fn evidence(self) -> Evidence {
        match self.status {
            Status::Pass => Evidence::Confirmed,
            Status::Fail => Evidence::Failed,
            Status::Unknown => match self.reason {
                "KERNEL_MISMATCH" | "CONFLICT" | "FILE_CHANGED" | "DUPLICATE" => Evidence::Conflict,
                "EXPIRED" => Evidence::Expired,
                "UNMAPPED" | "EXTRA" | "REVIEW" | "FILE_DENIED" | "FILE_UNKNOWN" | "LOAD_ONLY"
                | "LIVE_DENIED" | "LIVE_TIMEOUT" | "OTHER_VERSION" | "AUDIT" | "CONFIGURED"
                | "CONFIG_OFF" | "INFERRED" | "REPORTED_ON" | "REPORTED_OFF" | "BASE_ONLY" => {
                    Evidence::Partial
                }
                _ => Evidence::Unavailable,
            },
        }
    }
    const fn unknown(reason: &'static str) -> Self {
        Self {
            status: Status::Unknown,
            reason,
        }
    }
}

// Fixed vocabulary: never retain arbitrary process output. Each rule describes
// the scope actually tested, not a guarantee of overall system health.
fn classify(id: &str, code: &str) -> Reading {
    use Status::*;
    let (positive, negative): (&[&'static str], &[&'static str]) = match id {
        "UEFI" => (&["ON"], &["OFF"]),
        "BOOT" => (&["ON", "MEASURED_ON"], &["OFF", "MEASURED_OFF"]),
        "TPM" => (&["STORAGE"], &["NOT_READY", "INCOMPATIBLE"]),
        "VBS" => (&["ON"], &["OFF"]),
        "HVCI" => (&["ON"], &["OFF", "STOPPED"]),
        "KMCI" if cfg!(feature="d3") && code=="NATIVE_CI" => (&["NATIVE_CI"], &[]),
        "DRIVERS" if cfg!(feature="d3") && code=="HVCI_BLOCKLIST" => (&["HVCI_BLOCKLIST"], &[]),
        "KMCI" => (&["ON", "ENFORCED_EXTRA"], &["OFF"]),
        "DRIVERS" => (&["FILE_ACTIVE", "ACTIVE_MATCH", "MATCHED", "LOADED"], &[]),
        "UPDATES" => (&["SECURITY", "MONTHLY"], &["BELOW", "UNSUPPORTED"]),
        _ => return Reading::unknown("INVALID_ID"),
    };
    for (set, status) in [(positive, Pass), (negative, Fail)] {
        if let Some(&reason) = set.iter().find(|&&v| v == code) {
            return Reading { status, reason };
        }
    }
    const UNCONFIRMED: &[&str] = &[
        "UNKNOWN",
        "REPORTED_ON",
        "REPORTED_OFF",
        "CONFLICT",
        "INFERRED",
        "CONFIGURED",
        "CONFIG_OFF",
        "REVIEW",
        "EXTRA",
        "AUDIT",
        "EXPIRED",
        "UNMAPPED",
        "OTHER_VERSION",
        "LIVE_DENIED",
        "FILE_DENIED",
        "FILE_UNKNOWN",
        "FILE_CHANGED",
        "KERNEL_MISMATCH",
        "LIVE_TIMEOUT",
        "LOAD_ONLY",
        "BASE_ONLY",
    ];
    Reading::unknown(
        UNCONFIRMED
            .iter()
            .copied()
            .find(|&v| v == code)
            .unwrap_or("INVALID_CODE"),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Continue,
    DenyFailed,
    DenyUnknown,
    Cancelled,
}
impl Decision {
    pub fn code(self) -> &'static str {
        match self {
            Self::Continue => "CONTINUARIA",
            Self::DenyFailed => "DENEGARIA_INCUMPLIMIENTO",
            Self::DenyUnknown => "DENEGARIA_INDETERMINADO",
            Self::Cancelled => "CANCELADA",
        }
    }
}

// Source availability is diagnostic metadata only. A successful query says
// nothing about whether a protection is enabled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    #[default]
    Skipped,
    Read,
    Denied,
    Unavailable,
    Absent,
    Invalid,
    Timeout,
    Error,
}
impl Access {
    pub fn parse(s: &str) -> Option<Self> {
        use Access::*;
        [
            Skipped,
            Read,
            Denied,
            Unavailable,
            Absent,
            Invalid,
            Timeout,
            Error,
        ]
        .into_iter()
        .find(|v| v.code() == s)
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Skipped => "SKIPPED",
            Self::Read => "READ",
            Self::Denied => "DENIED",
            Self::Unavailable => "UNAVAILABLE",
            Self::Absent => "ABSENT",
            Self::Invalid => "INVALID",
            Self::Timeout => "TIMEOUT",
            Self::Error => "ERROR",
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sources {
    pub tool: Access,
    pub guard: Access,
    pub boot: Access,
    pub event: Access,
    pub retried: bool,
}
#[derive(Debug, Clone)]
pub struct Evaluation {
    pub sources: Sources,
    rows: [Reading; 8],
    invalid: bool,
}
impl Default for Evaluation {
    fn default() -> Self {
        Self {
            sources: Sources::default(),
            rows: [Reading::unknown("MISSING"); 8],
            invalid: false,
        }
    }
}
impl Evaluation {
    pub fn add(&mut self, id: &str, code: &str) {
        let Some(i) = IDS.iter().position(|&name| name == id) else {
            self.invalid = true;
            return;
        };
        let row = &mut self.rows[i];
        if row.reason == "MISSING" {
            *row = classify(id, code)
        } else {
            self.invalid = true;
            *row = Reading::unknown("DUPLICATE");
        }
    }
    pub fn readings(&self) -> &[Reading; 8] {
        &self.rows
    }
    // Earlier codes do not establish the new reference checks. They are
    // understood only to replay old reports, never to pass the current policy.
    pub fn compatible(&self, policy: &str) -> bool {
        self.rows.iter().all(|r| match r.reason {
            "NATIVE_CI" | "HVCI_BLOCKLIST" => policy==POLICY && cfg!(feature="d3"),
            "ENFORCED_EXTRA" | "LOADED" | "MONTHLY" => {
                matches!(policy, "K1.9-SIM-1" | "K1.9-SIM-2")
            }
            "MATCHED" => policy == "K1.9-SIM-3",
            "ACTIVE_MATCH" | "LIVE_DENIED" => policy == "K1.9-SIM-4",
            "LIVE_TIMEOUT" | "LOAD_ONLY" => matches!(policy, "K1.9-SIM-4" | POLICY),
            "FILE_ACTIVE" | "FILE_DENIED" | "FILE_UNKNOWN" | "FILE_CHANGED" | "KERNEL_MISMATCH" => {
                policy == POLICY
            }
            "UNMAPPED" | "OTHER_VERSION" | "SECURITY" | "BASE_ONLY" => {
                matches!(policy, "K1.9-SIM-3" | "K1.9-SIM-4" | POLICY)
            }
            _ => true,
        })
    }
    // Run after all eight observations and their source metadata arrive.
    // Only downgrade dependent conclusions. Independent failures stay visible.
    pub fn reconcile(&mut self) {
        let [uefi, boot, _, vbs, hvci, kmci, drivers, _] = self.rows;
        let s = self.sources;
        let guard = s.tool == Access::Read && s.guard == Access::Read;
        let event = s.tool == Access::Read && s.boot == Access::Read && s.event == Access::Read;
        let conflict = Reading::unknown("CONFLICT");
        if kmci.reason == "KERNEL_MISMATCH" {
            self.rows[4] = conflict;
        }
        if uefi.status != Status::Pass && boot.status != Status::Unknown {
            self.rows[1] = conflict;
        }
        if !guard && vbs.status != Status::Unknown {
            self.rows[3] = conflict;
        }
        if vbs.reason == "OFF" && hvci.reason == "ON" {
            self.rows[3] = conflict;
            self.rows[4] = conflict;
        }
        if matches!(kmci.reason, "ENFORCED_EXTRA" | "UNMAPPED") && !guard {
            self.rows[5] = conflict;
        }
        if kmci.reason=="NATIVE_CI" && (!guard||vbs.reason!="ON"||hvci.reason!="ON"){
            self.rows[5]=conflict;
        }
        if drivers.reason=="HVCI_BLOCKLIST" && (!guard||!event||vbs.reason!="ON"||hvci.reason!="ON"||!matches!(kmci.reason,"ON"|"NATIVE_CI")){
            self.rows[6]=conflict;
        }
        if (drivers.reason == "AUDIT" && !event)
            || (matches!(
                drivers.reason,
                "LOADED"
                    | "MATCHED"
                    | "OTHER_VERSION"
                    | "ACTIVE_MATCH"
                    | "FILE_ACTIVE"
                    | "FILE_DENIED"
                    | "FILE_UNKNOWN"
                    | "FILE_CHANGED"
                    | "LIVE_DENIED"
                    | "LIVE_TIMEOUT"
                    | "LOAD_ONLY"
            ) && (!guard
                || !event
                || vbs.reason != "ON"
                || hvci.reason != "ON"
                || !matches!(
                    kmci.reason,
                    "ON" | "NATIVE_CI" | "ENFORCED_EXTRA" | "UNMAPPED" | "EXTRA" | "REVIEW"
                )))
        {
            self.rows[6] = conflict;
        }
    }
    pub fn decision(&self, cancelled: bool) -> Decision {
        if cancelled {
            return Decision::Cancelled;
        }
        let mut checked = self.clone();
        checked.invalid |= !self.compatible(POLICY);
        checked.reconcile();
        checked.rows_decision()
    }
    pub fn rows_decision(&self) -> Decision {
        if self.rows.iter().any(|r| r.status == Status::Fail) {
            return Decision::DenyFailed;
        }
        if self.invalid || self.rows.iter().any(|r| r.status == Status::Unknown) {
            return Decision::DenyUnknown;
        }
        Decision::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: [&str; 8] = [
        "ON",
        "MEASURED_ON",
        "STORAGE",
        "ON",
        "ON",
        "ON",
        "FILE_ACTIVE",
        "SECURITY",
    ];
    fn scenario(change: usize, code: &str) -> Evaluation {
        let mut attempt = Evaluation::default();
        attempt.sources = Sources {
            tool: Access::Read,
            guard: Access::Read,
            boot: Access::Read,
            event: Access::Read,
            retried: false,
        };
        for (i, id) in IDS.iter().enumerate() {
            attempt.add(id, if change == i { code } else { GOOD[i] });
        }
        attempt
    }
    #[test]
    fn evidence_is_descriptive_and_cannot_grant_access() {
        use Evidence::*;
        for (index, code, kind) in [
            (0, "ON", Confirmed),
            (1, "MEASURED_ON", Confirmed),
            (2, "STORAGE", Confirmed),
            (3, "ON", Confirmed),
            (4, "ON", Confirmed),
            (5, "ON", Confirmed),
            (6, "FILE_ACTIVE", Confirmed),
            (7, "SECURITY", Confirmed),
            (1, "REPORTED_ON", Partial),
            (2, "NOT_READY", Failed),
            (3, "INFERRED", Partial),
            (4, "STOPPED", Failed),
            (5, "UNMAPPED", Partial),
            (5, "KERNEL_MISMATCH", Conflict),
            (6, "FILE_DENIED", Partial),
            (6, "FILE_CHANGED", Conflict),
            (6, "FILE_UNKNOWN", Partial),
            (6, "AUDIT", Partial),
            (7, "BASE_ONLY", Partial),
            (7, "EXPIRED", Expired),
            (7, "UNKNOWN", Unavailable),
            (7, "BELOW", Failed),
        ] {
            let mut a = scenario(index, code);
            let before = a.decision(false);
            a.reconcile();
            assert_eq!(a.readings()[index].evidence(), kind, "{code}");
            assert_eq!(a.decision(false), before);
            assert_eq!(before == Decision::Continue, kind == Confirmed, "{code}");
        }
    }
    #[test]
    fn every_control_is_required() {
        assert_eq!(scenario(8, "").decision(false), Decision::Continue);
        for i in 0..8 {
            for code in ["UNKNOWN", "CONFLICT", "UNRECOGNIZED"] {
                assert_eq!(scenario(i, code).decision(false), Decision::DenyUnknown);
            }
        }
    }
    #[test]
    fn confirmed_failure_has_priority() {
        for (i, code) in [
            (0, "OFF"),
            (1, "MEASURED_OFF"),
            (1, "OFF"),
            (2, "NOT_READY"),
            (2, "INCOMPATIBLE"),
            (4, "STOPPED"),
            (4, "OFF"),
            (5, "OFF"),
            (7, "UNSUPPORTED"),
            (7, "BELOW"),
        ] {
            let mut attempt = scenario(i, code);
            assert_eq!(attempt.decision(false), Decision::DenyFailed);
            attempt.add("DRIVERS", "AUDIT");
            assert_eq!(attempt.decision(false), Decision::DenyFailed);
            assert_eq!(attempt.decision(true), Decision::Cancelled);
        }
    }
    #[test]
    fn cross_checks_preserve_independent_failures() {
        let mut conflict = scenario(3, "OFF");
        assert_eq!(conflict.decision(false), Decision::DenyUnknown);
        conflict.reconcile();
        for i in [3, 4, 6] {
            assert_eq!(conflict.readings()[i].reason, "CONFLICT");
        }
        let mut off = Evaluation::default();
        off.sources = scenario(8, "").sources;
        for (id, code) in IDS.into_iter().zip([
            "ON", "ON", "STORAGE", "OFF", "STOPPED", "ON", "UNKNOWN", "SECURITY",
        ]) {
            off.add(id, code);
        }
        assert_eq!(off.decision(false), Decision::DenyFailed);
        let mut legacy_bios = scenario(0, "OFF");
        legacy_bios.reconcile();
        assert_eq!(legacy_bios.readings()[1].reason, "CONFLICT");
        assert_eq!(legacy_bios.decision(false), Decision::DenyFailed);
        let mut missing = scenario(2, "NOT_READY");
        missing.sources = Sources::default();
        assert_eq!(missing.decision(false), Decision::DenyFailed);
        assert_eq!(missing.decision(true), Decision::Cancelled);
    }
    #[test]
    fn source_matrix_never_promotes_incomplete_evidence() {
        use Access::*;
        let all = [
            Read,
            Denied,
            Unavailable,
            Absent,
            Invalid,
            Timeout,
            Error,
            Skipped,
        ];
        for tool in all {
            for guard in all {
                for boot in all {
                    for event in all {
                        let mut a = scenario(8, "");
                        a.sources = Sources {
                            tool,
                            guard,
                            boot,
                            event,
                            retried: false,
                        };
                        let expected = if [tool, guard, boot, event] == [Read; 4] {
                            Decision::Continue
                        } else {
                            Decision::DenyUnknown
                        };
                        for retry in [false, true] {
                            a.sources.retried = retry;
                            assert_eq!(a.decision(false), expected);
                            assert_eq!(a.decision(true), Decision::Cancelled);
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn native_mismatch_invalidates_dependent_results() {
        let mut a = scenario(5, "KERNEL_MISMATCH");
        assert_eq!(a.decision(false), Decision::DenyUnknown);
        a.reconcile();
        for index in [4, 6] {
            assert_eq!(a.readings()[index].reason, "CONFLICT");
        }
        assert_eq!(
            scenario(6, "FILE_DENIED").decision(false),
            Decision::DenyUnknown
        );
        assert_eq!(
            scenario(6, "ACTIVE_MATCH").decision(false),
            Decision::DenyUnknown
        );
    }
    #[test]
    fn reviewed_controls_require_current_evidence() {
        for (i, code) in [
            (5, "ENFORCED_EXTRA"),
            (6, "LOADED"),
            (7, "MONTHLY"),
            (5, "UNMAPPED"),
            (6, "OTHER_VERSION"),
            (6, "EXPIRED"),
            (7, "BASE_ONLY"),
        ] {
            let attempt = scenario(i, code);
            assert_eq!(attempt.decision(false), Decision::DenyUnknown, "{code}");
        }
        let mut a = scenario(5, "UNMAPPED");
        a.reconcile();
        assert_eq!(a.readings()[5].status, Status::Unknown);
        assert_eq!(a.readings()[6].status, Status::Pass);
        assert_eq!(a.readings()[7].status, Status::Pass);
    }
    #[test]
    fn partial_or_indirect_is_not_sufficient() {
        for (i, c) in [
            (1, "REPORTED_ON"),
            (1, "REPORTED_OFF"),
            (3, "CONFIGURED"),
            (3, "INFERRED"),
            (4, "CONFIGURED"),
            (5, "EXTRA"),
            (5, "REVIEW"),
            (6, "INFERRED"),
            (6, "AUDIT"),
            (6, "CONFIG_OFF"),
            (7, "EXPIRED"),
        ] {
            let attempt = scenario(i, c);
            assert_eq!(attempt.decision(false), Decision::DenyUnknown);
            assert_eq!(attempt.readings()[i].reason, c);
        }
    }
    #[test]
    fn malformed_and_stale_results_never_pass() {
        let mut attempt = scenario(8, "");
        attempt.add("BOOT", "ON");
        assert_eq!(attempt.decision(false), Decision::DenyUnknown);
        let mut other = scenario(8, "");
        other.add("UNEXPECTED", "ON");
        assert_eq!(other.decision(false), Decision::DenyUnknown);
        let fresh = Evaluation::default();
        assert_eq!(fresh.decision(false), Decision::DenyUnknown);
        assert_eq!(fresh.decision(true), Decision::Cancelled);
        assert_eq!(scenario(6, "ON").decision(false), Decision::DenyUnknown);
    }
}
