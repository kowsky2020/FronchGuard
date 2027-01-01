use crate::simulation::{Decision, Evaluation, IDS, Reading, Status};
use fronchguard_protocol::admission as wire;
use std::time::{Duration, Instant};

fn eligible(i: usize, reading: Reading) -> bool {
    reading.status == Status::Pass
        && match i {
            // Do not treat load history, inferred policy or extra unknown KMCI flags as active.
            5 => matches!(reading.reason, "ON" | "NATIVE_CI"),
            6 => matches!(reading.reason, "FILE_ACTIVE" | "HVCI_BLOCKLIST"),
            _ => true,
        }
}
pub fn windows(mut result: Evaluation) -> Result<u8, String> {
    result.reconcile();
    let missing: Vec<_> = result
        .readings()
        .iter()
        .enumerate()
        .filter_map(|(i, r)| (!eligible(i, *r)).then_some(IDS[i]))
        .collect();
    if !missing.is_empty() {
        return Err(missing.join(","));
    }
    if result.decision(false) != Decision::Continue {
        return Err("EVIDENCE".into());
    }
    Ok(wire::WINDOWS)
}

#[derive(Default)]
pub struct Runtime(Option<(u64, Instant, u8)>);
impl Runtime {
    pub fn update(&mut self, generation: u64, state: u8) {
        if generation == 0 {
            return;
        }
        if let Some((old, _, prior)) = self.0 {
            if old > generation
                || (old == generation && matches!(prior, wire::MEMORY | wire::MODULE))
            {
                return;
            }
        }
        self.0 = Some((generation, Instant::now(), state));
    }
    pub fn get(&self, generation: u64) -> u8 {
        match self.0 {
            Some((g, _, v @ (wire::MEMORY | wire::MODULE))) if generation == g => v,
            Some((g, t, v)) if generation == g => {
                if t.elapsed() < Duration::from_secs(15) {
                    v
                } else {
                    wire::STALE
                }
            }
            _ => wire::STARTING,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_is_bounded_and_isolated() {
        let mut r = Runtime::default();
        r.update(1, wire::CURRENT);
        assert_eq!(r.get(2), wire::STARTING);
        r.0.as_mut().unwrap().1 -= Duration::from_secs(16);
        assert_eq!(r.get(1), wire::STALE);
        r.update(1, wire::MEMORY);
        r.update(1, wire::CURRENT);
        assert_eq!(r.get(1), wire::MEMORY);
        r.update(2, wire::PARTIAL);
        r.update(1, wire::MODULE);
        assert_eq!(r.get(2), wire::PARTIAL);
    }
    #[test]
    #[cfg(feature="d3")]
    fn d3_corroboration_rejects_incomplete_or_conflicting_sources(){
        use crate::simulation::{Access,Sources};
        for (case,expected) in [(0,true),(1,false),(2,false),(3,false),(4,false),(5,false),(6,false)]{
            let mut e=Evaluation::default();
            e.sources=Sources{tool:Access::Read,guard:Access::Read,boot:Access::Read,event:Access::Read,retried:false};
            if case==1{e.sources.event=Access::Denied;}
            if case==2{e.sources.guard=Access::Denied;}
            let mut values=["ON","MEASURED_ON","STORAGE","ON","ON","NATIVE_CI","HVCI_BLOCKLIST","SECURITY"];
            match case{3=>values[4]="STOPPED",4=>values[5]="UNMAPPED",5=>values[6]="FILE_DENIED",6=>values[6]="FILE_CHANGED",_=>()}
            for (i,id) in IDS.iter().enumerate(){e.add(id,values[i]);}
            assert_eq!(windows(e).is_ok(),expected);
        }
    }
    #[test]
    fn d4_windows_evidence_matrix() {
        use crate::simulation::{Access, Sources};
        for mask in 0u8..16 {
            let source = |bit: u8| if mask & bit != 0 { Access::Read } else { Access::Denied };
            for kmci in ["ON", "NATIVE_CI", "UNMAPPED", "ENFORCED_EXTRA", "OFF"] {
                for drivers in ["FILE_ACTIVE", "HVCI_BLOCKLIST", "AUDIT", "FILE_CHANGED",
                                "LOADED", "LIVE_TIMEOUT", "EXPIRED", "UNKNOWN"] {
                    for hvci in ["ON", "STOPPED", "UNKNOWN"] {
                        let mut e = Evaluation::default();
                        e.sources = Sources { tool: source(1), guard: source(2), boot: source(4),
                                              event: source(8), retried: false };
                        let values = ["ON", "MEASURED_ON", "STORAGE", "ON", hvci, kmci, drivers, "SECURITY"];
                        for (id, value) in IDS.iter().zip(values) { e.add(id, value); }
                        let expected = mask == 15 && hvci == "ON"
                            && matches!(kmci, "ON" | "NATIVE_CI")
                            && matches!(drivers, "FILE_ACTIVE" | "HVCI_BLOCKLIST");
                        assert_eq!(windows(e).is_ok(), expected, "{mask} {kmci} {drivers} {hvci}");
                    }
                }
            }
        }
    }
    #[test]
    fn eight_required() {
        use crate::simulation::{Access, Sources};
        let values = [
            "ON",
            "MEASURED_ON",
            "STORAGE",
            "ON",
            "ON",
            "ON",
            "FILE_ACTIVE",
            "SECURITY",
        ];
        for missing in 0..=8 {
            let mut e = Evaluation::default();
            e.sources = Sources {
                tool: Access::Read,
                guard: Access::Read,
                boot: Access::Read,
                event: Access::Read,
                retried: false,
            };
            for (i, id) in IDS.iter().enumerate() {
                e.add(id, if i == missing { "UNKNOWN" } else { values[i] });
            }
            assert_eq!(windows(e).is_ok(), missing == 8);
        }
    }
    #[test]
    fn no_simulation_upgrade() {
        assert!(windows(Evaluation::default()).is_err());
        for (i, reason) in [(5, "ENFORCED_EXTRA"), (6, "LOADED"), (6, "MATCHED")] {
            assert!(!eligible(
                i,
                Reading {
                    status: Status::Pass,
                    reason
                }
            ));
        }
        for i in 0..8 {
            for status in [Status::Unknown, Status::Fail] {
                assert!(!eligible(
                    i,
                    Reading {
                        status,
                        reason: "ON"
                    }
                ));
            }
        }
    }
}
