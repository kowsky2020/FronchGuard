//! Profile-specific loader continuity. Base addresses stay in this process.
use super::{Inventory, Module};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
};

pub(super) fn verify_pin(pin: &File, observed: &File) -> io::Result<()> {
    if crate::game::file_id(pin)? != crate::game::file_id(observed)? {
        return Err(io::Error::other("profile file identity changed"));
    }
    Ok(())
}
pub(super) fn layout(m: &Module) -> (usize, u32) {
    (m.base, m.size)
}

#[derive(Default)]
pub(super) struct Watch {
    generation: u64,
    names: BTreeSet<String>,
    initial: BTreeMap<String, (usize, u32)>,
    interrupted: bool,
}
impl Watch {
    pub(super) fn start<'a>(
        generation: u64,
        paths: impl Iterator<Item = &'a String>,
        rows: &Inventory,
    ) -> Self {
        let names = paths
            .map(|p| p.rsplit(['/', '\\']).next().unwrap().to_ascii_lowercase())
            .collect();
        let mut watch = Self {
            generation,
            names,
            ..Self::default()
        };
        watch.initial = watch
            .selected(rows)
            .map(|(k, m)| (k.clone(), layout(m)))
            .collect();
        watch
    }
    // Include namesakes outside the expected directory, but ignore unrelated overlays.
    fn selected<'a>(
        &'a self,
        rows: &'a Inventory,
    ) -> impl Iterator<Item = (&'a String, &'a Module)> {
        rows.iter()
            .filter(|(path, _)| self.names.contains(path.rsplit('\\').next().unwrap()))
    }
    pub(super) fn stable(&self, generation: u64) -> bool {
        generation != 0 && self.generation == generation && !self.interrupted
    }
    // A gap is sticky even if a later sample looks identical.
    pub(super) fn observe(&mut self, generation: u64, rows: Option<&Inventory>) -> bool {
        if !self.stable(generation) {
            return false;
        }
        self.interrupted = !rows.is_some_and(|rows| {
            self.selected(rows)
                .map(|(k, m)| (k, layout(m)))
                .eq(self.initial.iter().map(|(k, v)| (k, *v)))
        });
        self.interrupted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module_audit::{ScanState, ir, lr, put};
    fn rows() -> Inventory {
        let mut rows = Inventory::new();
        for name in [
            r"C:\Game\hl.exe",
            r"C:\Game\hw.dll",
            r"C:\Game\cstrike\cl_dlls\client.dll",
        ] {
            put(
                &mut rows,
                Module {
                    path: name.into(),
                    base: 100,
                    size: 32,
                },
            )
            .unwrap();
        }
        rows
    }
    fn start(rows: &Inventory) -> Watch {
        let names = crate::integrity::Profile::Steam
            .paths()
            .into_iter()
            .map(String::from);
        Watch::start(1, names.collect::<Vec<_>>().iter(), rows)
    }
    #[test]
    fn profile_changes_are_sticky() {
        let initial = rows();
        for change in 0..5 {
            let mut w = start(&initial);
            let mut r = initial.clone();
            let key = r"c:\game\hw.dll";
            match change {
                0 => r.get_mut(key).unwrap().base += 1,
                1 => r.get_mut(key).unwrap().size += 1,
                2 => {
                    r.remove(key);
                }
                3 => put(
                    &mut r,
                    Module {
                        path: r"C:\other\HW.DLL".into(),
                        base: 200,
                        size: 32,
                    },
                )
                .unwrap(),
                _ => put(
                    &mut r,
                    Module {
                        path: r"C:\Game\vgui.dll".into(),
                        base: 300,
                        size: 32,
                    },
                )
                .unwrap(),
            }
            assert!(!w.observe(2, Some(&r)));
            assert!(w.observe(1, Some(&r)));
            assert!(!w.observe(1, Some(&initial)));
            assert!(!w.stable(1));
        }
    }
    #[test]
    fn pending_report_downgraded_after_gap() {
        let s = ScanState::default();
        s.activate(1);
        *s.watch.lock().unwrap() = start(&rows());
        let r = lr::Report {
            stage: lr::OBSERVED,
            profile: ir::STEAM,
            manifest: [42; 32],
            age_secs: 0,
            counts: [13, 3, 3, 0, 0, 10, 0],
        };
        s.publish_loaded(1, r);
        assert_eq!(s.loaded_report(1).unwrap().stage, lr::OBSERVED);
        assert!(s.watch.lock().unwrap().observe(1, None));
        assert_eq!(s.loaded_report(1).unwrap().stage, lr::UNAVAILABLE);
        s.activate(2);
        assert!(s.loaded_report(2).is_none());
    }
    #[test]
    fn unrelated_overlays_and_large_inventory() {
        let mut r = rows();
        let mut w = start(&r);
        for i in r.len()..super::super::MAX_MODULES {
            put(
                &mut r,
                Module {
                    path: format!(r"C:\other\overlay{i}.dll").into(),
                    base: i,
                    size: 32,
                },
            )
            .unwrap();
        }
        let began = std::time::Instant::now();
        for _ in 0..100 {
            assert!(!w.observe(1, Some(&r)));
        }
        eprintln!(
            "A3 100 comparisons of {} entries: {:?}",
            r.len(),
            began.elapsed()
        );
        assert!(w.stable(1));
    }
    #[test]
    fn local_loader_snapshot() {
        let game = super::super::Game::test_process().unwrap();
        let key = super::super::key(&game.exe);
        let initial = super::super::sample(&game).unwrap();
        let mut watch = Watch::start(1, std::iter::once(&key), &initial);
        assert!(watch.initial.contains_key(&key));
        let began = std::time::Instant::now();
        for _ in 0..20 {
            let snapshot = super::super::sample(&game).unwrap();
            assert!(!watch.observe(1, Some(&snapshot)));
        }
        eprintln!(
            "A3 20 loader samples of {} modules: {:?}",
            initial.len(),
            began.elapsed()
        );
    }
    #[test]
    fn pin_requires_same_file() {
        let exe = std::env::current_exe().unwrap();
        let a = File::open(&exe).unwrap();
        verify_pin(&a, &File::open(exe).unwrap()).unwrap();
        assert!(verify_pin(&a, &File::open(file_fixture()).unwrap()).is_err());
    }
    fn file_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")
    }
}
