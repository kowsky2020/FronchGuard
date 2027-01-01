use super::*;
use crate::{
    game::GameJob,
    integrity::{Profile, probe_profile},
    launch_logs,
    launcher::Mode,
};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};

fn enabled(name: &str) -> bool {
    let run = std::env::var(name).as_deref() == Ok("1");
    if !run {
        eprintln!("A4 skipped: set {name}=1 to opt in");
    }
    run
}

#[test]
#[ignore = "explicit local, read-only installation probe"]
fn installed_profiles() {
    if !enabled("FG_A4_INSTALLED") {
        return;
    }
    assert!(Game::find().unwrap().is_none());
    for (p, path) in [
        (
            Profile::Steam,
            r"D:\SteamLibrary\steamapps\common\Half-Life\hl.exe",
        ),
        (Profile::Gold, r"D:\Games\CS 1.6 GoldClient\hl.exe"),
    ] {
        let exe = Path::new(path);
        let root = exe.parent().unwrap();
        let mut previous = None;
        for pass in 1..=3 {
            let started = Instant::now();
            let (pins, id, gold_known) = probe_profile(exe, p).unwrap();
            let elapsed = started.elapsed();
            assert_eq!(pins.len(), p.paths().len());
            crate::game::verify_image(&pins["hl.exe"], &exe.canonicalize().unwrap(), exe).unwrap();
            for (rel, pin) in &pins {
                verify_pin(pin, &fs::File::open(root.join(rel)).unwrap()).unwrap();
            }
            if let Some(last) = previous.replace(id.clone()) {
                assert_eq!(last, id);
            }
            eprintln!(
                "A4 disk {} pass={pass} files={} elapsed={elapsed:?} gold_lab_match={gold_known} pending_logs={}",
                p.name(),
                pins.len(),
                launch_logs::pending(root).unwrap()
            );
        }
    }
}

#[test]
#[ignore = "explicit local verification of signed profiles on disk"]
fn signed_installations() {
    if !enabled("FG_A4_SIGNED") {
        return;
    }
    assert!(Game::find().unwrap().is_none());
    let mut failures = Vec::new();
    for (profile, path, references) in [
        (
            Profile::Steam,
            r"D:\SteamLibrary\steamapps\common\Half-Life\hl.exe",
            r"D:\FronchGuard\updates\v030b\signed-test",
        ),
        (
            Profile::Gold,
            r"D:\Games\CS 1.6 GoldClient\hl.exe",
            r"D:\FronchGuard\updates\goldclient-current-lab\integrity",
        ),
    ] {
        let exe = Path::new(path).canonicalize().unwrap();
        let root = exe.parent().unwrap();
        let dir = Path::new(references);
        assert!(!launch_logs::pending(root).unwrap());
        assert_eq!(
            matches!(Mode::detect(&exe), Mode::Steam),
            profile == Profile::Steam
        );
        let result = (|| -> io::Result<()> {
            let start = Instant::now();
            let (image, pins) = crate::integrity::preflight(&exe, dir, profile, &|| false)?;
            let elapsed = start.elapsed();
            crate::game::verify_image(&image, &exe, &exe)?;
            let state = ScanState::new(pins);
            assert_eq!(state.pins.len() + 1, profile.paths().len());
            for (rel, pin) in state.pins.iter() {
                let observed = OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .open(root.join(rel))?;
                verify_pin(pin, &observed)?;
            }
            let report =
                crate::integrity::check_report(root, dir, profile, &mut io::sink(), &|| false)?
                    .ok_or_else(|| io::Error::other("missing report"))?;
            let refs = crate::integrity::signed_rows(dir, profile, &report)?;
            assert_eq!(refs.len(), profile.paths().len());
            assert_eq!(report.counts, [refs.len() as u8, 0, 0, 0]);
            if enabled("FG_A5_DISK") {
                code_integrity::check_signed_headers(root, profile)?;
            }
            if profile == Profile::Gold && enabled("FG_A4_GOLD_POLICY") {
                let rel = "vstdlib_d.dll";
                let (hash, len, _, sig) = hash_file(
                    &root.join(rel),
                    Some(&state.pins[rel]),
                    &|| false,
                    &Game::test_process()?,
                )?;
                let outcome = rti_classify(Some(&refs[rel]), true, Some((len, &hash)));
                assert!(policy::gold_candidate(
                    &report, rel, outcome, len, &hash, &sig
                ));
                eprintln!(
                    "A4 GoldClient verified candidate {rel} {outcome} authenticode={}",
                    sig.status
                );
            }
            eprintln!(
                "A4 signed {} files={} preflight={elapsed:?} total={:?}",
                profile.name(),
                refs.len(),
                start.elapsed()
            );
            if enabled("FG_A4_IMAGE_ONLY") {
                check_image(&exe, image, &state, &refs, profile)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            failures.push((profile, e));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

// Never resume this test child. The regular authenticated launcher is the only
// path to gameplay. No writes to the installation, log setup or network session.
fn check_image(
    exe: &Path,
    image: fs::File,
    state: &ScanState,
    refs: &BTreeMap<String, (u64, String)>,
    profile: Profile,
) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
    struct ImageOnly(Child);
    impl Drop for ImageOnly {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }
    let root = exe.parent().unwrap();
    assert!(Game::find()?.is_none());
    let armed = crate::game::ready_time();
    let mut child = ImageOnly(
        Command::new(exe)
            .current_dir(root)
            .creation_flags(CREATE_SUSPENDED)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let game = Game::find()?.ok_or_else(|| io::Error::other("image missing"))?;
    assert_eq!(game.pid, child.0.id());
    assert!(game.is_child(&child.0)?);
    let job = GameJob::attach(&game, exe, armed, image)?;
    let mut times = Vec::new();
    for _ in 0..100 {
        let t = Instant::now();
        assert!(job.supervises(&game));
        assert!(matches!(Game::find()?,Some(g) if g.pid==game.pid && g.created==game.created));
        times.push(t.elapsed());
    }
    times.sort_unstable();
    // Use the signed disk list, never represent it as loader observations.
    let began = Instant::now();
    for (rel, expected) in refs {
        let pin = if rel == "hl.exe" {
            None
        } else {
            Some(&state.pins[rel.as_str()])
        };
        let (hash, len, _, _) = hash_file(&root.join(rel), pin, &|| false, &game)?;
        assert_eq!(
            rti_classify(Some(expected), true, Some((len, &hash))),
            "DISK_MATCH"
        );
    }
    let audit = began.elapsed();
    assert!(job.supervises(&game));
    drop(job);
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.0.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("job close timed out"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!game.alive());
    assert!(!launch_logs::pending(root)?);
    eprintln!(
        "A4 image {} n=100 p50={:?} p95={:?} max={:?} disk_audit={audit:?}",
        profile.name(),
        times[49],
        times[94],
        times[99]
    );
    Ok(())
}

// This self-contained fixture runs only from a fresh temporary directory.
// It loads only the inert DLLs built alongside it and accepts no path over stdin.
const CHILD: &str = r#"
#[link(name="kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name:*const u16)->*mut std::ffi::c_void;
    fn FreeLibrary(module:*mut std::ffi::c_void)->i32;
}
fn main(){
    use std::os::windows::ffi::OsStrExt;
    let root=std::env::current_exe().unwrap().parent().unwrap().to_owned();
    let mut modules=Vec::new();
    for rel in std::env::args().skip(1){
        let wide:Vec<_>=root.join(rel).as_os_str().encode_wide().chain(Some(0)).collect();
        let h=unsafe{LoadLibraryW(wide.as_ptr())};
        assert!(!h.is_null(),"{:?}",std::io::Error::last_os_error());
        modules.push(h);
    }
    println!("ready");
    for line in std::io::stdin().lines(){
        if line.unwrap()!="unload"{break;}
        assert_ne!(unsafe{FreeLibrary(modules.pop().unwrap())},0);
        println!("unloaded");
    }
}
"#;
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

fn compile(dir: &Path, name: &str, source: &str, kind: &str) {
    let mut child = Command::new("rustc")
        .current_dir(dir)
        .args([
            "--edition=2024",
            "--target=i686-pc-windows-msvc",
            "--crate-name",
            "a4_fixture",
            "--crate-type",
            kind,
            "-",
            "-o",
            name,
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "opt-in local synthetic process and loader test"]
fn combined() {
    if !enabled("FG_A4_FIXTURE") {
        return;
    }
    assert!(Game::find().unwrap().is_none());
    let dir = std::env::temp_dir().join(format!(
        "fg-a4-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let _temp = Temp(dir.clone());
    compile(&dir, "fixture.exe", CHILD, "bin");
    compile(
        &dir,
        "inert.dll",
        "#[unsafe(no_mangle)] pub extern \"C\" fn fixture() {}",
        "cdylib",
    );
    for profile in [Profile::Steam, Profile::Gold] {
        let root = dir.join(if profile == Profile::Steam {
            "steamapps/common/Half-Life"
        } else {
            "CS 1.6 GoldClient"
        });
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let paths = profile.paths();
        for rel in &paths {
            let dst = root.join(rel);
            fs::create_dir_all(dst.parent().unwrap()).unwrap();
            fs::copy(
                dir.join(if *rel == "hl.exe" {
                    "fixture.exe"
                } else {
                    "inert.dll"
                }),
                dst,
            )
            .unwrap();
        }
        let log = root.join("qconsole.log");
        fs::write(&log, b"original").unwrap();
        for delegated in [false, true] {
            assert!(Game::find().unwrap().is_none());
            let exe = root.join("hl.exe");
            let mode = Mode::detect(&exe);
            assert_eq!(matches!(mode, Mode::Steam), profile == Profile::Steam);
            let (mut pins, _, _) = probe_profile(&exe, profile).unwrap();
            let image = pins.remove("hl.exe").unwrap();
            let state = ScanState::new(pins);
            launch_logs::prepare(&root).unwrap();
            let mut other = Process(
                Command::new(dir.join("fixture.exe"))
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let armed = crate::game::ready_time();
            let mut child = Process(
                Command::new(&exe)
                    .args(paths.iter().filter(|&&p| p != "hl.exe"))
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
            assert_eq!(lines.next().unwrap().unwrap(), "ready");
            let game = Game::find().unwrap().unwrap();
            assert_eq!(game.pid, child.0.id());
            assert!(mode.matches_launcher(&child.0, &game).unwrap());
            assert_eq!(
                mode.matches_launcher(&other.0, &game).unwrap(),
                profile == Profile::Steam
            );
            if delegated && profile == Profile::Steam {
                drop(other.0.stdin.take());
                assert!(other.0.wait().unwrap().success());
                assert!(mode.matches_launcher(&other.0, &game).unwrap());
            }
            let job = GameJob::attach(&game, &exe, armed, image).unwrap();
            launch_logs::mark_supervised(&root).unwrap();
            fs::write(&log, b"temporary").unwrap();
            let keys: Vec<_> = paths.iter().map(|rel| key(&root.join(rel))).collect();
            let initial = sample(&game).unwrap();
            for k in &keys {
                assert!(initial.contains_key(k), "profile image missing {k}");
            }
            for (rel, pin) in state.pins.iter() {
                verify_pin(pin, &fs::File::open(root.join(rel)).unwrap()).unwrap();
            }
            let library = root.join("hw.dll");
            assert!(OpenOptions::new().write(true).open(&library).is_err());
            state.activate(1);
            *state.watch.lock().unwrap() = Watch::start(1, keys.iter(), &initial);
            code_integrity::exercise_fixture(&state, &game, &root, &initial);
            let mut times = Vec::new();
            let mut process_times = Vec::new();
            for _ in 0..100 {
                let start = Instant::now();
                assert!(job.supervises(&game));
                assert!(
                    matches!(Game::find(),Ok(Some(g)) if g.pid==game.pid && g.created==game.created)
                );
                process_times.push(start.elapsed());
                let start = Instant::now();
                let live = sample(&game).unwrap();
                std::hint::black_box(diff(&initial, &live));
                assert!(!state.watch.lock().unwrap().observe(1, Some(&live)));
                times.push(start.elapsed());
            }
            times.sort_unstable();
            process_times.sort_unstable();
            eprintln!(
                "A4 process p50={:?} p95={:?} max={:?}",
                process_times[49], process_times[94], process_times[99]
            );
            eprintln!(
                "A4 loader {} run={} modules={} n=100 p50={:?} p95={:?} max={:?}",
                profile.name(),
                1 + delegated as u8,
                initial.len(),
                times[49],
                times[94],
                times[99]
            );
            writeln!(child.0.stdin.as_mut().unwrap(), "unload").unwrap();
            assert_eq!(lines.next().unwrap().unwrap(), "unloaded");
            let changed = sample(&game).unwrap();
            let removed = root.join(paths.iter().rev().find(|&&p| p != "hl.exe").unwrap());
            assert!(!changed.contains_key(&key(&removed)));
            assert!(OpenOptions::new().write(true).open(&removed).is_err());
            assert!(state.watch.lock().unwrap().observe(1, Some(&changed)));
            assert!(job.supervises(&game));
            state.clear();
            assert!(fs::rename(&library, root.join("update.dll")).is_err());
            state.activate(2);
            let mut watch = state.watch.lock().unwrap();
            *watch = Watch::start(2, keys.iter(), &changed);
            assert!(!watch.observe(1, None));
            assert!(!watch.observe(2, Some(&sample(&game).unwrap())));
            assert!(watch.stable(2));
            drop(watch);
            state.clear();
            if !delegated {
                drop(child.0.stdin.take());
                assert!(child.0.wait().unwrap().success());
                assert!(!job.supervises(&game));
            }
            drop(job);
            let until = Instant::now() + Duration::from_secs(5);
            while game.alive() && Instant::now() < until {
                thread::sleep(Duration::from_millis(10));
            }
            assert!(!game.alive());
            child.0.wait().unwrap();
            if !delegated || profile == Profile::Gold {
                assert!(other.0.try_wait().unwrap().is_none());
            }
            drop(state);
            assert!(OpenOptions::new().write(true).open(&removed).is_ok());
            assert!(OpenOptions::new().write(true).open(&library).is_ok());
            assert!(OpenOptions::new().write(true).open(&exe).is_ok());
            assert!(launch_logs::auto_recoverable(&root).unwrap());
            launch_logs::restore(&root).unwrap();
            assert_eq!(fs::read(&log).unwrap(), b"original");
            assert!(!launch_logs::pending(&root).unwrap());
        }
    }
}
