use super::*;
use std::fs::{self, File};
use std::process::{Child, Command, Stdio};

#[test]
fn a2_file_identity_is_not_a_path_or_a_hash() {
    let root = std::env::temp_dir().join(format!("fg-image-id-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _temp = Temp(root.clone());
    let exe = root.join("one.bin");
    let other = root.join("two.bin");
    fs::write(&exe, b"synthetic").unwrap();
    fs::write(&other, b"synthetic").unwrap();
    let path = exe.canonicalize().unwrap();
    let original = File::open(&exe).unwrap();
    verify_image(&original, &path, &exe).unwrap();
    assert!(verify_image(&File::open(&other).unwrap(), &path, &exe).is_err());
    let alias = root.join("alias.bin");
    // A rename also preserves the file ID on volumes that forbid hard links.
    if let Err(err) = fs::hard_link(&exe, &alias) {
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
        ));
        fs::rename(&exe, &alias).unwrap();
    }
    assert_eq!(
        file_id(&original).unwrap(),
        file_id(&File::open(&alias).unwrap()).unwrap()
    );
    assert!(verify_image(&original, &path, &alias).is_err());
}

// Only a child copy of this test harness waits for stdin. It has no network,
// game, credentials or session. Closing stdin also releases it on test failure.
#[test]
fn a2_waiting_child() {
    if std::env::var_os("FG_A2_TEST_CHILD").is_some() {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

struct Fixture(Child);
impl Fixture {
    fn start() -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "game::tests::a2_waiting_child"])
                .env("FG_A2_TEST_CHILD", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

#[test]
fn a2_private_job_binds_only_the_selected_child() {
    use std::os::windows::fs::OpenOptionsExt;
    let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
    let pin = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&exe)
        .unwrap();
    let armed = ready_time();
    let mut selected = Fixture::start();
    let mut unrelated = Fixture::start();
    let pid = selected.0.id();
    let handle = OwnedHandle(unsafe { OpenProcess(0x1000 | 0x00100000, 0, pid) });
    assert!(!handle.0.is_null());
    let created = creation_time(handle.0).unwrap();
    let mut game = Game {
        pid,
        exe: exe.clone(),
        created,
        handle,
    };
    assert!(game.is_child(&selected.0).unwrap());
    assert!(!game.is_child(&unrelated.0).unwrap());
    use crate::launcher::Mode;
    assert!(Mode::Direct.matches_launcher(&selected.0, &game).unwrap());
    assert!(!Mode::Direct.matches_launcher(&unrelated.0, &game).unwrap());
    assert!(Mode::Steam.matches_launcher(&unrelated.0, &game).unwrap());
    assert!(GameJob::attach(&game, &exe, created, File::open(&exe).unwrap()).is_err());
    assert!(GameJob::attach(&game, &exe, created + 1, File::open(&exe).unwrap()).is_err());
    game.created -= 1;
    assert!(!game.is_child(&selected.0).unwrap());
    assert!(GameJob::attach(&game, &exe, 0, File::open(&exe).unwrap()).is_err());
    game.created = created;
    let job = GameJob::attach(&game, &exe, armed, pin).unwrap();
    assert!(job.supervises(&game));
    game.created -= 1;
    assert!(!job.supervises(&game));
    game.created = created;
    drop(job);
    assert_eq!(unsafe { WaitForSingleObject(game.handle.0, 5000) }, 0);
    assert!(!game.alive());
    assert!(selected.0.try_wait().unwrap().is_some());
    assert!(unrelated.0.try_wait().unwrap().is_none());
}
