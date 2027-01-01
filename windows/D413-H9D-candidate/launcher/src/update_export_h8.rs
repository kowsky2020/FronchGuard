//! User-mode export only. The file is NOT executed, elevated or installed here.
//! A saved file in Downloads is not a protected installer handoff.
use fronchguard_discovery_h8::VerifiedDownload;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    ffi::{OsString, c_void},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{ffi::{OsStrExt, OsStringExt}, fs::{MetadataExt, OpenOptionsExt}},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
                          MOVEFILE_WRITE_THROUGH, MoveFileExW},
    System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
    UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath},
};

const MARK: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";
const FILE_NAME: &str = "FronchGuard-Setup.msi";
const PART_NAME: &str = "FronchGuard-Setup.download";

#[derive(Debug)]
pub(crate) struct Saved {
    pub path: PathBuf,
    pub sha256: String,
}

fn refused() -> io::Error { io::Error::other("No se pudo guardar de forma segura") }
fn invalid() -> io::Error { io::Error::other("La publicación ya no es válida") }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

// The known-folder API honors the user's actual Windows Downloads directory.
fn downloads() -> io::Result<PathBuf> {
    unsafe {
        let hr = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        if hr < 0 { return Err(refused()); }
        struct Com;
        impl Drop for Com { fn drop(&mut self) { unsafe { CoUninitialize(); } } }
        let _com = Com;
        let mut raw: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_Downloads, 0, std::ptr::null_mut(), &mut raw);
        struct Alloc(*mut u16);
        impl Drop for Alloc { fn drop(&mut self) {
            unsafe { CoTaskMemFree(self.0.cast::<c_void>()); }
        } }
        let _alloc = Alloc(raw);
        if hr < 0 || raw.is_null() { return Err(refused()); }
        let mut len = 0;
        while len < 32767 && *raw.add(len) != 0 { len += 1; }
        if len == 0 || len == 32767 { return Err(refused()); }
        Ok(PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(raw, len))))
    }
}

// Refuse redirected network paths and reparse-point ancestors. These checks
// are advisory within the user's trust boundary, NOT an elevation defense.
fn plain_local_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_absolute() ||
        !matches!(dir.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_))) ||
        dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(refused());
    }
    for ancestor in dir.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(refused());
        }
    }
    Ok(())
}
fn plain_file(f: &File) -> io::Result<()> {
    let m = f.metadata()?;
    if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refused());
    }
    Ok(())
}
fn zone_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(":Zone.Identifier");
    PathBuf::from(name)
}
fn mark_download(path: &Path) -> io::Result<()> {
    let mut zone = OpenOptions::new().write(true).create_new(true).open(zone_path(path))?;
    zone.write_all(MARK)?;
    zone.sync_all()
}
fn check_mark(path: &Path) -> io::Result<()> {
    let mut data = Vec::new();
    File::open(zone_path(path))?.take(256).read_to_end(&mut data)?;
    if data != MARK { return Err(refused()); }
    Ok(())
}
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}
fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let from = wide(from);
    let to = wide(to);
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        Err(io::Error::last_os_error())
    } else { Ok(()) }
}

fn persist(root: &Path, sequence: u64, bytes: &[u8],
           verify: impl Fn(&mut File) -> io::Result<()>) -> io::Result<PathBuf> {
    plain_local_dir(root)?;
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| refused())?;
    let dir = root.join(format!("FronchGuard-Update-{sequence}-{}", hex(&nonce)));
    fs::create_dir(&dir)?; // exclusive directory creation
    plain_local_dir(&dir)?;
    let part = dir.join(PART_NAME);
    let final_path = dir.join(FILE_NAME);
    let mut created = false;
    let mut moved = false;
    let result = (|| {
        let mut file = OpenOptions::new().read(true).write(true).create_new(true)
            .share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&part)?;
        created = true;
        plain_file(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(0))?;
        verify(&mut file)?;
        drop(file);
        plain_local_dir(&dir)?;
        // Do not issue a ready-to-install MSI if Windows' Internet-zone
        // metadata could not be set or preserved.
        mark_download(&part)?;
        check_mark(&part)?;
        move_no_replace(&part, &final_path)?;
        moved = true;
        plain_local_dir(&dir)?;
        check_mark(&final_path)?;
        let mut file = OpenOptions::new().read(true).share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&final_path)?;
        plain_file(&file)?;
        verify(&mut file)?;
        Ok(final_path.clone())
    })();
    if result.is_err() && plain_local_dir(&dir).is_ok() {
        // Only files created in this unique directory are eligible for cleanup.
        // Never remove a pre-existing destination or a tree recursively.
        if moved { let _ = fs::remove_file(&final_path); }
        else if created { let _ = fs::remove_file(&part); }
        let _ = fs::remove_dir(&dir);
    }
    result
}

pub(crate) fn save(download: VerifiedDownload) -> io::Result<Saved> {
    download.verify_for_export().map_err(|_| invalid())?;
    let sha256 = hex(&download.installer_sha256());
    let root = downloads()?;
    let path = persist(&root, download.sequence(), download.installer(), |file| {
        download.verify_exported_installer(file).map_err(|_| invalid())
    })?;
    Ok(Saved { path, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inert_temp() -> PathBuf {
        let mut nonce = [0u8; 16];
        SystemRandom::new().fill(&mut nonce).unwrap();
        let p = std::env::temp_dir().join(format!("fg-h8-inert-test-{}", hex(&nonce)));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn verified_export_is_marked_and_non_overwriting() {
        let dir = inert_temp();
        let bytes = b"INERT fixture, not an MSI";
        let verify = |f: &mut File| {
            let mut b = Vec::new();
            f.read_to_end(&mut b)?;
            if b != bytes { return Err(invalid()); }
            Ok(())
        };
        let a = persist(&dir, 11, bytes, verify).unwrap();
        let b = persist(&dir, 11, bytes, verify).unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read(&a).unwrap(), bytes);
        assert_eq!(fs::read(&b).unwrap(), bytes);
        check_mark(&a).unwrap();
        check_mark(&b).unwrap();
        fs::remove_file(&a).unwrap();
        fs::remove_file(&b).unwrap();
        fs::remove_dir(a.parent().unwrap()).unwrap();
        fs::remove_dir(b.parent().unwrap()).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
    #[test]
    fn failed_verification_leaves_no_ready_file() {
        let dir = inert_temp();
        assert!(persist(&dir, 11, b"inert", |_| Err(invalid())).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir(&dir).unwrap();
    }
    #[test]
    fn rename_never_overwrites_existing_destination() {
        let dir = inert_temp();
        let a = dir.join("a.download");
        let b = dir.join("b.download");
        fs::write(&a, b"a").unwrap();
        fs::write(&b, b"b").unwrap();
        assert!(move_no_replace(&a, &b).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"a");
        assert_eq!(fs::read(&b).unwrap(), b"b");
        fs::remove_file(&a).unwrap();
        fs::remove_file(&b).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
