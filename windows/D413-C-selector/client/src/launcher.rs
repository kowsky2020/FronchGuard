//! Ordinary process launch; no injection, no changes to Steam launch options.
use std::{io, ffi::OsString, os::windows::ffi::OsStringExt, path::{Path, PathBuf}, process::{Child, Command, Stdio}};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
#[derive(Clone, Copy)] pub enum Mode { Steam, Direct }
impl Mode {
    pub fn matches_launcher(self, child:&Child, game:&crate::game::Game)->io::Result<bool> {
        // Steam may delegate to an existing client. Both modes still require
        // the separate path, file identity, time and job checks.
        match self {
            Self::Steam => Ok(true),
            Self::Direct => game.is_child(child),
        }
    }
    pub fn detect(game: &Path) -> Self {
        let name = game.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        if name.ends_with("\\steamapps\\common\\half-life\\hl.exe") { Self::Steam } else { Self::Direct }
    }
}
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
fn steam_exe() -> io::Result<PathBuf> {
    let sub = wide("Software\\Valve\\Steam"); let name = wide("SteamExe");
    let mut data = vec![0u16; 32768]; let mut bytes = (data.len()*2) as u32;
    let status = unsafe { RegGetValueW(HKEY_CURRENT_USER, sub.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut bytes) };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
    if bytes < 2 || bytes as usize > data.len()*2 || bytes % 2 != 0 { return Err(io::Error::other("invalid Steam registry value")); }
    let slice = &data[..bytes as usize/2];
    let end = slice.iter().position(|&c|c==0).ok_or_else(||io::Error::other("Steam path missing terminator"))?;
    let p = PathBuf::from(OsString::from_wide(&slice[..end]));
    if !p.is_absolute() { return Err(io::Error::other("Steam registry path must be absolute")); }
    let p = p.canonicalize()?;
    if !p.is_file() || !p.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case("steam.exe")) { return Err(io::Error::other("SteamExe does not resolve to steam.exe")); }
    Ok(p)
}
#[cfg(feature="a4-local")]
fn a4_args(cmd:&mut Command,address:Option<&str>)->io::Result<()> {
    if let Some(address)=address {
        let server=address.parse::<std::net::SocketAddrV4>()
            .map_err(|_|io::Error::other("invalid A4 game endpoint"))?;
        if !server.ip().is_private() || server.port()==0 {
            return Err(io::Error::other("A4 requires a private game endpoint"));
        }
        cmd.args(["+cl_showfps","1","+connect",address]);
    }
    Ok(())
}

#[cfg(all(test,feature="a4-local"))]
#[test]
fn a4_private_game_only() {
    let mut cmd=Command::new("fixture");
    a4_args(&mut cmd,None).unwrap();
    for bad in ["192.168.1.1:0","192.168.1.1:27015 +exec x","203.0.113.1:27015","test.invalid:27015"] {
        assert!(a4_args(&mut cmd,Some(bad)).is_err());
    }
    assert_eq!(cmd.get_args().count(),0);
    a4_args(&mut cmd,Some("192.168.1.1:27015")).unwrap();
    assert!(cmd.get_args().eq(["+cl_showfps","1","+connect","192.168.1.1:27015"]));
}

pub struct Launch { child: Child, mode: Mode, pub armed:u64 }
impl Launch {
    pub fn start(mode: Mode, game: &Path) -> io::Result<Self> {
        let (program, args, direct) = match mode {
            Mode::Steam => (steam_exe()?, vec!["-applaunch", "10", "-condebug"], false),
            Mode::Direct => (game.to_owned(), vec!["-game", "cstrike", "-condebug"], true),
        };
        let dir = program.parent().ok_or_else(||io::Error::other("missing executable directory"))?;
        let mut cmd=Command::new(&program);
        cmd.current_dir(dir).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(feature="a4-local")]
        a4_args(&mut cmd,option_env!("FG_A4_GAME_SERVER"))?;
        let armed=crate::game::ready_time();
        let child=cmd.spawn()?;
        println!("GAME LAUNCH REQUESTED mode={} temporary=-condebug", if direct { "DIRECT" } else { "STEAM" });
        Ok(Self {child, mode, armed})
    }
    pub fn accepts(&self,game:&crate::game::Game)->io::Result<bool>{
        self.mode.matches_launcher(&self.child,game)
    }
    pub fn direct_exited(&mut self) -> io::Result<bool> { if matches!(self.mode,Mode::Direct) { Ok(self.child.try_wait()?.is_some()) } else { Ok(false) } }
    pub fn abort_direct(&mut self) {
        if matches!(self.mode,Mode::Direct) && matches!(self.child.try_wait(),Ok(None)) {
            if self.child.kill().is_ok() { let _=self.child.wait(); }
        }
        // Never terminate Steam or another process in response to launch failure.
    }
}
