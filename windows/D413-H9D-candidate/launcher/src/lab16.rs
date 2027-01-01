//! Lab-only transport through Git SSH. One authenticated child process, no listener.
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::{Read, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::Mutex,
};
static PIPE: Mutex<Option<Child>> = Mutex::new(None);
fn open() -> Result<Child> {
    let git = std::path::Path::new(env!("FG_D16_GIT"));
    let entry = env!("FG_D16_PIPE");
    ensure!(
        git.is_absolute()
            && entry.starts_with("/home/fronchguard-example")
            && entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.-_".contains(&b))
    );
    Ok(Command::new(git.join("usr/bin/ssh.exe"))
        .args([
            "-T",
            "-F",
            "none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "IdentityAgent=none",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=2",
            "fronch@192.0.2.10",
            "python3",
            "-IB",
            entry,
        ])
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("SSH_ASKPASS", git.join("ucrt64/bin/git-askpass.exe"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(0x08000000)
        .spawn()?)
}
pub fn call(op: &str, ticket: &str, data: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut lock = PIPE.lock().map_err(|_| anyhow::anyhow!("Canal ocupado"))?;
    if lock.is_none() {
        *lock = Some(open()?);
    }
    let p = lock.as_mut().unwrap();
    let exchange = || -> Result<(u8, Vec<u8>)> {
        let input = p.stdin.as_mut().context("Falta canal")?;
        writeln!(input, "{op} {ticket} {}", data.len())?;
        input.write_all(data)?;
        input.flush()?;
        let out = p.stdout.as_mut().context("Falta respuesta")?;
        let mut h = [0; 5];
        out.read_exact(&mut h)
            .context("SSH no disponible. Verificá el acceso a la VM.")?;
        let size = u32::from_be_bytes(h[1..].try_into()?) as usize;
        ensure!(size <= 65536);
        let mut body = vec![0; size];
        out.read_exact(&mut body)?;
        Ok((h[0], body))
    };
    let mut exchange = exchange;
    match exchange() {
        Ok((1, b)) => Ok(Some(b)),
        Ok((2, _)) => Ok(None),
        Ok(_) => bail!("Central rechazó la operación {op}. Revisá los datos o la vigencia."),
        Err(e) => {
            let _ = p.kill();
            let _ = p.wait();
            *lock = None;
            Err(e)
        }
    }
}
