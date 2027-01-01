use super::*;
use crate::d16_tpm::Device;
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const MARK: &str = "pki/client/client.tpm";
const CRT: &str = "pki/client/client.crt";
fn read(p: &Path, name: &str) -> Result<Vec<u8>> {
    let f = p.join(name);
    plain(&f)?;
    Ok(fs::read(f)?)
}
fn alias(p: &Path) -> Result<String> {
    Ok(String::from_utf8(read(p, MARK)?)?)
}
fn replace(p: &Path, name: &str, data: &[u8]) -> Result<()> {
    let dest = p.join(name);
    plain(&dest)?;
    publish(&dest, data)
}
pub fn publish(dest: &Path, data: &[u8]) -> Result<()> {
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("Sin entropía"))?;
    let tmp = dest.with_extension(format!("{}.tmp", identity::hex(&nonce)));
    save(&tmp, data)?;
    fs::rename(tmp, dest)?;
    Ok(())
}
fn install_triplet(
    p: &Path,
    csr: &[u8],
    marker: &[u8],
    crt: &[u8],
    mut checkpoint: impl FnMut(usize) -> Result<()>,
) -> Result<()> {
    for (i, (name, data)) in [("client.csr", csr), (MARK, marker), (CRT, crt)]
        .iter()
        .enumerate()
    {
        replace(p, name, data)?;
        checkpoint(i + 1)?;
    }
    Ok(())
}
#[cfg(feature = "rotate-lab")]
pub fn run() -> Result<()> {
    let p = active(&root()?)?;
    rotate_at(&p, p.join("rotation-2"))
}
#[cfg(feature = "auto-d17")]
pub fn automatic(p: &Path, ticket: &str, body: &[u8]) -> Result<()> {
    match network::native("due", ticket, body)?.as_deref() {
        Some(b"current") => return Ok(()),
        Some(b"rotate") => {}
        _ => anyhow::bail!("Central no pudo verificar la vigencia."),
    }
    let pin = hash(&read(p, CRT)?);
    publish(&p.join("renew.pending"), pin.as_bytes())?;
    resume(p)
}
#[cfg(feature = "auto-d17")]
pub fn resume(p: &Path) -> Result<()> {
    let pin = String::from_utf8(read(p, "renew.pending")?)?;
    ensure!(pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
    let r = p.join(format!("renew-{pin}"));
    if r.try_exists()? {
        plain(&r)?;
    }
    if !r.join("proof").try_exists()? {
        ensure!(pin == hash(&read(p, CRT)?));
    }
    rotate_at(p, r)?;
    fs::remove_file(p.join("renew.pending"))?;
    Ok(())
}
fn rotate_at(p: &Path, r: PathBuf) -> Result<()> {
    check(&p)?;
    worker(&p, "--fg-d3-check")?;
    ensure!(!p.join("pki/client/client.key").try_exists()?);
    if !r.try_exists()? {
        private_dir(&r)?;
    }
    plain(&r)?;
    for dir in ["pki", "pki/client"] {
        let path = r.join(dir);
        if !path.try_exists()? {
            fs::create_dir(&path)?;
        }
        plain(&path)?;
    }
    let receipt = Zeroizing::new(fs::read_to_string({
        let f = p.join("receipt16");
        plain(&f)?;
        f
    })?);
    ensure!(receipt.len() == 64 && receipt.bytes().all(|b| b.is_ascii_hexdigit()));
    select_release(&p, network::get)?;
    if !r.join("proof").try_exists()? {
        let old = read(&p, "client.csr")?;
        let (name, _, spki) = identity::review(&old)?;
        identity::installed(&p)?;
        let prev = Device::open(&alias(&p)?, false)?;
        ensure!(prev.spki() == spki);
        let current =
            network::native("certificate", &receipt, &old)?.context("Certificado inactivo")?;
        ensure!(current == read(&p, CRT)?);
        if !r.join(MARK).try_exists()? {
            let mut id = [0u8; 16];
            SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| anyhow::anyhow!("Entropia"))?;
            publish(
                &r.join(MARK),
                format!("client-{}", identity::hex(&id)).as_bytes(),
            )?;
        }
        if !r.join("client.csr").try_exists()? {
            identity::request_as(&r, &name, &alias(&r)?)?;
        }
        let csr = read(&r, "client.csr")?;
        let (newname, _, key) = identity::review(&csr)?;
        ensure!(name == newname && key != spki && key == Device::open(&alias(&r)?, false)?.spki());
        let mut msg = format!("FG-D16-ROTATE-1\n{}\n", hash(&current)).into_bytes();
        msg.extend(&csr);
        let proof = identity::hex(&prev.sign_message(&msg)?);
        publish(&r.join("proof"), proof.as_bytes())?;
    }
    let csr = read(&r, "client.csr")?;
    let (id, _, key) = identity::review(&csr)?;
    ensure!(
        id == identity::review(&read(&p, "client.csr")?)?.0
            && key == Device::open(&alias(&r)?, false)?.spki()
    );
    let mut body = read(&r, "proof")?;
    body.push(b'\n');
    body.extend(&csr);
    for i in 0..180 {
        if let Some(cert) = network::native("rotate", &receipt, &body)? {
            let until = identity::verify(&csr, &read(&p, "client-ca.crt")?, &cert)?;
            ensure!(network::native("certificate", &receipt, &csr)?.as_ref() == Some(&cert));
            install_triplet(p, &csr, &read(&r, MARK)?, &cert, |_| Ok(()))?;
            ensure!(
                identity::installed(&p)? == until
                    && Device::open(&alias(&p)?, false)?.spki() == key
            );
            println!("D16 TPM OK {until}");
            return Ok(());
        }
        if i == 0 {
            println!("D16 CSR READY");
        }
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
    anyhow::bail!("Pendiente. Reanudar con --rotate")
}

#[cfg(test)]
mod tests18 {
    use super::*;
    #[test]
    fn interrupted_writer() {
        let Ok(path) = std::env::var("FG_D18_TEST_TRIPLET") else {
            return;
        };
        let p = PathBuf::from(path);
        assert!(p.parent() == Some(std::env::temp_dir().as_path()));
        assert_eq!(
            p.file_name().unwrap().to_str().unwrap(),
            format!("fg-d18-{}", std::env::var("FG_D18_TEST_ID").unwrap())
        );
        let stop = std::env::var("FG_D18_STOP")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        install_triplet(&p, b"csr2", b"alias2", b"cert2", |step| {
            if step == stop {
                std::process::exit(83);
            }
            Ok(())
        })
        .unwrap();
    }
    #[test]
    fn recovery_across_processes() -> Result<()> {
        for stop in 1..=3 {
            let id = format!("{}-{stop}", std::process::id());
            let p = std::env::temp_dir().join(format!("fg-d18-{id}"));
            private_dir(&p)?;
            fs::create_dir_all(p.join("pki/client"))?;
            for file in ["client.csr", MARK, CRT, "renew.pending"] {
                save(&p.join(file), b"old")?;
            }
            let status = Command::new(std::env::current_exe()?)
                .args(["--exact", "rotate::tests18::interrupted_writer"])
                .env("FG_D18_TEST_TRIPLET", &p)
                .env("FG_D18_TEST_ID", id)
                .env("FG_D18_STOP", stop.to_string())
                .status()?;
            assert_eq!(status.code(), Some(83));
            assert_eq!(read(&p, "renew.pending")?, b"old");
            install_triplet(&p, b"csr2", b"alias2", b"cert2", |_| Ok(()))?;
            for (name, expected) in [("client.csr", "csr2"), (MARK, "alias2"), (CRT, "cert2")] {
                assert_eq!(read(&p, name)?, expected.as_bytes());
                fs::remove_file(p.join(name))?;
            }
            fs::remove_file(p.join("renew.pending"))?;
            for dir in ["pki/client", "pki", ""] {
                fs::remove_dir(p.join(dir))?;
            }
        }
        Ok(())
    }
}
