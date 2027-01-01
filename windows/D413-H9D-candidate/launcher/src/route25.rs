use super::*;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: &str = "74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c";
const LIMIT: u64 = 1799712000;
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn parse(raw: &[u8], key: &[u8], at: Option<u64>) -> Result<(u64, String)> {
    parse_for(raw, key, at, RELEASE)
}
fn parse_for(raw: &[u8], key: &[u8], at: Option<u64>, release: &str) -> Result<(u64, String)> {
    ensure!((65..=512).contains(&raw.len()));
    let (sig, text) = raw.split_at(64);
    UnparsedPublicKey::new(&ED25519, key)
        .verify(text, sig)
        .map_err(|_| anyhow::anyhow!("Firma de Central inválida"))?;
    let fields = std::str::from_utf8(text)?.split('\n').collect::<Vec<_>>();
    ensure!(
        fields.len() == 7
            && fields[0] == "FG-DELIVERY-25"
            && fields[1] == "fg-beta.example.invalid:8443"
            && fields[2] == release
            && fields[6].is_empty()
    );
    let start = fields[3].parse::<u64>()?;
    let end = fields[4].parse::<u64>()?;
    ensure!(start < end && end <= LIMIT && end - start <= 30 * 86400);
    if let Some(t) = at {
        ensure!(start <= t && t < end, "Ruta vencida o reloj incorrecto");
    }
    let ip = fields[5].parse::<std::net::Ipv4Addr>()?;
    ensure!(network::routable(ip) && ip.to_string() == fields[5]);
    Ok((start, format!("{ip}:27032")))
}
fn verify(raw: &[u8], at: Option<u64>) -> Result<(u64, String)> {
    let key = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&KEY[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    parse(raw, &key, at)
}
pub fn fetch() -> Result<Vec<u8>> {
    let bytes = network::native("route25", &"0".repeat(64), b"-")
        .context(
            "Central todavía no habilitó el acceso al juego. Podés instalar y comprobar Windows.",
        )?
        .context("Central está preparando la conexión.")?;
    verify(&bytes, Some(now()?))?;
    Ok(bytes)
}
fn limited(path: &Path) -> Result<Vec<u8>> {
    plain(path)?;
    ensure!(path.metadata()?.len() <= 512);
    Ok(fs::read(path)?)
}
pub fn stored(p: &Path) -> Result<()> {
    let dir = p.join("pki/client");
    let addr = limited(&dir.join("delivery.addr"))?;
    if addr != b"pending" {
        let (_, dest) = verify(&limited(&dir.join("delivery25.signed"))?, None)?;
        ensure!(addr == dest.as_bytes(), "Dirección de confianza alterada");
    }
    Ok(())
}
fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    save(&tmp, data)?;
    fs::rename(tmp, path)?;
    Ok(())
}
fn newer(old: &[u8], prior: u64, raw: &[u8], start: u64) -> bool {
    start > prior || (start == prior && raw == old)
}
pub fn activate(p: &Path, raw: &[u8]) -> Result<()> {
    let (start, dest) = verify(raw, Some(now()?))?;
    let dir = p.join("pki/client");
    let proof = dir.join("delivery25.signed");
    let addr = dir.join("delivery.addr");
    stored(p)?;
    if proof.try_exists()? {
        let old = limited(&proof)?;
        let (prior, _) = verify(&old, None)?;
        ensure!(
            newer(&old, prior, raw, start),
            "Configuración de Central anterior o contradictoria"
        );
        if old == raw && limited(&addr)? == dest.as_bytes() {
            return Ok(());
        }
    }
    // A crash leaves an unusable address until a fresh signed response repairs it.
    replace(&addr, b"pending")?;
    replace(&proof, raw)?;
    replace(&addr, dest.as_bytes())?;
    stored(p)
}

pub fn setup() -> Result<String> {
    let base = root()?;
    let p = base.join("Instalacion-D413");
    if !p.try_exists()? {
        let tmp = base.join(format!("stage-{}-{}", std::process::id(), now()?));
        install(&tmp)?;
        fs::rename(tmp, &p)?;
    }
    check(&p)?;
    ensure!(
        now()? < LIMIT,
        "La política de Windows venció. Actualizá FronchGuard."
    );
    worker(&p, "--fg-d3-check")?;
    Ok("FronchGuard instalado y verificado. Windows cumple los requisitos. El juego requiere una sesión autorizada por Central.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn prior_package_pins_are_distinct_from_current_release() {
        assert_ne!(Prior::Rc8.release(), RELEASE);
        assert_ne!(Prior::Legacy.release(), RELEASE);
        assert_eq!(Prior::Rc8.package_pin("fg-release.tsv", RELEASE), Some(env!("FG413_PREV_RELEASE")));
        assert_eq!(Prior::Rc8.package_pin(GUI, env!("FG24_GUI")), Some(env!("FG413_PREV_GUI")));
        assert_ne!(env!("FG413_PREV_GUI"), env!("FG24_GUI"));
        assert_eq!(Prior::Rc8.package_pin(WORKER, env!("FG24_WORKER")), Some(env!("FG24_WORKER")));
        assert_eq!(Prior::Rc8.package_pin("fg-release.sig", env!("FG24_SIG")), Some(env!("FG413_PREV_SIG")));
        assert_ne!(env!("FG413_PREV_SIG"), env!("FG24_SIG"));
        assert_eq!(Prior::Legacy.package_pin("fg-release.tsv", RELEASE), Some(LEGACY));
        assert_eq!(Prior::Rc8.package_pin("pki/client/delivery.addr", "unused"), None);
        assert_eq!(Prior::Rc8.package_pin("pki/client/accepted-server.bundle", "unused"), None);
        assert_eq!(Prior::Rc8.package_pin("client-ca.crt", "unchanged"), Some("unchanged"));
    }
    #[test]
    fn authenticated_delivery() {
        let k = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let signed = |ip: &str, release: &str| {
            let msg = format!(
                "FG-DELIVERY-25\fg-example-13.example.invalid:8443\n{release}\n100\n200\n{ip}\n"
            );
            [k.sign(msg.as_bytes()).as_ref(), msg.as_bytes()].concat()
        };
        let read = |s: &[u8], t| parse(s, k.public_key().as_ref(), Some(t));
        let mut a = signed("203.0.113.11", RELEASE);
        assert_eq!(read(&a, 100).unwrap().1, "203.0.113.11:27032");
        assert!(read(&signed("203.0.113.11:49946", RELEASE), 100).is_err());
        assert!(read(&a, 200).is_err() && read(&a, 99).is_err());
        assert!(verify(&a, None).is_err());
        assert!(read(&signed("203.0.113.11", "old"), 120).is_err());
        for prior in [Prior::Rc8, Prior::Legacy] {
            assert_ne!(prior.release(), RELEASE);
            let old = signed("203.0.113.11", prior.release());
            assert!(read(&old, 120).is_err());
            assert!(parse_for(&old, k.public_key().as_ref(), Some(120), prior.release()).is_ok());
        }
        for ip in [
            "127.0.0.1",
            "192.0.2.10",
            "100.64.0.1",
            "169.254.169.254",
            "224.1.1.1",
            "203.0.113.11:22",
        ] {
            assert!(read(&signed(ip, RELEASE), 120).is_err());
        }
        assert!(!newer(&a, 100, b"other", 100) && !newer(&a, 100, &a, 99));
        a[5] ^= 1;
        assert!(read(&a, 120).is_err());
    }
}

// Only import public material. Central issues a fresh receipt after login.
const LEGACY: &str = "67180d309f95206e6a4b16ebaa0d513ade435be9ed2a5ae750920319f41a06f4";
#[derive(Clone, Copy)]
pub enum Prior {
    Rc8,
    Legacy,
}
impl Prior {
    fn release(self) -> &'static str {
        match self {
            Self::Rc8 => env!("FG413_PREV_RELEASE"),
            Self::Legacy => LEGACY,
        }
    }
    fn package_pin<'a>(self, name: &str, current: &'a str) -> Option<&'a str> {
        Some(match (self, name) {
            (_, "pki/client/delivery.addr" | "pki/client/accepted-server.bundle") => return None,
            (_, "fg-release.tsv") => self.release(),
            (Self::Rc8, GUI) => env!("FG413_PREV_GUI"),
            (Self::Rc8, WORKER) => env!("FG413_PREV_WORKER"),
            (Self::Rc8, "fg-release.sig") => env!("FG413_PREV_SIG"),
            (Self::Legacy, GUI) => "6febfb32c0b792f347bf22fd70a0e9fe68f393c03c7565dd193448f6435d1668",
            (Self::Legacy, "fg-release.sig") => "28d0e655afdfd71512826afe0af58aca5477e013ca813b1999dd5ad8d0992c1d",
            _ => current,
        })
    }
}
pub fn import_previous(base: &Path, dest: &Path, route: &[u8], prior: Prior) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let label = dest
        .file_name()
        .and_then(|v| v.to_str())
        .context("Perfil")?;
    ensure!(label.len() == 64 && label.bytes().all(|b| b.is_ascii_hexdigit()));
    if !base.try_exists()? {
        return Ok(());
    }
    plain(base)?;
    let old = base.join(label);
    if !old.try_exists()? {
        return Ok(());
    }
    for name in [
        "",
        "pki",
        "pki/client",
        "integrity",
        "resources",
        "rti02-reference",
        "prepare.lock",
    ] {
        plain(&old.join(name))?;
    }
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(old.join("prepare.lock"))
        .context("Cerrá la versión anterior antes de continuar")?;
    ensure!(
        !old.join("renew.pending").try_exists()?
            && !old.join("pki/client/client.key").try_exists()?,
        "Revisá tu instalación anterior"
    );
    for &(name, pin, _) in FILES {
        let file = old.join(name);
        plain(&file)?;
        let Some(expected) = prior.package_pin(name, pin) else {
            continue;
        };
        ensure!(
            hash(&fs::read(file)?) == expected,
            "Paquete anterior alterado"
        );
    }
    let key = (0..KEY.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&KEY[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    let old_route = limited(&old.join("pki/client/delivery25.signed"))?;
    let (since, address) = parse_for(&old_route, &key, None, prior.release())?;
    let (start, ip) = verify(route, Some(now()?))?;
    ensure!(
        start >= since
            && ip == address
            && limited(&old.join("pki/client/delivery.addr"))? == address.as_bytes()
    );
    let tmp = dest.with_extension(format!("stage-{}-{}", std::process::id(), now()?));
    install(&tmp)?;
    let result = (|| -> Result<()> {
        for name in [
            "client.csr",
            "pki/client/client.crt",
            "pki/client/client.tpm",
            "pki/client/accepted-server.bundle",
        ] {
            let src = old.join(name);
            plain(&src)?;
            ensure!(src.metadata()?.len() <= 1 << 20);
            let bytes = fs::read(src)?;
            if name.ends_with(".bundle") {
                replace(&tmp.join(name), &bytes)?
            } else {
                save(&tmp.join(name), &bytes)?
            }
        }
        identity::installed(&tmp)?;
        let (_, _, spki) = identity::review(&fs::read(tmp.join("client.csr"))?)?;
        let marker = fs::read_to_string(tmp.join("pki/client/client.tpm"))?;
        ensure!(crate::d16_tpm::Device::open(&marker, false)?.spki() == spki);
        activate(&tmp, route)?;
        check(&tmp)?;
        fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(tmp);
    }
    result
}
