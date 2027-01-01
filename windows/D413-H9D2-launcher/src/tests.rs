use super::*;
#[test]
#[ignore = "requires a public signed release directory"]
fn d12_update() {
    let p = std::env::temp_dir().join(format!(
        "fg-d12-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    install(&p).unwrap();
    let fetch = |name: &str| -> Result<Vec<u8>> {
        if name == "version" {
            return Ok(RELEASE.as_bytes().to_vec());
        }
        Ok(fs::read(
            Path::new(if cfg!(feature = "d16-tpm") {
                option_env!("FG24_FOLDER").unwrap()
            } else {
                "../D12-RC4"
            })
            .join(name),
        )?)
    };
    assert!(select_release(&p, |n| if n == GUI { Ok(vec![0]) } else { fetch(n) }).is_err());
    let (dest, recovered) = select_release(&p, |n| {
        if n == WORKER {
            anyhow::bail!("interrupted")
        } else {
            fetch(n)
        }
    })
    .unwrap();
    assert!(recovered);
    assert_eq!(
        dest.file_name().unwrap().to_str().unwrap(),
        format!("release-{RELEASE}")
    );
    assert_eq!(select_release(&p, fetch).unwrap(), (dest.clone(), false));
    assert!(
        select_release(&p, |_| Ok(if cfg!(feature = "central-d25") {
            b"369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849".to_vec()
        } else {
            hash(&fs::read(p.join("fg-release.tsv"))?).into_bytes()
        }))
        .is_err()
    );
    fs::write(dest.join("fg-release.sig"), [0; 64]).unwrap();
    assert!(select_release(&p, fetch).is_err());
    check(&p).unwrap();
    assert!(!dest.join("pki").exists());
}
#[test]
fn package() {
    let p = std::env::temp_dir().join(format!(
        "fg-d9-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert_eq!(FILES.len(), 19);
    assert!(
        !FILES
            .iter()
            .any(|(n, _, _)| n.ends_with(".key") || n.ends_with("/client.crt"))
    );
    install(&p).unwrap();
    assert!(!p.join("pki/client/client.key").exists());
    assert!(install(&p).is_err());
    let fetch = |name: &str| -> Result<Vec<u8>> {
        if name == "version" {
            return Ok(hash(&fs::read(p.join("fg-release.tsv"))?).into_bytes());
        }
        Ok(fs::read(p.join(name))?)
    };
    assert!(stage(&p, |_| Ok(vec![0; 64])).is_err());
    assert!(select_release(&p, |_| Ok(vec![0; 64])).is_err());
    assert!(select_release(&p, |_| anyhow::bail!("offline")).is_err());
    assert!(
        stage(&p, |name| if name == GUI {
            Ok(vec![0])
        } else {
            fetch(name)
        })
        .is_err()
    );
    let start = stage(&p, fetch).unwrap();
    assert_eq!(start, stage(&p, fetch).unwrap());
    fs::write(start.join("fg-release.sig"), [0; 64]).unwrap();
    assert!(stage(&p, fetch).is_err());
    assert!(select_release(&p, fetch).is_err());
    check(&p).unwrap();
    fs::write(p.join("pki/client/delivery.addr"), b"invalid").unwrap();
    assert!(check(&p).is_err());
    assert!(select_release(&p, fetch).is_err());
}
#[test]
fn invitations() {
    let code = format!("fg-beta.example.invalid:{}", "a".repeat(64));
    assert_eq!(network::invite(&code).is_ok(), !PUBLIC);
    assert_eq!(
        network::invite(&code.replace(":", ":d11-")).is_ok(),
        !PUBLIC
    );
    assert_eq!(network::invite(&code.replace(":", ":d15-")).is_ok(), PUBLIC);
    assert!(network::invite(&code.replace(":", ":d15-d11-")).is_err());
    assert!(network::invite(&code.replace(":", ":d15-").replace("fg-beta", "other")).is_err());
    assert!(network::invite(&code.replace(":", ":d11-d11-")).is_err());
    for s in [
        code.replace("fg-beta", "https://fg-beta"),
        code.replace(".ts.net", ".ts.net.example"),
        code.replace("tail6f1098", "test\r\nHost"),
        code.replace("tail6f1098", "another"),
        format!("{code}x"),
    ] {
        assert!(network::invite(&s).is_err());
    }
}
#[cfg(feature = "public-d15")]
#[test]
fn public_package() {
    let p = std::env::temp_dir().join(format!(
        "fg-public-stage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    install(&p).unwrap();
    let fetch = |name: &str| {
        if name == "version" {
            Ok(RELEASE.as_bytes().to_vec())
        } else {
            network::get(name)
        }
    };
    let (dest, recovered) = select_release(&p, fetch).unwrap();
    assert!(!recovered);
    assert_eq!(
        hash(&fs::read(dest.join("fg-release.tsv")).unwrap()),
        RELEASE
    );
    assert_eq!(hash(&network::get("fg-release.tsv").unwrap()), RELEASE);
    assert_eq!(
        hash(&network::get(GUI).unwrap()),
        option_env!("FG24_GUI")
            .unwrap_or("0f8db06b56463aeeadbf4324de0b25a8775107807ee2a985cc5491a3e5b7f064")
    );
    assert!(network::get("../client.key").is_err());
}

#[cfg(all(feature = "public-d15", not(feature = "d16-tpm")))]
#[test]
#[ignore = "requires D15 public service"]
fn public_online() {
    network::route().unwrap();
    let code = format!("fg-beta.example.invalid:d15-{}", "0".repeat(64));
    let csr = fs::read("../D8-public/1.csr").unwrap();
    let error = network::enroll(&code, &csr).unwrap_err();
    assert!(error.to_string().contains("rechazada"), "{error}");
}
#[test]
fn public_identity() {
    let p = Path::new("../D8-public");
    let mut csr = fs::read(p.join("1.csr")).unwrap();
    let cert = fs::read(p.join("1.crt")).unwrap();
    let ca = fs::read(p.join("client-ca.crt")).unwrap();
    assert_eq!(
        identity::review(&csr).unwrap().1,
        "b6eade0d0ffbd89a0b0eb94bc1b484acefd3efcad5db7f23fb54e69a2f9eb32a"
    );
    #[cfg(not(feature = "lan-d19"))]
    identity::verify(&csr, &ca, &cert).unwrap();
    #[cfg(feature = "lan-d19")]
    assert!(
        identity::verify(&csr, &ca, &cert).is_err(),
        "la CA de ensayo debe rechazar la identidad D8"
    );
    assert!(identity::verify(&csr, &ca, &fs::read(p.join("0.crt")).unwrap()).is_err());
    assert!(identity::verify(&csr, &ca, &cert.repeat(2)).is_err());
    assert!(identity::verify(&csr, &cert, &cert).is_err());
    csr[85] ^= 1;
    assert!(identity::review(&csr).is_err());
}

#[cfg(feature = "d16-tpm")]
#[test]
#[ignore = "D408 existing TPM identity"]
fn d408_existing_tpm() -> Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};

    let base = std::path::PathBuf::from(
        std::env::var("LOCALAPPDATA")?
    ).join("FronchGuard").join("Central");

    let label = fs::read_to_string(base.join("active"))?;

    ensure!(
        label.len() == 64 &&
        label.bytes().all(|b|
            b.is_ascii_hexdigit() &&
            !b.is_ascii_uppercase()
        )
    );

    let p = base.join(label);

    let csr = p.join("client.csr");
    let ca = p.join("client-ca.crt");
    let crt = p.join("pki/client/client.crt");
    let marker = p.join("pki/client/client.tpm");

    for file in [&csr, &ca, &crt, &marker] {
        plain(file)?;
    }

    ensure!(
        !p.join("pki/client/client.key").try_exists()?
    );

    let body = fs::read(&csr)?;

    identity::verify(
        &body,
        &fs::read(&ca)?,
        &fs::read(&crt)?
    )?;

    println!("CERTIFICATE VALID");

    let (_, _, spki) = identity::review(&body)?;

    let key = crate::d16_tpm::Device::open(
        &fs::read_to_string(&marker)?,
        false
    )?;

    println!("TPM EXISTING KEY OPEN");

    ensure!(key.spki() == spki);

    println!("TPM SPKI MATCH");

    let mut challenge = [0u8; 32];

    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| anyhow::anyhow!("Entropy error"))?;

    let sig = key.sign_message(&challenge)?;

    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        key.point
    )
    .verify(&challenge, &sig)
    .map_err(|_| anyhow::anyhow!("Signature invalid"))?;

    println!("TPM CHALLENGE VALID");
    println!("D408 IDENTITY PROOF OK");

    Ok(())
}

#[cfg(feature = "central-d25")]
#[test]
#[ignore = "D408 existing profile compatibility"]
fn d408_existing_profile() -> Result<()> {
    let base = PathBuf::from(
        std::env::var("LOCALAPPDATA")?
    ).join("FronchGuard").join("Central");

    plain(&base)?;
    plain(&base.join("active"))?;

    let p = active(&base)?;

    ensure!(!p.join("renew.pending").try_exists()?);

    println!("PROFILE FOUND");

    check(&p)?;

    println!("PACKAGE INTEGRITY OK");

    let until = identity::installed(&p)?;

    println!("IDENTITY VALID UNTIL {until}");

    route25::stored(&p)?;

    println!("SIGNED ROUTE OK");
    println!("D408 PROFILE COMPATIBILITY OK");

    Ok(())
}
#[cfg(feature="central-d25")]
#[test]
#[ignore="Manual: RC8 TPM with signed D413 route; private temporary staging only"]
fn d413_migration() -> Result<()> {
    let path=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../D413-E2-signed/route25.bin");
    let route=fs::read(path)?;
    let base=PathBuf::from(std::env::var("LOCALAPPDATA")?).join("FronchGuard/Central-RC8");
    plain(&base)?;
    plain(&base.join("active"))?;
    let old=active(&base)?;
    let old_active=fs::read(base.join("active"))?;
    let old_proof=fs::read(old.join("pki/client/delivery25.signed"))?;
    let tmp=std::env::temp_dir().join(format!("fg-d413-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
    private_dir(&tmp)?;
    let p=tmp.join(old.file_name().unwrap());
    let result=(|| -> Result<()> {
        let mut bad=route.clone();bad[3]^=1;
        ensure!(route25::import_previous(&base,&p,&bad,route25::Prior::Rc8).is_err() && !p.try_exists()?);
        route25::import_previous(&base,&p,&route,route25::Prior::Rc8)?;
        check(&p)?;
        ensure!(identity::installed(&old)?==identity::installed(&p)?);
        for name in ["client.csr", "pki/client/client.crt", "pki/client/client.tpm", "pki/client/accepted-server.bundle"] {
            ensure!(fs::read(old.join(name))? == fs::read(p.join(name))?);
        }
        ensure!(!p.join("receipt16").try_exists()? && !p.join("pki/client/client.key").try_exists()?);
        ensure!(route25::activate(&p,&fs::read(old.join("pki/client/delivery25.signed"))?).is_err());
        ensure!(select_release(&p,|_|Ok(env!("FG413_PREV_RELEASE").as_bytes().to_vec())).is_err());
        let (dest,recovered)=select_release(&p,|name|if name=="version"{Ok(RELEASE.as_bytes().to_vec())}else{network::get(name)})?;
        ensure!(!recovered && hash(&fs::read(dest.join(GUI))?)==env!("FG24_GUI"));
        ensure!(fs::read(base.join("active"))? == old_active);
        ensure!(fs::read(old.join("pki/client/delivery25.signed"))? == old_proof);
        ensure!(hash(&fs::read(old.join("fg-release.tsv"))?) == env!("FG413_PREV_RELEASE"));
        ensure!(hash(&fs::read(old.join(GUI))?) == env!("FG413_PREV_GUI"));
        println!("D413 RC8 TPM, stage, package, prior release rejection OK");
        Ok(())
    })();
    fs::remove_dir_all(&tmp)?;
    result
}

