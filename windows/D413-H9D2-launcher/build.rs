use std::{env, fs, path::PathBuf};

fn sha(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

const RC8: &str = "efdcc180e47debff8bc9cc28042cc0374f35383ac7cf98d0127b9d53d58feb7e";
const D413: &str = "36788ad2682bde2b433d1f99ba3dbaadd9577188b69c39061a4a8c238d8bf7ef";
const D413_GUI: &str = "49a7f71596dffd7aa112466b53f180c2a04b830e9e947bfed27341c5e5e4f32f";
const D413_SIG: &str = "77a3c3a6dc549b60d44b2369b5c87d16f5af4ca0a22adfc94bba158b21a10ed3";
const WORKER_RC8: &str = "98eab95e5a615c1fe42b221ea6773dee6b08bdb5fc2a203c35447cd5bd15ad85";

fn public_release_key() -> Vec<u8> {
    let key = "74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c";
    (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&key[i..i+2], 16).unwrap())
        .collect()
}

// Previous pins come only from the exact, independently signed RC8 package.
fn pin_previous_rc8() {
    let folder = PathBuf::from("../D409-stage-rc8-final")
        .canonicalize().expect("Falta el paquete firmado RC8");
    let read = |name: &str| {
        let p = folder.join(name);
        println!("cargo:rerun-if-changed={}", p.display());
        assert!(p.symlink_metadata().unwrap().is_file());
        fs::read(p).unwrap()
    };
    let manifest = read("fg-release.tsv");
    let signature = read("fg-release.sig");
    assert_eq!(sha(&manifest), RC8);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_release_key())
        .verify(&manifest, &signature).expect("Firma RC8 inválida");
    let mut expected = String::from("FG-CLIENT-RELEASE-1\tLAB10-B\n");
    for (role, name) in [
        ("GUI", "FronchGuardGuiRecoveryLab.exe"),
        ("WORKER", "FronchGuardLauncherWorker.exe"),
    ] {
        let data = read(name);
        let pin = sha(&data);
        if role == "WORKER" {
            assert_eq!(pin, WORKER_RC8);
            assert_eq!(data.len(), 2288640);
        }
        expected += &format!("{name}\t{}\t{pin}\n", data.len());
        println!("cargo:rustc-env=FG413_PREV_{role}={pin}");
    }
    assert_eq!(manifest, expected.as_bytes());
    println!("cargo:rustc-env=FG413_PREV_RELEASE={RC8}");
    println!("cargo:rustc-env=FG413_PREV_SIG={}", sha(&signature));
}

fn pin_release(public_ip: Option<std::net::Ipv4Addr>, central: bool) {
    // Extend only after the operator reviews the new signed selector and its endpoint.
    const APPROVED: &[(&str, &str)] = &[];
    let directory = if central {
        "../D413-E2-signed"
    } else if public_ip.is_some() {
        "../D24-release"
    } else {
        "../D16-RC5"
    };
    let folder = PathBuf::from(directory)
        .canonicalize()
        .expect("Falta el paquete firmado");
    let read = |name: &str| {
        let p = folder.join(name);
        println!("cargo:rerun-if-changed={}", p.display());
        assert!(p.symlink_metadata().unwrap().is_file());
        fs::read(p).unwrap()
    };
    let manifest = read("fg-release.tsv");
    let signature = read("fg-release.sig");
    let id = sha(&manifest);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_release_key())
        .verify(&manifest, &signature)
        .expect("Firma inválida");
    let mut expected = String::from("FG-CLIENT-RELEASE-1\tLAB10-B\n");
    for (role, name) in [
        ("GUI", "FronchGuardGuiRecoveryLab.exe"),
        ("WORKER", "FronchGuardLauncherWorker.exe"),
    ] {
        let data = read(name);
        let hash = sha(&data);
        if central {
            let (pin, size) = if role == "GUI" {
                (D413_GUI, 6034432)
            } else {
                (WORKER_RC8, 2288640)
            };
            assert_eq!(hash, pin);
            assert_eq!(data.len(), size);
        }
        expected += &format!("{name}\t{}\t{hash}\n", data.len());
        if let Some(ip) = public_ip {
            if role == "GUI" {
                let command = format!("connect {ip}:27018");
                assert!(
                    data.windows(command.len()).any(|s| s == command.as_bytes()),
                    "Selector para otro destino"
                );
            }
        }
        println!("cargo:rustc-env=FG24_{role}={hash}");
    }
    assert_eq!(manifest, expected.as_bytes());
    if central {
        assert_eq!(id, D413);
        assert_eq!(sha(&signature), D413_SIG);
        pin_previous_rc8();
        println!("cargo:rerun-if-changed=assets/fg1.ico");
        println!("cargo:rerun-if-changed=Cargo.toml");
        println!("cargo:rerun-if-env-changed=FG409_RC");
        let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        let script = out.join("vector.rc");
        let resource = out.join("vector.res");
        fs::write(&script, "1 ICON \"assets/fg1.ico\"\r\n").unwrap();
        let rc = env::var_os("FG409_RC").unwrap_or_else(|| "rc.exe".into());
        assert!(std::process::Command::new(rc)
            .args(["/nologo", "/fo"]).arg(&resource).arg(&script)
            .status().expect("Windows SDK rc.exe required").success());
        println!("cargo:rustc-link-arg-bin=fg413-e3={}", resource.display());
    } else if let Some(ip) = public_ip {
        assert!(
            APPROVED.contains(&(ip.to_string().as_str(), id.as_str())),
            "Versión pública pendiente de revisión"
        );
    } else {
        assert_eq!(
            id,
            "a25c56ca4d6b839c3a50fcdca118b855719e7e7d0c757b11f53beac9bcd4cdc6"
        );
    }
    println!("cargo:rustc-env=FG24_FOLDER={}", folder.display());
    println!("cargo:rustc-env=FG24_RELEASE={id}");
    println!("cargo:rustc-env=FG24_SIG={}", sha(&signature));
}
fn main() {
    let central = env::var_os("CARGO_FEATURE_CENTRAL_D25").is_some();
    if central {
        for feature in ["LAN_D19", "ROTATE_LAB", "COMPAT23"] {
            assert!(env::var_os(format!("CARGO_FEATURE_{feature}")).is_none());
        }
        println!("cargo:rustc-env=FG_D17_HOST=play.fronchguard.net.ar");
    }
    println!("cargo:rerun-if-env-changed=FG_D17_HOST");
    println!("cargo:rerun-if-env-changed=FG_D17_IP");
    println!("cargo:rerun-if-env-changed=FG_D17_DELIVERY_SHA256");
    let delivery = if !central && env::var_os("CARGO_FEATURE_HTTPS_D17").is_some() {
        let host = env::var("FG_D17_HOST").expect("FG_D17_HOST");
        assert!(
            host.len() <= 253
                && host.contains('.')
                && host.split('.').all(|s| !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        );
        if host.ends_with(".invalid") {
            None
        } else {
            let ip = env::var("FG_D17_IP")
                .unwrap()
                .parse::<std::net::Ipv4Addr>()
                .unwrap();
            assert!(
                !ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_documentation()
                    && !ip.is_link_local()
                    && !ip.is_unspecified()
            );
            let hash = env::var("FG_D17_DELIVERY_SHA256").unwrap();
            assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
            Some((ip, hash))
        }
    } else {
        None
    };
    // Bind the release review to the native API and exact delivery payload.
    let profile = match &delivery {
        Some((ip, pin))
            if env::var_os("CARGO_FEATURE_OPEN_D21").is_some()
                && env::var_os("CARGO_FEATURE_LAN_D19").is_none()
                && env::var_os("CARGO_FEATURE_ROTATE_LAB").is_none() =>
        {
            format!(
                "PUBLIC|{}|{ip}|{}",
                env::var("FG_D17_HOST").unwrap(),
                pin.to_lowercase()
            )
        }
        _ if central => format!("CANDIDATE409|play.fronchguard.net.ar|{D413}"),
        _ => "LAB".to_owned(),
    };
    println!("cargo:rustc-env=FG_PROFILE22=FG-BUILD-22|{profile}|END");
    println!("cargo:rustc-env=FG_PUBLIC22={}", profile != "LAB");
    if env::var_os("CARGO_FEATURE_D16_TPM").is_some() {
        pin_release(delivery.as_ref().map(|(ip, _)| *ip), central);
    }
    let inputs = PathBuf::from(
        env::var_os("FG_D9_PAYLOAD").expect("Indicar FG_D9_PAYLOAD con el contenido publico de D8"),
    )
    .canonicalize()
    .unwrap();
    println!("cargo:rerun-if-env-changed=FG_D9_PAYLOAD");
    let mut source = String::from("const FILES:&[(&str,&str,&[u8])]=&[");
    for (file, hash) in [
        (
            "fg-release.sig",
            "d944b5909ebf288ee871b7d7cff4f0b94006d310d55440951aae23cc6f3d3805",
        ),
        (
            "fg-release.tsv",
            "369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849",
        ),
        (
            "FronchGuardGuiRecoveryLab.exe",
            "b481be412f0dfc4d21353c19859f02a8d5d8f356bf3ebcf063995c9cc2fa44c1",
        ),
        (
            "FronchGuardLauncherWorker.exe",
            "d72326fbe8dffab8847d517f05cec40830c081838b6994712dc29a1482fbde44",
        ),
        (
            "client-ca.crt",
            "703cc29888066b0e7df129fed71e194851bfc60f0d5c8fa1fdeca45a302a0029",
        ),
        (
            "pki/client/server-ca.crt",
            "6783f912df66ec7d56294711af748e4b69885a861201c085b61233ea2f0182fa",
        ),
        (
            "pki/client/transport-ca.crt",
            "a039b8894a6971a4fdee521013182cb7066aaa91f8f5edcaca2d0c817280804a",
        ),
        (
            "pki/client/updates.pub",
            "97034a171fa0b79c6bc7a4091cc1e63e0a4cc871e2d2f55c6f446adb39c60aee",
        ),
        (
            "pki/client/delivery.addr",
            "d4c3114c3c7814070d9508ecafa9a87044b3650b29e69f96a9cefadedb9aadaf",
        ),
        (
            "pki/client/accepted-server.bundle",
            "02166ce6791460adf9ea19af7001ab1849072145e6380839eefb220f4b539cf9",
        ),
        (
            "rti02-reference/candidate-steam-verified.json",
            "14491c1b61172824108f54481e09277ba3bae766b70d504fe2f23f8d3251cef2",
        ),
        (
            "rti02-reference/candidate-steam-verified.sig",
            "fb8d1f6f4c189f110865990037100e0c3d99311f6f1bfbe5c47905df4ae88ed4",
        ),
        (
            "rti02-reference/rti-reference.pub",
            "a6f0aa1b8b4f9edf0b8eb6321e0604031d18751dd5ec5dfa2fbe7fe981bc77d7",
        ),
        (
            "resources/steam.resources.observed.tsv",
            "91686b262f27d21d86e857555e1f206e295c7091786628b24037a434d791c1e9",
        ),
        (
            "integrity/steam.reference.sig",
            "4aa1c199dc58285798615323074e2731958a3e82106b636852fa47ece9e869e1",
        ),
        (
            "integrity/steam.reference.tsv",
            "4baa71fcc9f1d6a52f41531cb39acb966af8db018cd8e1ca5d0b317dc38ff436",
        ),
        (
            "resources/goldclient.resources.observed.tsv",
            "30ba19b2b4013f81e7469615028ba0c4fbad4f3f65935fe25c2c7630a7c78236",
        ),
        (
            "integrity/goldclient.reference.sig",
            "0a23bfeeee84fdb6136dbb8551907b08175d62aa43b8b00dec7ac8e0a90d667f",
        ),
        (
            "integrity/goldclient.reference.tsv",
            "71f3bf703ccc5a9a2d46947d61c3984715afc82510e7a4943d969dac2a6181f5",
        ),
    ] {
        if central && file == "pki/client/delivery.addr" {
            source += &format!("({file:?},{:?},b\"pending\"),", sha(b"pending"));
            continue;
        }
        if central && !file.contains('/') && file != "client-ca.crt" {
            let path = PathBuf::from("../D413-E2-signed")
                .join(file)
                .canonicalize()
                .unwrap();
            let pin = sha(&fs::read(&path).unwrap());
            source += &format!("({file:?},{pin:?},include_bytes!({path:?})),");
            continue;
        }
        let path = inputs.join(file);
        let hash = if file == "pki/client/delivery.addr" && delivery.is_some() {
            let (ip, pin) = delivery.as_ref().unwrap();
            assert_eq!(
                fs::read_to_string(&path).unwrap().trim(),
                format!("{ip}:27032")
            );
            assert_eq!(sha(&fs::read(&path).unwrap()), pin.to_lowercase());
            pin.as_str()
        } else {
            hash
        };
        println!("cargo:rerun-if-changed={}", path.display());
        source += &format!("({file:?},{hash:?},include_bytes!({path:?})),");
    }
    source += "];";
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("payload.rs"),
        source,
    )
    .unwrap();
}
