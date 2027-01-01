use super::*;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::io::{self, Cursor, ErrorKind};

const NOW: u64 = 1_798_590_439;
const OLD: &[u8] = b"LAB RC8 launcher - not executable";
const NEW: &[u8] = b"LAB new launcher - not executable";
const SETUP: &[u8] = b"LAB new installer - not executable";

fn hex(hash: Sha256) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn state() -> InstalledState {
    InstalledState { sequence: 8, launcher_sha256: sha256(OLD) }
}

fn key() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn public(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().unwrap()
}

fn manifest() -> String {
    format!(
        "FG-UPDATE-412\nchannel=lab\nsequence=9\nissued={}\nexpires={}\nfrom_launcher_sha256={}\ntarget_release_sha256={}\nlauncher_size={}\nlauncher_sha256={}\ninstaller_size={}\ninstaller_sha256={}\n",
        NOW - 10,
        NOW + 100,
        hex(sha256(OLD)),
        hex(sha256(b"LAB selector manifest")),
        NEW.len(),
        hex(sha256(NEW)),
        SETUP.len(),
        hex(sha256(SETUP)),
    )
}

fn signed(k: &Ed25519KeyPair, text: &str, channel: Channel, cur: InstalledState, now: u64) -> Result<VerifiedUpdate> {
    verify_update(text.as_bytes(), k.sign(text.as_bytes()).as_ref(), &public(k), channel, cur, now)
}

#[test]
fn accepted_candidate_binds_both_artifacts() {
    let k = key();
    let m = manifest();
    let u = signed(&k, &m, Channel::Lab, state(), NOW).unwrap();
    assert_eq!(u.sequence(), 9);
    assert_eq!(u.manifest_sha256(), sha256(m.as_bytes()));
    assert_eq!(u.target_release_sha256(), sha256(b"LAB selector manifest"));
    assert_eq!(u.installer_sha256(), sha256(SETUP));
    assert_eq!(u.launcher_sha256(), sha256(NEW));
    u.verify_installer(SETUP, state(), NOW).unwrap();
    u.verify_launcher(NEW, state(), NOW).unwrap();
}

#[test]
fn refuses_wrong_signer_and_tampering() {
    let k = key();
    let wrong = key();
    let text = manifest();
    let mut bytes = text.as_bytes().to_vec();
    let signature = k.sign(&bytes);
    let s = signature.as_ref();
    assert_eq!(verify_update(&bytes, s, &public(&wrong), Channel::Lab, state(), NOW), Err(Error::Signature));
    bytes[0] ^= 1;
    assert_eq!(verify_update(&bytes, s, &public(&k), Channel::Lab, state(), NOW), Err(Error::Signature));
    assert_eq!(verify_update(text.as_bytes(), &s[..63], &public(&k), Channel::Lab, state(), NOW), Err(Error::Signature));
    let mut altered = s.to_vec();
    altered[20] ^= 1;
    assert_eq!(verify_update(text.as_bytes(), &altered, &public(&k), Channel::Lab, state(), NOW), Err(Error::Signature));
}

#[test]
fn channel_is_pinned_even_with_valid_signature() {
    let k = key();
    let m = manifest();
    assert_eq!(signed(&k, &m, Channel::Stable, state(), NOW), Err(Error::Channel));
    let stable = m.replace("channel=lab", "channel=stable");
    assert!(signed(&k, &stable, Channel::Stable, state(), NOW).is_ok());
    assert_eq!(signed(&k, &stable, Channel::Lab, state(), NOW), Err(Error::Channel));
}

#[test]
fn rejects_old_same_and_wrong_source() {
    let k = key();
    let m = manifest();
    for seq in [0, 7, 8] {
        let bad = m.replace("sequence=9", &format!("sequence={seq}"));
        assert_eq!(signed(&k, &bad, Channel::Lab, state(), NOW), Err(Error::Sequence));
    }
    let updated = InstalledState { sequence: 9, launcher_sha256: sha256(NEW) };
    assert_eq!(signed(&k, &m, Channel::Lab, updated, NOW), Err(Error::Sequence));
    let wrong = InstalledState { sequence: 8, launcher_sha256: sha256(b"another launcher") };
    assert_eq!(signed(&k, &m, Channel::Lab, wrong, NOW), Err(Error::SourceMismatch));
    let no_change = m.replace(&format!("launcher_sha256={}", hex(sha256(NEW))), &format!("launcher_sha256={}", hex(sha256(OLD))));
    assert_eq!(signed(&k, &no_change, Channel::Lab, state(), NOW), Err(Error::NoChange));
}

#[test]
fn rejects_expired_future_and_overlong_validity() {
    let k = key();
    let m = manifest();
    assert!(signed(&k, &m, Channel::Lab, state(), NOW - 10).is_ok());
    assert!(signed(&k, &m, Channel::Lab, state(), NOW + 99).is_ok());
    for t in [NOW - 11, NOW + 100, NOW + 200] {
        assert_eq!(signed(&k, &m, Channel::Lab, state(), t), Err(Error::Time));
    }
    let long = m.replace(&format!("expires={}", NOW + 100), &format!("expires={}", NOW + MAX_VALIDITY_SECONDS + 1));
    assert_eq!(signed(&k, &long, Channel::Lab, state(), NOW), Err(Error::Time));
    let backwards = m.replace(&format!("expires={}", NOW + 100), &format!("expires={}", NOW - 11));
    assert_eq!(signed(&k, &backwards, Channel::Lab, state(), NOW), Err(Error::Time));
}

#[test]
fn signed_noncanonical_manifests_are_rejected() {
    let k = key();
    let m = manifest();
    let cases = [
        m.replace("sequence=9", "sequence=09"),
        m.replace("sequence=9", "sequence=+9"),
        m.replace("sequence=9", "sequence=18446744073709551616"),
        m.replace("sequence=9", "sequence=9\nsequence=10"),
        m.replace("channel=lab\nsequence=9", "sequence=9\nchannel=lab"),
        m.replace("\n", "\r\n"),
        m.trim_end_matches('\n').to_owned(),
        format!("{m}\n"),
        format!("{m}url=https://invalid.example/setup.exe\n"),
        m.replace(&format!("installer_sha256={}", hex(sha256(SETUP))), &format!("installer_sha256={}", hex(sha256(SETUP)).to_uppercase())),
        m.replace("FG-UPDATE-412", "FG-UPDATE-412\0"),
        m.replace("FG-UPDATE-412", "FG-UPDATE-413"),
    ];
    for bad in cases {
        assert_eq!(signed(&k, &bad, Channel::Lab, state(), NOW), Err(Error::Format), "{bad:?}");
    }
    assert_eq!(signed(&k, &"x".repeat(MAX_MANIFEST_BYTES + 1), Channel::Lab, state(), NOW), Err(Error::ManifestLength));
}

#[test]
fn declared_sizes_are_bounded() {
    let k = key();
    let m = manifest();
    for size in [0, MAX_INSTALLER_BYTES + 1] {
        let bad = m.replace(&format!("installer_size={}", SETUP.len()), &format!("installer_size={size}"));
        assert_eq!(signed(&k, &bad, Channel::Lab, state(), NOW), Err(Error::ArtifactLength));
    }
    for size in [0, MAX_LAUNCHER_BYTES + 1] {
        let bad = m.replace(&format!("launcher_size={}", NEW.len()), &format!("launcher_size={size}"));
        assert_eq!(signed(&k, &bad, Channel::Lab, state(), NOW), Err(Error::ArtifactLength));
    }
}

#[test]
fn rejects_modified_truncated_and_extended_files() {
    let k = key();
    let u = signed(&k, &manifest(), Channel::Lab, state(), NOW).unwrap();
    let mut broken = SETUP.to_vec();
    broken[0] ^= 1;
    assert_eq!(u.verify_installer(broken.as_slice(), state(), NOW), Err(Error::ArtifactHash));
    assert_eq!(u.verify_installer(&SETUP[..SETUP.len() - 1], state(), NOW), Err(Error::ArtifactLength));
    let mut extra = SETUP.to_vec();
    extra.push(0);
    assert_eq!(u.verify_installer(extra.as_slice(), state(), NOW), Err(Error::ArtifactLength));
    let mut launcher = NEW.to_vec();
    launcher[0] ^= 1;
    assert_eq!(u.verify_launcher(launcher.as_slice(), state(), NOW), Err(Error::ArtifactHash));
}

#[test]
fn interrupted_read_does_not_verify() {
    struct Failing {
        first: bool,
    }
    impl Read for Failing {
        fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
            if self.first {
                self.first = false;
                dest[0] = SETUP[0];
                Ok(1)
            } else {
                Err(io::Error::new(ErrorKind::UnexpectedEof, "simulated interruption"))
            }
        }
    }
    let k = key();
    let u = signed(&k, &manifest(), Channel::Lab, state(), NOW).unwrap();
    assert_eq!(u.verify_installer(Failing { first: true }, state(), NOW), Err(Error::Io));
    assert!(u.verify_installer(Cursor::new(SETUP), state(), NOW).is_ok());
    assert_eq!(state().sequence, 8);
}

#[test]
fn policy_rechecked_at_staging_and_commit() {
    let k = key();
    let u = signed(&k, &manifest(), Channel::Lab, state(), NOW).unwrap();
    assert_eq!(u.verify_installer(SETUP, state(), NOW + 100), Err(Error::Time));
    let changed = InstalledState { sequence: 9, launcher_sha256: sha256(NEW) };
    assert_eq!(u.verify_launcher(NEW, changed, NOW), Err(Error::Sequence));
    assert_eq!(state().sequence, 8);
}

#[test]
fn node_generated_fixture_verifies_without_private_key() {
    let raw_public: &[u8; 32] = include_bytes!("../fixtures/lab-public.bin");
    let raw_manifest = include_bytes!("../fixtures/update412.txt");
    let raw_sig = include_bytes!("../fixtures/update412.sig");
    let old = include_bytes!("../fixtures/old-launcher.bin");
    let new = include_bytes!("../fixtures/new-launcher.bin");
    let setup = include_bytes!("../fixtures/new-setup.bin");
    let current = InstalledState { sequence: 8, launcher_sha256: sha256(old) };
    let u = verify_update(raw_manifest, raw_sig, raw_public, Channel::Lab, current, NOW).unwrap();
    u.verify_installer(setup.as_slice(), current, NOW).unwrap();
    u.verify_launcher(new.as_slice(), current, NOW).unwrap();
    assert_eq!(verify_update(raw_manifest, raw_sig, raw_public, Channel::Stable, current, NOW), Err(Error::Channel));
}

#[test]
fn large_artifact_streamed_in_multiple_chunks() {
    let k = key();
    let data = vec![0x5a; 200_000];
    let text = manifest()
        .replace(&format!("installer_size={}", SETUP.len()), &format!("installer_size={}", data.len()))
        .replace(&format!("installer_sha256={}", hex(sha256(SETUP))), &format!("installer_sha256={}", hex(sha256(&data))));
    let u = signed(&k, &text, Channel::Lab, state(), NOW).unwrap();
    u.verify_installer(Cursor::new(&data), state(), NOW).unwrap();
    assert_eq!(u.verify_installer(&data[..data.len()-1], state(), NOW), Err(Error::ArtifactLength));
}
