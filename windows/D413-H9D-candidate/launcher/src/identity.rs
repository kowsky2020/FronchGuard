use super::save;
use anyhow::{Context, Result, ensure};
#[cfg(not(feature = "d16-tpm"))]
use rcgen::KeyPair;
use rcgen::{CertificateParams, DistinguishedName, DnType, PKCS_ECDSA_P256_SHA256};
use ring::digest::{SHA256, digest};
use std::{fs, path::Path};
use x509_parser::{certification_request::X509CertificationRequest, prelude::*};
#[cfg(not(feature = "d16-tpm"))]
use zeroize::Zeroizing;

#[cfg(feature = "d16-tpm")]
impl rcgen::PublicKeyData for crate::d16_tpm::Device {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}
#[cfg(feature = "d16-tpm")]
impl rcgen::SigningKey for crate::d16_tpm::Device {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.sign_message(msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn hash(data: &[u8]) -> String {
    hex(digest(&SHA256, data).as_ref())
}

#[cfg(not(feature = "network-d16"))]
pub fn request(root: &Path) -> Result<()> {
    let mut id = [0u8; 16];
    use ring::rand::{SecureRandom, SystemRandom};
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| anyhow::anyhow!("Sin entropía"))?;
    request_named(root, &format!("client-{}", hex(&id)))
}

pub fn request_named(root: &Path, name: &str) -> Result<()> {
    request_as(root, name, name)
}
pub fn request_as(root: &Path, name: &str, _alias: &str) -> Result<()> {
    ensure!(name.strip_prefix("client-").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }));
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, name.to_owned());
    #[cfg(feature = "d16-tpm")]
    {
        use crate::d16_tpm::Device;
        crate::d16_tpm::probe()?;
        let marker = root.join("pki/client/client.tpm");
        if !marker.try_exists()? {
            save(&marker, _alias.as_bytes())?;
        }
        super::plain(&marker)?;
        ensure!(fs::read_to_string(&marker)? == _alias);
        let key = match Device::open(_alias, false) {
            Ok(k) => k,
            Err(_) => Device::open(_alias, true)?,
        };
        let csr = params.serialize_request(&key)?.pem()?;
        let (id, _, spki) = review(csr.as_bytes())?;
        ensure!(id == name && spki == key.spki());
        #[cfg(any(feature = "auto-d17", feature = "rotate-lab"))]
        return crate::rotate::publish(&root.join("client.csr"), csr.as_bytes());
        #[cfg(not(any(feature = "auto-d17", feature = "rotate-lab")))]
        save(&root.join("client.csr"), csr.as_bytes())
    }
    #[cfg(not(feature = "d16-tpm"))]
    {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let csr = params.serialize_request(&key)?.pem()?;
        let pem = Zeroizing::new(key.serialize_pem());
        save(&root.join("pki/client/client.key"), pem.as_bytes())?;
        save(&root.join("client.csr"), csr.as_bytes())
    }
}
fn decode(input: &[u8], label: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(input)?.trim();
    ensure!(
        text.starts_with(&format!("-----BEGIN {label}-----")) && text.len() < 16384,
        "PEM inesperado"
    );
    let (tail, p) = parse_x509_pem(input).map_err(|_| anyhow::anyhow!("PEM inválido"))?;
    ensure!(
        p.label == label && tail.iter().all(u8::is_ascii_whitespace),
        "PEM múltiple"
    );
    Ok(p.contents)
}
pub fn review(csr: &[u8]) -> Result<(String, String, Vec<u8>)> {
    let der = decode(csr, "CERTIFICATE REQUEST")?;
    let (tail, r) = X509CertificationRequest::from_der(&der)
        .map_err(|_| anyhow::anyhow!("Solicitud ilegible"))?;
    ensure!(tail.is_empty());
    r.verify_signature()?;
    let info = &r.certification_request_info;
    let id = info
        .subject
        .iter_common_name()
        .next()
        .context("Falta ID")?
        .as_str()?;
    ensure!(
        id.len() == 39
            && id.starts_with("client-")
            && id[7..].bytes().all(|b| b.is_ascii_hexdigit())
    );
    let key = info.subject_pki.raw.to_vec();
    let proof =
        hash(format!("FG-CLIENT-LAB-v1\n{id}\n{}\n{}\n", hash(&der), hash(&key)).as_bytes());
    Ok((id.to_string(), proof, key))
}
pub fn verify(csr: &[u8], ca: &[u8], crt: &[u8]) -> Result<String> {
    let (id, _, key) = review(csr)?;
    ensure!(
        hash(ca) == "703cc29888066b0e7df129fed71e194851bfc60f0d5c8fa1fdeca45a302a0029",
        "CA incorrecta"
    );
    #[cfg(feature = "lan-d19")]
    let ca = include_bytes!(env!("FG19_CA")).as_slice();
    let der = decode(crt, "CERTIFICATE")?;
    let issuer = decode(ca, "CERTIFICATE")?;
    let (_, ca) = parse_x509_certificate(&issuer).map_err(|_| anyhow::anyhow!("CA inválida"))?;
    let (tail, c) =
        parse_x509_certificate(&der).map_err(|_| anyhow::anyhow!("Certificado inválido"))?;
    ensure!(
        tail.is_empty()
            && c.issuer() == ca.subject()
            && c.validity().is_valid()
            && ca.validity().is_valid(),
        "Emisor o vigencia incorrectos"
    );
    c.verify_signature(Some(ca.public_key()))?;
    ensure!(
        c.public_key().raw == key && c.subject().to_string() == format!("CN={id}"),
        "Identidad ajena"
    );
    ensure!(
        c.basic_constraints()?.is_some_and(|v| !v.value.ca)
            && c.key_usage()?.is_some_and(|v| v.value.flags == 1)
            && c.extended_key_usage()?.is_some_and(|v| v.value.client_auth
                && !v.value.any
                && !v.value.server_auth
                && v.value.other.is_empty()
                && !v.value.code_signing
                && !v.value.email_protection
                && !v.value.time_stamping
                && !v.value.ocsp_signing),
        "Uso incorrecto"
    );
    let san = c.subject_alternative_name()?.context("Falta SAN")?;
    ensure!(
        san.value.general_names
            == [GeneralName::URI(&format!(
                "urn:fronchguard:installation:{id}"
            ))]
    );
    Ok(c.validity().not_after.to_string())
}
pub fn installed(root: &Path) -> Result<String> {
    verify(
        &fs::read(root.join("client.csr"))?,
        &fs::read(root.join("client-ca.crt"))?,
        &fs::read(root.join("pki/client/client.crt"))?,
    )
}
