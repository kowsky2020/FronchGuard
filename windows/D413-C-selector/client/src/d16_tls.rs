use crate::{d16_tpm::Device, universal_trust as u};
use rustls::{
    ClientConfig, Error, SignatureAlgorithm, SignatureScheme,
    client::Resumption,
    pki_types::SubjectPublicKeyInfoDer,
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
};
use std::sync::Arc;

#[derive(Clone)]
struct Hardware(Arc<Device>);
impl std::fmt::Debug for Hardware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Platform P256")
    }
}
impl SigningKey for Hardware {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme()) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.0.spki().into())
    }
}
impl Signer for Hardware {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .sign_message(msg)
            .map_err(|e| Error::General(e.to_string()))
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}
pub fn config(ca: &[u8], crl: &[u8], cert: &[u8], name: &str) -> u::Result<Arc<ClientConfig>> {
    let device = Hardware(Arc::new(Device::open(name, false)?));
    let key = CertifiedKey::new(vec![u::certificate(cert)?], Arc::new(device));
    key.keys_match()?;
    let mut c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(u::server_verifier(ca, crl)?)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    c.resumption = Resumption::disabled();
    c.enable_early_data = false;
    Ok(Arc::new(c))
}
