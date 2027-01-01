//! Native TLS configuration foundation only. Inputs must come from trusted provisioning
//! and the validated, current CRL consumer. No persistent update policy in this module.
use std::{io::{self, Cursor}, sync::Arc};
use rustls::{ClientConfig, ServerConfig, RootCertStore,
    client::{WebPkiServerVerifier, Resumption, danger::ServerCertVerifier},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime}};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn invalid(msg: &'static str) -> Box<dyn std::error::Error + Send + Sync> {
    io::Error::new(io::ErrorKind::InvalidData, msg).into()
}
fn one(pem: &[u8], limit: usize) -> Result<rustls_pemfile::Item> {
    if pem.is_empty() || pem.len() > limit { return Err(invalid("PEM size")); }
    let mut items = rustls_pemfile::read_all(&mut Cursor::new(pem)).collect::<std::result::Result<Vec<_>,_>>()?;
    if items.len() != 1 { return Err(invalid("expected one PEM item")); }
    Ok(items.remove(0))
}
pub fn certificate(pem: &[u8]) -> Result<CertificateDer<'static>> {
    match one(pem, 65536)? { rustls_pemfile::Item::X509Certificate(c) => Ok(c), _ => Err(invalid("expected certificate")) }
}
fn key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    match one(pem, 65536)? {
        rustls_pemfile::Item::Pkcs8Key(k) => Ok(k.into()),
        rustls_pemfile::Item::Sec1Key(k) => Ok(k.into()),
        _ => Err(invalid("expected EC private key PEM")),
    }
}
fn crl(pem: &[u8]) -> Result<CertificateRevocationListDer<'static>> {
    match one(pem, 4*1024*1024)? { rustls_pemfile::Item::Crl(c) => Ok(c), _ => Err(invalid("expected CRL")) }
}
fn roots(pem: &[u8]) -> Result<Arc<RootCertStore>> {
    let mut r = RootCertStore::empty(); r.add(certificate(pem)?)?; Ok(Arc::new(r))
}
// Pin the role-specific issuer as the sole trust anchor, NOT the shared root.
pub fn server_verifier(server_ca: &[u8], current_crl: &[u8]) -> Result<Arc<WebPkiServerVerifier>> {
    Ok(WebPkiServerVerifier::builder(roots(server_ca)?)
        .with_crls([crl(current_crl)?]).only_check_end_entity_revocation()
        .enforce_revocation_expiration().build()?)
}
pub fn client_verifier(client_ca: &[u8], current_crl: &[u8]) -> Result<Arc<dyn ClientCertVerifier>> {
    Ok(WebPkiClientVerifier::builder(roots(client_ca)?)
        .with_crls([crl(current_crl)?]).only_check_end_entity_revocation()
        .enforce_revocation_expiration().build()?)
}
pub fn client_config(server_ca: &[u8], current_crl: &[u8], cert: &[u8], private_key: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous().with_custom_certificate_verifier(server_verifier(server_ca, current_crl)?)
        .with_client_auth_cert(vec![certificate(cert)?], key(private_key)?)?;
    c.resumption = Resumption::disabled(); c.enable_early_data = false;
    Ok(Arc::new(c))
}
pub fn server_config(client_ca: &[u8], current_crl: &[u8], cert: &[u8], private_key: &[u8]) -> Result<Arc<ServerConfig>> {
    let mut c = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(client_verifier(client_ca, current_crl)?)
        .with_single_cert(vec![certificate(cert)?], key(private_key)?)?;
    c.send_tls13_tickets = 0; c.max_early_data_size = 0;
    Ok(Arc::new(c))
}
// Only use a leaf captured from an already authenticated connection. These checks
// do not establish possession of the private key on their own. Direct-issuer LAB.
pub fn recheck_server(v: &WebPkiServerVerifier, peer: &CertificateDer<'_>, ip: std::net::IpAddr, now: UnixTime) -> Result<()> {
    v.verify_server_cert(peer, &[], &ServerName::IpAddress(ip.into()), &[], now)?; Ok(())
}
pub fn recheck_client(v: &dyn ClientCertVerifier, peer: &CertificateDer<'_>, now: UnixTime) -> Result<()> {
    v.verify_client_cert(peer, &[], now)?; Ok(())
}
