//! Bounded HTTPS transport for public signed trust objects.
//! Returned bytes are UNTRUSTED until independently verified by bundle-core
//! and the issuer-specific CRL validator. No persistence or game integration.
use std::{io::{self, BufRead, BufReader, Cursor, Read, Write},
          net::{SocketAddr, TcpStream}, sync::Arc, time::{Duration, Instant}};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned,
             client::Resumption, pki_types::ServerName};

const MAX_BUNDLE: usize = 69 + 4 * 1024 * 1024 + 64;
const MAX_HEADER: usize = 8192;
const MAX_LINE: usize = 4096;
const TOTAL: Duration = Duration::from_secs(10);
fn invalid(s: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData,s) }
fn other(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData,e)
}
#[derive(Clone, Copy)]
pub enum Object { ClientBundle, ServerBundle }
impl Object {
    fn path(self) -> &'static str {
        match self { Self::ClientBundle => "/v1/client.bundle",
                     Self::ServerBundle => "/v1/server.bundle" }
    }
}

struct DeadlineSocket { socket: TcpStream, end: Instant }
impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        self.end.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"trust delivery deadline"))
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.flush()
    }
}

fn header_line<R: BufRead>(reader: &mut R, used: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    let n = (&mut *reader).take((MAX_LINE+1) as u64).read_until(b'\n', &mut line)?;
    *used += n;
    if n == 0 || n > MAX_LINE || *used > MAX_HEADER || !line.ends_with(b"\r\n") {
        return Err(invalid("HTTP header bounds"));
    }
    line.truncate(line.len()-2);
    if !line.iter().all(|b| (32..=126).contains(b) || *b==b'\t') {
        return Err(invalid("HTTP header characters"));
    }
    String::from_utf8(line).map_err(other)
}
fn response<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut used = 0;
    let status = header_line(reader,&mut used)?;
    if status != "HTTP/1.0 200 OK" && status != "HTTP/1.1 200 OK" {
        return Err(invalid("HTTP response not 200"));
    }
    let mut len = None;
    let mut binary = false;
    loop {
        let line = header_line(reader,&mut used)?;
        if line.is_empty() { break; }
        let (name,value) = line.split_once(':').ok_or_else(||invalid("HTTP header"))?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-') {
            return Err(invalid("HTTP header name"));
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if len.is_some() || value.is_empty() || !value.bytes().all(|b|b.is_ascii_digit()) {
                    return Err(invalid("HTTP content length"));
                }
                len = Some(value.parse::<usize>().map_err(other)?);
            }
            "content-type" => {
                if binary || value != "application/octet-stream" {
                    return Err(invalid("HTTP content type"));
                }
                binary = true;
            }
            "transfer-encoding" | "content-encoding" => return Err(invalid("HTTP encoding")),
            _ => {}
        }
    }
    let len = len.filter(|n| (134..=MAX_BUNDLE).contains(n))
        .ok_or_else(||invalid("HTTP content length bounds"))?;
    if !binary { return Err(invalid("HTTP content type missing")); }
    let mut data=vec![0;len];
    reader.read_exact(&mut data)?;
    Ok(data)
}

/// Fixed, provisioned address and dedicated delivery CA. No system roots,
/// redirects, credential transmission, TLS exceptions, or game-auth dependency.
/// Must run outside the engine/game thread.
pub fn fetch(addr: SocketAddr, delivery_ca_pem: &[u8], object: Object) -> io::Result<Vec<u8>> {
    if delivery_ca_pem.is_empty() || delivery_ca_pem.len()>65536 {
        return Err(invalid("delivery CA size"));
    }
    let mut certs=rustls_pemfile::certs(&mut Cursor::new(delivery_ca_pem))
        .collect::<io::Result<Vec<_>>>()?;
    if certs.len()!=1 { return Err(invalid("expected one delivery CA")); }
    let mut roots=RootCertStore::empty();
    roots.add(certs.remove(0)).map_err(other)?;
    let mut cfg=ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots).with_no_client_auth();
    cfg.resumption=Resumption::disabled();
    cfg.enable_early_data=false;
    let end=Instant::now()+TOTAL;
    let socket=TcpStream::connect_timeout(&addr,Duration::from_secs(3))?;
    let tls=ClientConnection::new(Arc::new(cfg),ServerName::IpAddress(addr.ip().into()))
        .map_err(other)?;
    let mut stream=StreamOwned::new(tls,DeadlineSocket{socket,end});
    write!(stream,"GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",object.path(),addr)?;
    stream.flush()?;
    response(&mut BufReader::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(headers: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        let mut msg=headers.as_bytes().to_vec(); msg.extend_from_slice(body);
        response(&mut Cursor::new(msg))
    }
    #[test]
    fn valid_fixed_body() {
        let data=vec![7;134];
        assert_eq!(parse("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 134\r\n\r\n",&data).unwrap(),data);
    }
    #[test]
    fn rejects_status_and_encoding() {
        for s in ["HTTP/1.1 302 Found\r\n", "HTTP/1.0 503 Service Unavailable\r\n",
                  "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n",
                  "HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n"] {
            assert!(parse(&format!("{s}Content-Type: application/octet-stream\r\nContent-Length: 134\r\n\r\n"),&[0;134]).is_err());
        }
    }
    #[test]
    fn rejects_bad_length_and_truncation() {
        for s in ["133","99999999","-1","134\r\nContent-Length: 134","134\r\n Transfer-Encoding: chunked"] {
            assert!(parse(&format!("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {s}\r\n\r\n"),&[0;134]).is_err());
        }
        assert!(parse("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 134\r\n\r\n",&[0;133]).is_err());
    }
    #[test]
    fn rejects_oversized_headers() {
        let s=format!("HTTP/1.0 200 OK\r\nX-Large: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: 134\r\n\r\n","x".repeat(5000));
        assert!(parse(&s,&[0;134]).is_err());
    }
}
