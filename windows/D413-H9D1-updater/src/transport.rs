//! Fixed unauthenticated update endpoint. No player credentials or installation writes.
use fronchguard_update412 as core;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    fmt, io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream, ToSocketAddrs},
    sync::Arc, time::{Duration, Instant},
};

const MAX_HEADER_BYTES: usize = 8 * 1024;
pub(super) const HOST: &str = "play.fronchguard.net.ar";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Config,
    Clock,
    Image,
    Transport,
    Header,
    Status,
    NotAnnounced,
    Encoding,
    Length,
    Limit,
    Incomplete,
    ExtraBytes,
    Policy(core::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => write!(f, "{e}"),
            e => write!(f, "Descarga: {e:?}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<core::Error> for Error {
    fn from(value: core::Error) -> Self { Self::Policy(value) }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Object { Manifest, Signature, Installer, Launcher }

impl Object {
    fn path(self, source: &core::Sha256) -> String {
        let hex: String = source.iter().map(|b| format!("{b:02x}")).collect();
        let file = match self {
            Self::Manifest => "update412.txt",
            Self::Signature => "update412.sig",
            Self::Installer => "FronchGuard-Setup.msi",
            Self::Launcher => "FronchGuard.exe",
        };
        format!("/central/descargar/updates412/{hex}/{file}")
    }
    fn timeout(self) -> Duration {
        match self {
            Self::Manifest | Self::Signature => Duration::from_secs(15),
            _ => Duration::from_secs(120),
        }
    }
}

/// Socket deadline is applied before every underlying read/write, including
/// TLS handshake I/O. A stream of tiny packets cannot refresh the deadline.
pub(crate) struct DeadlineSocket {
    pub(crate) socket: TcpStream,
    pub(crate) deadline: Instant,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::Error::new(io::ErrorKind::TimedOut, "D412 deadline expired"))
        } else {
            Ok(left)
        }
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(bytes)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.flush()
    }
}

// Same public-address restriction as the reviewed RC8 transport. The DNS
// lookup itself uses the OS resolver; it runs off the UI thread.
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a,b,c,_] = ip.octets();
    !(ip.is_private() || ip.is_link_local() || ip.is_documentation()
        || ip.is_loopback() || a == 0 || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && matches!(b, 18 | 19))
        || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
}

pub(super) struct Https { tls: Arc<ClientConfig>, source: core::Sha256 }

impl Https {
    pub(super) fn new(source: core::Sha256) -> Result<Self> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(|_| Error::Config)?
            .with_root_certificates(roots).with_no_client_auth();
        Ok(Self { tls: Arc::new(tls), source })
    }

    pub(super) fn fetch(&self, object: Object, limit: u64, exact: Option<u64>) -> Result<Vec<u8>> {
        let deadline = Instant::now() + object.timeout();
        let mut socket = None;
        let addresses = (HOST, 443).to_socket_addrs().map_err(|_| Error::Transport)?;
        for addr in addresses.filter(|a| match a.ip() {
            std::net::IpAddr::V4(ip) => public_v4(ip),
            _ => false,
        }).take(4) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { return Err(Error::Transport); }
            if let Ok(s) = TcpStream::connect_timeout(&addr, left.min(Duration::from_secs(5))) {
                socket = Some(s);
                break;
            }
        }
        let io = DeadlineSocket { socket: socket.ok_or(Error::Transport)?, deadline };
        let server_name = ServerName::try_from(HOST).map_err(|_| Error::Config)?;
        let conn = ClientConnection::new(self.tls.clone(), server_name).map_err(|_| Error::Config)?;
        let mut stream = StreamOwned::new(conn, io);
        write!(stream, "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",
            object.path(&self.source), HOST).map_err(|_| Error::Transport)?;
        stream.flush().map_err(|_| Error::Transport)?;
        read_response(BufReader::with_capacity(4096, stream), limit, exact)
    }
}

fn decimal(value: &str) -> Result<u64> {
    if value.is_empty() || value.len() > 20
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(Error::Length);
    }
    value.parse().map_err(|_| Error::Length)
}

/// Protocol subset deliberately restricted for the fixed public update feed:
/// HTTP/1.1 200 OK, exactly one Content-Length, octet-stream MIME,
/// no transfer coding, no compression, and EOF after the declared bytes.
fn read_response(mut reader: impl Read, limit: u64, exact: Option<u64>) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        if header.len() == MAX_HEADER_BYTES {
            return Err(Error::Header);
        }
        reader.read_exact(&mut byte).map_err(|_| Error::Transport)?;
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") { break; }
    }
    let head = &header[..header.len() - 4];
    if !head.is_ascii() { return Err(Error::Header); }
    let text = std::str::from_utf8(head).map_err(|_| Error::Header)?;
    let mut lines = text.split("\r\n");
    match lines.next() {
        Some("HTTP/1.1 200 OK") => {},
        // Absence is advisory only; no bytes are accepted as a manifest.
        Some("HTTP/1.1 404 Not Found") => return Err(Error::NotAnnounced),
        _ => return Err(Error::Status),
    }
    let mut length = None;
    let mut mime = None;
    let mut encoding_seen = false;
    for line in lines {
        // Reject control characters, header continuations and ambiguous names.
        let (name, value) = line.split_once(':').ok_or(Error::Header)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(Error::Header);
        }
        let value = value.trim_matches(' ');
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() { return Err(Error::Length); }
            length = Some(decimal(value)?);
        } else if name.eq_ignore_ascii_case("Content-Type") {
            if mime.is_some() { return Err(Error::Header); }
            mime = Some(value);
        } else if name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err(Error::Encoding);
        } else if name.eq_ignore_ascii_case("Content-Encoding") {
            if encoding_seen || !value.eq_ignore_ascii_case("identity") {
                return Err(Error::Encoding);
            }
            encoding_seen = true;
        } else if name.eq_ignore_ascii_case("Location") {
            // A Location is never meaningful for these fixed resources.
            return Err(Error::Status);
        }
    }
    if mime != Some("application/octet-stream") { return Err(Error::Header); }
    let length = length.ok_or(Error::Length)?;
    if length == 0 || length > limit || length > core::MAX_INSTALLER_BYTES {
        return Err(Error::Limit);
    }
    if exact.is_some_and(|size| size != length) {
        return Err(Error::Length);
    }
    let length = usize::try_from(length).map_err(|_| Error::Limit)?;
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof { Error::Incomplete }
        else { Error::Transport }
    })?;
    match reader.read(&mut byte) {
        Ok(0) => Ok(body),
        Ok(_) => Err(Error::ExtraBytes),
        Err(_) => Err(Error::Transport), // no clean end of TLS/HTTP response
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_public_paths_and_no_local_addresses() {
        for obj in [Object::Manifest, Object::Signature, Object::Installer, Object::Launcher] {
            let path = obj.path(&[0xab;32]);
            assert!(path.starts_with(&format!("/central/descargar/updates412/{}/", "ab".repeat(32))));
            assert!(!path.contains(".."));
        }
        assert!(Object::Installer.path(&[0;32]).ends_with("/FronchGuard-Setup.msi"));
        for ip in ["127.0.0.1", "192.168.1.1", "10.0.0.1", "100.100.100.100", "169.254.1.1", "0.0.0.0", "192.0.2.1"] {
            assert!(!public_v4(ip.parse().unwrap()));
        }
    }

    #[test]
    fn fixed_parser_refuses_ambiguous_responses() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(read_response(&ok[..],3,Some(3)).unwrap(),b"abc");
        let raw = std::str::from_utf8(ok).unwrap();
        for bad in [
            raw.replace("200 OK","302 Found"),
            raw.replace("Content-Length: 3","Content-Length: 3\r\nContent-Length: 3"),
            raw.replace("Content-Length: 3","Content-Length: 3\r\nTransfer-Encoding: chunked"),
            raw.replace("Content-Length: 3","Content-Length: 3\r\nContent-Encoding: gzip"),
            raw.replace("Content-Length: 3","Content-Length: 4"),
            raw.replace("Content-Length: 3","Content-Length: 2"),
            raw.replace("abc","abcd"),
            raw.replace("abc","ab"),
        ] {
            assert!(read_response(bad.as_bytes(),3,Some(3)).is_err());
        }
    }
}
