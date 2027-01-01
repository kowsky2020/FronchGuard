use anyhow::{Context, Result, bail, ensure};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

const PUBLIC: bool = cfg!(feature = "public-d15");
#[cfg(not(feature = "https-d17"))]
const HOST: &str = "fg-beta.example.invalid";
#[cfg(all(feature = "https-d17", not(feature = "lan-d19")))]
const HOST: &str = env!("FG_D17_HOST");
#[cfg(feature = "lan-d19")]
const HOST: &str = "192.0.2.10";

pub(crate) fn routable(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_loopback()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && matches!(b, 18 | 19))
        || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
}

#[cfg(any(test, not(feature = "network-d16")))]
pub fn invite(input: &str) -> Result<(&str, &str)> {
    let (host, token) = input
        .trim()
        .split_once(':')
        .context("Pegá tu invitación completa")?;
    ensure!(
        host == "fg-beta.example.invalid"
            && host.split('.').count() == 4
            && host.split('.').all(|part| !part.is_empty()
                && part.len() < 64
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
            && {
                if PUBLIC {
                    token.strip_prefix("d15-").is_some_and(|raw| {
                        raw.len() == 64
                            && raw
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    })
                } else {
                    let raw = token.strip_prefix("d11-").unwrap_or(token);
                    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
                }
            },
        "Invitación inválida"
    );
    Ok((host, token))
}
pub fn route() -> Result<()> {
    if PUBLIC {
        ensure!(
            get("version")? == super::RELEASE.as_bytes(),
            "Central requiere actualizar el instalador."
        );
        return Ok(());
    }
    for port in [27031, 27032] {
        let addr = SocketAddr::from((Ipv4Addr::new(192, 168, 100, 66), port));
        TcpStream::connect_timeout(&addr, Duration::from_secs(4))
            .with_context(|| format!("No se pudo conectar a {addr}. Revisá la VPN."))?;
    }
    Ok(())
}
#[cfg(any(test, not(feature = "network-d16")))]
pub fn enroll(code: &str, csr: &[u8]) -> Result<Option<Vec<u8>>> {
    let (host, token) = invite(code)?;
    ensure!(csr.len() < 4096);
    if PUBLIC {
        let raw = token
            .strip_prefix("d15-")
            .context("Código de equipo D15 requerido")?;
        return exchange(host, "/central/d15/device", Some((raw, csr)), 8192);
    }
    let (path, raw) = match token.strip_prefix("d11-") {
        Some(t) => ("/central/device", t),
        None => ("/v1/enroll", token),
    };
    exchange(host, path, Some((raw, csr)), 8192)
}
pub fn get(name: &str) -> Result<Vec<u8>> {
    #[cfg(feature = "d16-tpm")]
    {
        return match name {
            #[cfg(not(feature = "https-d17"))]
            "version" => crate::lab16::call("version", "-", &[1])?.context("RC5 no disponible"),
            #[cfg(feature = "https-d17")]
            "version" => native("version", &"0".repeat(64), b"-")?.context("RC5 no disponible"),
            "fg-release.tsv" => {
                Ok(include_bytes!(concat!(env!("FG24_FOLDER"), "/fg-release.tsv")).to_vec())
            }
            "fg-release.sig" => {
                Ok(include_bytes!(concat!(env!("FG24_FOLDER"), "/fg-release.sig")).to_vec())
            }
            super::GUI => Ok(include_bytes!(concat!(
                env!("FG24_FOLDER"),
                "/FronchGuardGuiRecoveryLab.exe"
            ))
            .to_vec()),
            super::WORKER => Ok(include_bytes!(concat!(
                env!("FG24_FOLDER"),
                "/FronchGuardLauncherWorker.exe"
            ))
            .to_vec()),
            _ => bail!("Archivo desconocido"),
        };
    }
    #[cfg(all(feature = "public-d15", not(feature = "d16-tpm")))]
    {
        if name == "version" {
            return exchange(HOST, "/central/d15/version", None, 64)?
                .context("Política no disponible");
        }
        return match name {
            "fg-release.tsv" => Ok(include_bytes!("../../D12-RC4/fg-release.tsv").to_vec()),
            "fg-release.sig" => Ok(include_bytes!("../../D12-RC4/fg-release.sig").to_vec()),
            super::GUI => {
                Ok(include_bytes!("../../D12-RC4/FronchGuardGuiRecoveryLab.exe").to_vec())
            }
            super::WORKER => Ok(super::FILES
                .iter()
                .find(|f| f.0 == super::WORKER)
                .context("Falta Worker")?
                .2
                .to_vec()),
            _ => bail!("Archivo desconocido"),
        };
    }
    #[cfg(not(feature = "public-d15"))]
    {
        let path = match name {
            "version" => "/central/v12/version".to_owned(),
            "fg-release.tsv" | "fg-release.sig" | super::GUI | super::WORKER => {
                format!("/central/v12/release/{name}")
            }
            _ => bail!("Archivo desconocido"),
        };
        exchange(
            "fg-beta.example.invalid",
            &path,
            None,
            if name.ends_with(".exe") {
                16 << 20
            } else {
                4096
            },
        )?
        .context("Publicación pendiente")
    }
}
#[cfg(feature = "network-d16")]
pub fn native(op: &str, ticket: &str, body: &[u8]) -> Result<Option<Vec<u8>>> {
    ensure!(
        (cfg!(feature = "rotate-lab") && op == "rotate")
            || (cfg!(feature = "central-d25") && matches!(op, "route25" | "h7finish" | "h7remember" | "h7resume" | "h7forget"))
            || (cfg!(feature = "auto-d17") && matches!(op, "due" | "rotate" | "version"))
            || matches!(
                op,
                "begin"
                    | "finish"
                    | "assign"
                    | "device"
                    | "certificate"
                    | "cases"
                    | "appeal"
                    | "logout"
            )
    );
    ensure!(ticket.len() == 64 && ticket.bytes().all(|b| b.is_ascii_hexdigit()));
    ensure!((1..=4096).contains(&body.len()));
    #[cfg(all(feature = "d16-tpm", not(feature = "https-d17")))]
    return crate::lab16::call(op, ticket, body);
    #[cfg(feature = "https-d17")]
    return exchange(
        HOST,
        &format!(
            "/central/{}/{op}",
            if cfg!(feature = "lan-d19") {
                "d19"
            } else {
                "d17"
            }
        ),
        Some((ticket, body)),
        65536,
    );
    #[cfg(not(feature = "d16-tpm"))]
    exchange(
        HOST,
        &format!("/central/d16/{op}"),
        Some((ticket, body)),
        65536,
    )
}
fn exchange(
    host: &str,
    path: &str,
    post: Option<(&str, &[u8])>,
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    ensure!(host == HOST);
    #[cfg(feature = "central-d25")]
    ensure!(host == "play.fronchguard.net.ar" && path.starts_with("/central/d17/") && post.is_some());
    let port = if cfg!(feature = "central-d25") {
        443
    } else if cfg!(feature = "lan-d19") {
        27448
    } else if PUBLIC && (!cfg!(feature = "https-d17") || host == "fg-beta.example.invalid") {
        8443
    } else {
        443
    };
    let authority = if port != 443 {
        format!("{host}:{port}")
    } else {
        host.to_owned()
    };
    let sock = (host, port)
        .to_socket_addrs()?
        .filter(|a| match a.ip() {
            std::net::IpAddr::V4(ip) if cfg!(feature = "lan-d19") => {
                ip == Ipv4Addr::new(192, 168, 100, 66)
            }
            std::net::IpAddr::V4(ip) if PUBLIC => routable(ip),
            _ => a.ip() == Ipv4Addr::new(100, 94, 132, 18) && !PUBLIC,
        })
        .take(4)
        .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok())
        .context("Central no está disponible. Revisá tu conexión y el DNS.")?;
    sock.set_read_timeout(Some(Duration::from_secs(if cfg!(feature = "lan-d19") {
        39
    } else {
        8
    })))?;
    sock.set_write_timeout(Some(Duration::from_secs(6)))?;
    #[cfg(not(feature = "lan-d19"))]
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(feature = "lan-d19")]
    let roots = {
        let mut roots = RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(
            include_bytes!(env!("FG19_TLS")).to_vec(),
        ))?;
        roots
    };
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(cfg), host.to_owned().try_into()?)?;
    let mut stream = StreamOwned::new(conn, sock);
    if let Some((token, csr)) = post {
        let mime = if path.starts_with("/central/d16/")
            || path.starts_with("/central/d17/")
            || path.starts_with("/central/d19/")
        {
            "application/octet-stream"
        } else {
            "application/pkcs10"
        };
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Type: {mime}\r\nX-FG-Invite: {token}\r\nContent-Length: {}\r\n\r\n",
            csr.len()
        )?;
        stream.write_all(csr)?;
    } else {
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
        )?;
    }
    stream.flush()?;
    let mut data = Vec::new();
    let start = std::time::Instant::now();
    loop {
        ensure!(
            data.len() < 16384 && start.elapsed() < Duration::from_secs(15),
            "Respuesta fuera de límite"
        );
        let mut buf = [0u8; 2048];
        let n = stream.read(&mut buf)?;
        ensure!(n != 0, "Respuesta incompleta");
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|b| b == b"\r\n\r\n") {
            let mut headers = std::str::from_utf8(&data[..end])?.lines();
            let status = headers
                .next()
                .context("Sin estado HTTP")?
                .split_whitespace()
                .nth(1);
            match status {
                Some("202") => return Ok(None),
                Some("200") => {}
                #[cfg(feature = "central-d25")]
                Some("403") if path == "/central/d17/finish" => {
                    bail!("No pudimos confirmar el ingreso. Revisá el código y su vigencia o volvé a iniciar sesión.")
                }
                Some("403")
                    if path.starts_with("/central/d16/") || path.starts_with("/central/d17/") =>
                {
                    bail!(
                        "Solicitud rechazada. HTTP 403. Operacion: {}", path
                    )
                }
                #[cfg(feature="central-d25")]
                Some("403") => bail!("Central rechazó la solicitud. Revisá tus datos y la vinculación del equipo."),
                #[cfg(not(feature="central-d25"))]
                Some("403") => bail!("Cuenta o invitación rechazada. Consultá al operador."),
                _ => bail!("Servicio de altas no disponible"),
            }
            let length = headers
                .filter_map(|s| s.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .context("Respuesta sin longitud")?
                .1
                .trim()
                .parse::<usize>()?;
            ensure!(length <= limit);
            let mut body = data.split_off(end + 4);
            ensure!(body.len() <= length);
            while body.len() < length {
                ensure!(
                    start.elapsed() < Duration::from_secs(60),
                    "Descarga vencida"
                );
                let mut block = [0u8; 16384];
                let n = stream.read(&mut block)?;
                ensure!(n > 0 && n <= length - body.len(), "Descarga inválida");
                body.extend_from_slice(&block[..n]);
            }
            return Ok(Some(body));
        }
    }
}

#[cfg(all(test,feature="central-d25"))]
#[test]
fn candidate_transport() {
    assert_eq!(HOST,"play.fronchguard.net.ar");
    for host in ["fg-beta.example.invalid","test.fronchguard.net.ar","play.fronchguard.net.ar.invalid"] {
        assert!(exchange(host,"/central/d17/version",Some(("0",b"-")),64).is_err());
    }
    assert!(exchange(HOST,"/central/admin",Some(("0",b"-")),64).is_err());
    assert!(exchange(HOST,"/central/d17/begin",None,64).is_err());
}
