//! D412-A: independent validator for a full Windows launcher update.
//!
//! No network, process execution, installation, registry or player-profile access.
//! The integration must pin the production public key and the stable channel in
//! trusted code; it must obtain the current state from a protected install store
//! and verify the installed binary, not accept a caller-controlled state file.

use ring::{
    digest::{Context, SHA256},
    signature::{ED25519, UnparsedPublicKey},
};
use std::{fmt, io::Read};

pub const MANIFEST_NAME: &str = "update412.txt";
pub const SIGNATURE_NAME: &str = "update412.sig";
pub const INSTALLER_NAME: &str = "FronchGuard-Setup.exe";
pub const LAUNCHER_NAME: &str = "FronchGuard.exe";
pub const MAX_MANIFEST_BYTES: usize = 1024;
pub const MAX_INSTALLER_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_LAUNCHER_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_VALIDITY_SECONDS: u64 = 30 * 24 * 60 * 60;

pub type Sha256 = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Lab,
    Stable,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lab => "lab",
            Self::Stable => "stable",
        }
    }
}

/// Supplied by the trusted caller after checking the installed launcher.
/// This struct is not persistence or an anti-rollback store on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstalledState {
    pub sequence: u64,
    pub launcher_sha256: Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ManifestLength,
    Signature,
    Format,
    Channel,
    Time,
    Sequence,
    SourceMismatch,
    NoChange,
    ArtifactLength,
    ArtifactHash,
    Io,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ManifestLength => "Longitud de manifiesto inválida",
            Self::Signature => "Firma de actualización inválida",
            Self::Format => "Formato de actualización inválido",
            Self::Channel => "Canal no autorizado",
            Self::Time => "Actualización vencida, futura o con vigencia inválida",
            Self::Sequence => "Versión anterior, repetida o no válida",
            Self::SourceMismatch => "Actualización no compatible con la instalación actual",
            Self::NoChange => "La actualización no cambia el launcher",
            Self::ArtifactLength => "Longitud del archivo inválida",
            Self::ArtifactHash => "SHA-256 del archivo no coincide",
            Self::Io => "Error de lectura del archivo",
        };
        f.write_str(message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Artifact {
    size: u64,
    sha256: Sha256,
}

/// Only the successful signature, parsing and policy check can construct this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    channel: Channel,
    sequence: u64,
    issued: u64,
    expires: u64,
    from_launcher_sha256: Sha256,
    target_release_sha256: Sha256,
    launcher: Artifact,
    installer: Artifact,
    manifest_sha256: Sha256,
}

impl VerifiedUpdate {
    pub fn channel(&self) -> Channel { self.channel }
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn expires(&self) -> u64 { self.expires }
    pub fn target_release_sha256(&self) -> Sha256 { self.target_release_sha256 }
    pub fn manifest_sha256(&self) -> Sha256 { self.manifest_sha256 }
    pub fn installer_size(&self) -> u64 { self.installer.size }
    pub fn installer_sha256(&self) -> Sha256 { self.installer.sha256 }
    pub fn launcher_size(&self) -> u64 { self.launcher.size }
    pub fn launcher_sha256(&self) -> Sha256 { self.launcher.sha256 }

    /// Recheck before staging, and again before privileged commit. The caller
    /// must load the protected current state again and use the actual clock.
    pub fn revalidate(&self, current: InstalledState, now: u64) -> Result<()> {
        if self.issued >= self.expires
            || self.expires - self.issued > MAX_VALIDITY_SECONDS
            || now < self.issued
            || now >= self.expires
        {
            return Err(Error::Time);
        }
        if self.sequence == 0 || self.sequence <= current.sequence {
            return Err(Error::Sequence);
        }
        if self.from_launcher_sha256 != current.launcher_sha256 {
            return Err(Error::SourceMismatch);
        }
        if self.launcher.sha256 == current.launcher_sha256 {
            return Err(Error::NoChange);
        }
        Ok(())
    }

    /// Verify the bytes in the caller's staging handle. No execution or path IO.
    pub fn verify_installer(
        &self,
        reader: impl Read,
        current: InstalledState,
        now: u64,
    ) -> Result<()> {
        self.revalidate(current, now)?;
        verify_artifact(reader, self.installer)
    }

    /// Verify the target launcher after extraction and before updating state.
    pub fn verify_launcher(
        &self,
        reader: impl Read,
        current: InstalledState,
        now: u64,
    ) -> Result<()> {
        self.revalidate(current, now)?;
        verify_artifact(reader, self.launcher)
    }
}

/// Strict signed format: ASCII, LF, fixed order and names, canonical unsigned
/// decimal and lowercase SHA-256 hex. No paths or URLs can be supplied by it.
/// Signature is exactly 64 raw Ed25519 bytes over all manifest bytes.
pub fn verify_update(
    manifest: &[u8],
    signature: &[u8],
    trusted_public_key: &[u8; 32],
    expected_channel: Channel,
    current: InstalledState,
    now: u64,
) -> Result<VerifiedUpdate> {
    if manifest.is_empty() || manifest.len() > MAX_MANIFEST_BYTES {
        return Err(Error::ManifestLength);
    }
    if signature.len() != 64 {
        return Err(Error::Signature);
    }
    UnparsedPublicKey::new(&ED25519, trusted_public_key)
        .verify(manifest, signature)
        .map_err(|_| Error::Signature)?;

    if !manifest.is_ascii() || !manifest.ends_with(b"\n") {
        return Err(Error::Format);
    }
    let text = std::str::from_utf8(manifest).map_err(|_| Error::Format)?;
    let mut lines = text.split('\n');
    if lines.next() != Some("FG-UPDATE-412") {
        return Err(Error::Format);
    }
    let channel = field(&mut lines, "channel=")?;
    if channel != expected_channel.as_str() {
        return Err(Error::Channel);
    }
    let sequence = number(field(&mut lines, "sequence=")?)?;
    let issued = number(field(&mut lines, "issued=")?)?;
    let expires = number(field(&mut lines, "expires=")?)?;
    let from_launcher_sha256 = decode_sha256(field(&mut lines, "from_launcher_sha256=")?)?;
    let target_release_sha256 = decode_sha256(field(&mut lines, "target_release_sha256=")?)?;
    let launcher = Artifact {
        size: number(field(&mut lines, "launcher_size=")?)?,
        sha256: decode_sha256(field(&mut lines, "launcher_sha256=")?)?,
    };
    let installer = Artifact {
        size: number(field(&mut lines, "installer_size=")?)?,
        sha256: decode_sha256(field(&mut lines, "installer_sha256=")?)?,
    };
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(Error::Format);
    }
    if !(1..=MAX_INSTALLER_BYTES).contains(&installer.size)
        || !(1..=MAX_LAUNCHER_BYTES).contains(&launcher.size)
    {
        return Err(Error::ArtifactLength);
    }
    let update = VerifiedUpdate {
        channel: expected_channel,
        sequence,
        issued,
        expires,
        from_launcher_sha256,
        target_release_sha256,
        launcher,
        installer,
        manifest_sha256: sha256(manifest),
    };
    update.revalidate(current, now)?;
    Ok(update)
}

fn field<'a>(lines: &mut impl Iterator<Item = &'a str>, prefix: &str) -> Result<&'a str> {
    lines.next().and_then(|s| s.strip_prefix(prefix)).ok_or(Error::Format)
}

fn number(s: &str) -> Result<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(Error::Format);
    }
    s.parse::<u64>().map_err(|_| Error::Format)
}

fn nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Error::Format),
    }
}

pub fn decode_sha256(s: &str) -> Result<Sha256> {
    let mut hash = [0u8; 32];
    if s.len() != 64 {
        return Err(Error::Format);
    }
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        hash[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(hash)
}

pub fn sha256(bytes: &[u8]) -> Sha256 {
    ring::digest::digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 is exactly 32 bytes")
}

fn verify_artifact(mut reader: impl Read, expected: Artifact) -> Result<()> {
    let mut context = Context::new(&SHA256);
    let mut left = expected.size;
    let mut buffer = [0u8; 64 * 1024];
    while left != 0 {
        let cap = left.min(buffer.len() as u64) as usize;
        let n = reader.read(&mut buffer[..cap]).map_err(|_| Error::Io)?;
        if n == 0 || n > cap {
            return Err(Error::ArtifactLength);
        }
        context.update(&buffer[..n]);
        left -= n as u64;
    }
    // Require EOF, rather than accepting a digest-matching prefix.
    let n = reader.read(&mut buffer[..1]).map_err(|_| Error::Io)?;
    if n != 0 {
        return Err(Error::ArtifactLength);
    }
    if context.finish().as_ref() != expected.sha256.as_slice() {
        return Err(Error::ArtifactHash);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
