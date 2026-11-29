//! What the app and the HomeBox server share: file facts, the pairing code and
//! the names of headers.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Facts about one file or folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub dir: bool,
    pub size: u64,
    pub mtime: i64, // nanoseconds since 1970
}

impl Meta {
    pub fn of(m: &std::fs::Metadata) -> Meta {
        let mtime = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        Meta { dir: m.is_dir(), size: if m.is_dir() { 0 } else { m.len() }, mtime }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub rel: String,
    #[serde(flatten)]
    pub meta: Meta,
}

/// Everything the app needs to reach a server: addresses, port, the server's
/// certificate fingerprint (pinned, so no one in between can pose as it) and
/// this device's access token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct Pairing {
    pub v: u32,
    pub name: String,
    /// Tried in order: home addresses first, then the public address found by STUN
    /// or a fixed name (DDNS).
    pub hosts: Vec<String>,
    pub port: u16,
    pub fp: String,
    pub token: String,
    /// The server's peer-to-peer ID. When set, the app reaches the server over
    /// encrypted QUIC with NAT traversal (no open ports) and nothing else.
    #[serde(default)]
    pub node: String,
}

const PREFIX: &str = "hbx1.";

impl Pairing {
    pub fn encode(&self) -> String {
        let j = serde_json::to_vec(self).unwrap_or_default();
        format!("{PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(j))
    }

    pub fn decode(code: &str) -> Option<Pairing> {
        let rest = code.trim().strip_prefix(PREFIX)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(rest.trim()).ok()?;
        let p: Pairing = serde_json::from_slice(&bytes).ok()?;
        (p.v == 1 && !p.hosts.is_empty() && !p.token.is_empty() && p.fp.len() == 64).then_some(p)
    }

    pub fn short(&self) -> String {
        format!("{} ({}:{})", self.name, self.hosts.first().cloned().unwrap_or_default(), self.port)
    }
}

/// A random token with 256 bits of strength, URL-safe.
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::Rng::fill(&mut rand::rng(), &mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn sha256_hex(s: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(s))
}

/// Accept only plain relative paths: no `..`, no leading slash, no empty parts.
pub fn safe_rel(rel: &str) -> Option<String> {
    let rel = rel.trim_matches('/');
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    let ok = rel.split('/').all(|p| {
        let mut c = std::path::Path::new(p).components();
        !p.is_empty() && matches!((c.next(), c.next()), (Some(std::path::Component::Normal(_)), None))
    });
    ok.then(|| rel.to_string())
}

pub const H_MTIME: &str = "x-homebox-mtime";
pub const H_SIZE: &str = "x-homebox-size";
pub const H_IF_MTIME: &str = "x-homebox-if-mtime";
pub const TUS_VERSION: &str = "1.0.0";
/// Size of each resumable upload piece.
pub const TUS_CHUNK: usize = 8 * 1024 * 1024;
pub const ALPN_H3: &[u8] = b"h3";
/// Protocol name for HomeBox over peer-to-peer QUIC.
pub const ALPN_P2P: &[u8] = b"homebox/1";
/// UDP port the server answers "who is there?" on, inside the home network only.
pub const DISCOVERY_PORT: u16 = 8442;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pairing_round_trip() {
        let p = Pairing { v: 1, name: "UNAS".into(), hosts: vec!["192.168.1.5".into()], port: 8443, fp: "a".repeat(64), token: random_token(), node: String::new() };
        assert_eq!(Pairing::decode(&p.encode()), Some(p));
        assert!(safe_rel("a/../b").is_none());
        assert!(safe_rel("/etc/passwd").as_deref() == Some("etc/passwd"));
        assert!(safe_rel("Photos/a.jpg").is_some());
    }
}
