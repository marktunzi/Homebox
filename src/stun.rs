//! Find this network's public address with a STUN binding request (RFC 5389),
//! so the pairing code can tell the app where to find the server from outside.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const SERVERS: &[&str] = &["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
const MAGIC: u32 = 0x2112_A442;

pub fn public_ip() -> Option<IpAddr> {
    SERVERS.iter().find_map(|s| query(s).ok().map(|a| a.ip()))
}

pub fn query(server: &str) -> Result<SocketAddr, String> {
    let addr = server.to_socket_addrs().map_err(|e| e.to_string())?.find(|a| a.is_ipv4()).ok_or("no address")?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    let id: [u8; 12] = rand::random();
    req[8..20].copy_from_slice(&id);
    for _ in 0..3 {
        sock.send_to(&req, addr).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 512];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if let Some(a) = parse(&buf[..n], &id) {
                return Ok(a);
            }
        }
    }
    Err("no STUN answer".into())
}

fn parse(b: &[u8], id: &[u8; 12]) -> Option<SocketAddr> {
    if b.len() < 20 || u16::from_be_bytes([b[0], b[1]]) != 0x0101 || &b[8..20] != id {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let mut i = 20;
    let end = (20 + len).min(b.len());
    while i + 4 <= end {
        let t = u16::from_be_bytes([b[i], b[i + 1]]);
        let l = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let v = b.get(i + 4..i + 4 + l)?;
        if (t == 0x0020 || t == 0x0001) && v.len() >= 8 {
            let xor = t == 0x0020;
            let port = u16::from_be_bytes([v[2], v[3]]) ^ if xor { (MAGIC >> 16) as u16 } else { 0 };
            if v[1] == 1 {
                let raw = u32::from_be_bytes([v[4], v[5], v[6], v[7]]) ^ if xor { MAGIC } else { 0 };
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw)), port));
            } else if v[1] == 2 && v.len() >= 20 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&v[4..20]);
                if xor {
                    let mut key = [0u8; 16];
                    key[..4].copy_from_slice(&MAGIC.to_be_bytes());
                    key[4..].copy_from_slice(id);
                    for k in 0..16 {
                        a[k] ^= key[k];
                    }
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port));
            }
        }
        i += 4 + ((l + 3) & !3);
    }
    None
}

/// This computer's own network addresses (for use at home).
pub fn local_ips() -> Vec<IpAddr> {
    // The address the OS would use to go out; no packet is sent.
    let mut v = vec![];
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.0.2.1:80").is_ok() {
            if let Ok(a) = s.local_addr() {
                v.push(a.ip());
            }
        }
    }
    v
}
