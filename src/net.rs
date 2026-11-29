//! Talking to the HomeBox server from anywhere: HTTP/3 over QUIC first, HTTP/1.1
//! over TCP when UDP is blocked. TLS 1.3 with the server's pinned certificate.
//! Downloads continue with Range requests; uploads continue with tus.

use crate::proto::{self, Entry, Meta, Pairing, H_IF_MTIME, H_MTIME, H_SIZE, TUS_CHUNK, TUS_VERSION};
use crate::remote::{Progress, Remote};
use crate::server::{AuthReply, Credentials, LinkView, Me, NewLink, UserView};
use base64::Engine as _;
use bytes::{Buf, Bytes};
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const P2P_TIMEOUT: Duration = Duration::from_secs(25);

enum Conn {
    H3 {
        send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        authority: String,
        _endpoint: quinn::Endpoint,
    },
    Tcp {
        send: hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>>,
        authority: String,
        /// Keeps a peer-to-peer connection open (None for plain TCP).
        _keep: Option<(iroh::Endpoint, iroh::endpoint::Connection)>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct TusState {
    url: String,
    size: u64,
    mtime: i64,
}

pub struct HttpRemote {
    pairing: Pairing,
    rt: Arc<tokio::runtime::Runtime>,
    conn: Option<Conn>,
    tus: HashMap<String, TusState>,
    pub transport: String,
    /// Skip HTTP/3 (for testing the TCP fallback).
    pub tcp_only: bool,
    /// The certificate fingerprint seen on the last connection (first contact).
    pub seen: Arc<std::sync::Mutex<Option<String>>>,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

fn hdr(h: &HeaderMap, k: &str) -> Option<String> {
    h.get(k).and_then(|v| v.to_str().ok()).map(String::from)
}

fn q(rel: &str) -> String {
    urlencoding::encode(rel).to_string()
}

impl HttpRemote {
    pub fn new(pairing: Pairing) -> Result<Self, String> {
        crate::tls::install_provider();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| e.to_string())?;
        let tus = std::fs::read_to_string(Self::tus_file(&pairing)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        Ok(HttpRemote { pairing, rt: Arc::new(rt), conn: None, tus, transport: String::new(), tcp_only: false, seen: Default::default() })
    }

    fn tus_file(p: &Pairing) -> std::path::PathBuf {
        crate::config::data_dir().join(format!("uploads-{}.json", &crate::proto::sha256_hex(format!("{}|{}|{}", p.fp, p.name, p.node).as_bytes())[..12]))
    }

    fn save_tus(&self) {
        if let Ok(j) = serde_json::to_string(&self.tus) {
            let _ = std::fs::write(Self::tus_file(&self.pairing), j);
        }
    }

    async fn open(pairing: &Pairing, tcp_only: bool, seen: Arc<std::sync::Mutex<Option<String>>>) -> Result<(Conn, String), String> {
        if !pairing.node.is_empty() {
            return tokio::time::timeout(P2P_TIMEOUT, Self::open_p2p(&pairing.node))
                .await
                .map_err(|_| "Your HomeBox server didn't answer. Is the NAS on and online?".to_string())?
                .map(|c| (c, "Encrypted peer-to-peer (QUIC)".to_string()));
        }
        let mut last = String::from("no address");
        for host in &pairing.hosts {
            let authority = if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{}", pairing.port) } else { format!("{host}:{}", pairing.port) };
            let addrs: Vec<SocketAddr> = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(authority.clone())).await {
                Ok(Ok(a)) => a.collect(),
                _ => {
                    last = format!("can't find {host}");
                    continue;
                }
            };
            for addr in addrs {
                if !tcp_only {
                    if let Ok(Ok(c)) = tokio::time::timeout(CONNECT_TIMEOUT, Self::open_h3(pairing, addr, &authority, seen.clone())).await {
                        return Ok((c, format!("HTTP/3 (QUIC) via {host}")));
                    }
                }
                match tokio::time::timeout(CONNECT_TIMEOUT, Self::open_tcp(pairing, addr, &authority, seen.clone())).await {
                    Ok(Ok(c)) => return Ok((c, format!("HTTPS over TCP via {host}"))),
                    Ok(Err(e)) => last = e,
                    Err(_) => last = format!("{host} didn't answer"),
                }
            }
        }
        Err(last)
    }

    async fn open_h3(p: &Pairing, addr: SocketAddr, authority: &str, seen: Arc<std::sync::Mutex<Option<String>>>) -> Result<Conn, String> {
        let tls = crate::tls::client_config_seen(&p.fp, &[proto::ALPN_H3], Some(seen))?;
        let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(qc));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        cfg.transport_config(Arc::new(transport));
        let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
        let mut ep = quinn::Endpoint::client(bind).map_err(|e| e.to_string())?;
        ep.set_default_client_config(cfg);
        let conn = ep.connect(addr, "homebox").map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())?;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Conn::H3 { send, authority: authority.to_string(), _endpoint: ep })
    }

    /// Reach the server by its ID: QUIC with NAT traversal (hole punching), via an
    /// encrypted relay when no direct path works. Both sides only make outgoing
    /// connections, so no port is opened anywhere. The server's ID is its public
    /// key, so the connection can only end at that server.
    async fn open_p2p(node: &str) -> Result<Conn, String> {
        let id = iroh::EndpointId::from_str(node.trim()).map_err(|_| "That isn't a valid Server ID".to_string())?;
        let ep = iroh::Endpoint::builder(iroh::endpoint::presets::N0).bind().await.map_err(|e| e.to_string())?;
        let conn = ep.connect(id, proto::ALPN_P2P).await.map_err(|e| format!("Couldn't reach your HomeBox server: {e}"))?;
        let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        let io = hyper_util::rt::TokioIo::new(tokio::io::join(recv, send));
        let (send_req, c) = hyper::client::conn::http1::handshake(io).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = c.await;
        });
        Ok(Conn::Tcp { send: send_req, authority: "homebox".into(), _keep: Some((ep, conn)) })
    }

    async fn open_tcp(p: &Pairing, addr: SocketAddr, authority: &str, seen: Arc<std::sync::Mutex<Option<String>>>) -> Result<Conn, String> {
        let tls = crate::tls::client_config_seen(&p.fp, &[b"http/1.1"], Some(seen))?;
        let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from("homebox").map_err(|e| e.to_string())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp).await.map_err(|e| e.to_string())?;
        let (send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Conn::Tcp { send, authority: authority.to_string(), _keep: None })
    }

    /// One request. Response bodies go to `sink` when given, else are returned.
    async fn call(
        conn: &mut Conn,
        token: &str,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
        mut sink: Option<&mut dyn FnMut(&[u8]) -> std::io::Result<()>>,
    ) -> Result<Resp, String> {
        let build = |authority: &str, full_uri: bool| {
            let uri = if full_uri { format!("https://{authority}{path}") } else { path.to_string() };
            let mut b = http::Request::builder().method(method.clone()).uri(uri).header("authorization", format!("Bearer {token}"));
            if !full_uri {
                b = b.header("host", authority);
            }
            for (k, v) in headers {
                b = b.header(*k, v);
            }
            b.header("content-length", body.len())
        };
        let mut out = Vec::new();
        let push = |chunk: &[u8], out: &mut Vec<u8>, sink: &mut Option<&mut dyn FnMut(&[u8]) -> std::io::Result<()>>| -> Result<(), String> {
            match sink {
                Some(s) => s(chunk).map_err(|e| e.to_string()),
                None => {
                    out.extend_from_slice(chunk);
                    Ok(())
                }
            }
        };
        match conn {
            Conn::H3 { send, authority, .. } => {
                let req = build(authority, true).body(()).map_err(|e| e.to_string())?;
                let mut stream = send.send_request(req).await.map_err(|e| e.to_string())?;
                if !body.is_empty() {
                    stream.send_data(body.clone()).await.map_err(|e| e.to_string())?;
                }
                stream.finish().await.map_err(|e| e.to_string())?;
                let resp = stream.recv_response().await.map_err(|e| e.to_string())?;
                while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
                    let b = chunk.copy_to_bytes(chunk.remaining());
                    push(&b, &mut out, &mut sink)?;
                }
                Ok(Resp { status: resp.status(), headers: resp.headers().clone(), body: out })
            }
            Conn::Tcp { send, authority, .. } => {
                send.ready().await.map_err(|e| e.to_string())?;
                let req = build(authority, false).body(http_body_util::Full::new(body.clone())).map_err(|e| e.to_string())?;
                let resp = send.send_request(req).await.map_err(|e| e.to_string())?;
                let (parts, mut incoming) = resp.into_parts();
                while let Some(frame) = incoming.frame().await {
                    let frame = frame.map_err(|e| e.to_string())?;
                    if let Ok(d) = frame.into_data() {
                        push(&d, &mut out, &mut sink)?;
                    }
                }
                Ok(Resp { status: parts.status, headers: parts.headers, body: out })
            }
        }
    }

    fn ensure(&mut self) -> Result<(), String> {
        if self.conn.is_some() {
            return Ok(());
        }
        let rt = self.rt.clone();
        let pairing = self.pairing.clone();
        let (conn, label) = rt.block_on(Self::open(&pairing, self.tcp_only, self.seen.clone()))?;
        self.conn = Some(conn);
        self.transport = label;
        Ok(())
    }

    fn req(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
        sink: Option<&mut dyn FnMut(&[u8]) -> std::io::Result<()>>,
    ) -> Result<Resp, String> {
        self.ensure()?;
        let rt = self.rt.clone();
        let token = self.pairing.token.clone();
        let conn = self.conn.as_mut().ok_or("not connected")?;
        let r = rt.block_on(Self::call(conn, &token, method, path, headers, body, sink));
        match r {
            Ok(resp) => {
                if resp.status == StatusCode::UNAUTHORIZED && !path.starts_with("/v1/auth/") {
                    return Err("Signed out by the server; please sign in again".into());
                }
                Ok(resp)
            }
            Err(e) => {
                self.conn = None; // reconnect next time (maybe over the other transport)
                Err(format!("Connection lost: {e}"))
            }
        }
    }

    fn get_json<T: for<'a> Deserialize<'a>>(&mut self, path: &str) -> Result<T, String> {
        let r = self.req(Method::GET, path, &[], Bytes::new(), None)?;
        if !r.status.is_success() {
            return Err(error_text(&r));
        }
        serde_json::from_slice(&r.body).map_err(|e| e.to_string())
    }

    fn post_json<T: for<'a> Deserialize<'a>>(&mut self, path: &str, body: Bytes) -> Result<T, String> {
        let r = self.req(Method::POST, path, &[("content-type", "application/json".into())], body, None)?;
        if !r.status.is_success() {
            return Err(error_text(&r));
        }
        serde_json::from_slice(&r.body).map_err(|e| e.to_string())
    }

    /// Register or sign in with a user name and password. Returns the server's reply
    /// and, on success, the certificate fingerprint to trust from now on.
    pub fn account(&mut self, register: bool, c: &Credentials) -> Result<(AuthReply, String), String> {
        let body = serde_json::to_vec(c).map_err(|e| e.to_string())?;
        let path = if register { "/v1/auth/register" } else { "/v1/auth/login" };
        let r = self.req(Method::POST, path, &[("content-type", "application/json".into())], Bytes::from(body), None)?;
        let fp = self.seen.lock().ok().and_then(|s| s.clone()).unwrap_or_default();
        if let Ok(reply) = serde_json::from_slice::<AuthReply>(&r.body) {
            return Ok((reply, fp));
        }
        Err(error_text(&r))
    }

    pub fn me(&mut self) -> Result<Me, String> {
        self.get_json("/v1/auth/me")
    }

    pub fn logout(&mut self) {
        let _ = self.req(Method::POST, "/v1/auth/logout", &[], Bytes::new(), None);
    }

    pub fn users(&mut self) -> Result<Vec<UserView>, String> {
        self.get_json("/v1/admin/users")
    }

    pub fn approve(&mut self, name: &str) -> Result<(), String> {
        let r = self.req(Method::POST, &format!("/v1/admin/users/{}/approve", q(name)), &[], Bytes::new(), None)?;
        if r.status.is_success() { Ok(()) } else { Err(error_text(&r)) }
    }

    pub fn remove_user(&mut self, name: &str) -> Result<(), String> {
        let r = self.req(Method::DELETE, &format!("/v1/admin/users/{}", q(name)), &[], Bytes::new(), None)?;
        if r.status.is_success() { Ok(()) } else { Err(error_text(&r)) }
    }

    pub fn create_link(&mut self, n: &NewLinkReq) -> Result<LinkView, String> {
        let body = serde_json::to_vec(n).map_err(|e| e.to_string())?;
        self.post_json("/v1/links", Bytes::from(body))
    }

    pub fn links(&mut self) -> Result<Vec<LinkView>, String> {
        self.get_json("/v1/links")
    }

    pub fn revoke_link(&mut self, id: &str) -> Result<(), String> {
        let r = self.req(Method::DELETE, &format!("/v1/links/{}", q(id)), &[], Bytes::new(), None)?;
        if r.status.is_success() { Ok(()) } else { Err(String::from_utf8_lossy(&r.body).to_string()) }
    }

    fn tus_head(&mut self, url: &str) -> Option<u64> {
        let r = self.req(Method::HEAD, url, &[("tus-resumable", TUS_VERSION.into())], Bytes::new(), None).ok()?;
        if r.status.is_success() { hdr(&r.headers, "upload-offset")?.parse().ok() } else { None }
    }
}

/// The request body for a new share link (same fields the server reads).
#[derive(Serialize, Clone)]
pub struct NewLinkReq {
    pub path: String,
    pub expires_hours: Option<u64>,
    pub password: String,
    pub email: Option<String>,
}

#[allow(dead_code)]
fn _same_shape(n: NewLink) -> NewLinkReq {
    NewLinkReq { path: n.path, expires_hours: n.expires_hours, password: n.password, email: n.email }
}

impl Remote for HttpRemote {
    fn describe(&self) -> String {
        self.transport.clone()
    }

    fn connect(&mut self) -> Result<(), String> {
        self.ensure()?;
        let r = self.req(Method::GET, "/v1/ping", &[], Bytes::new(), None)?;
        if r.status.is_success() { Ok(()) } else { Err(format!("The server answered {}", r.status)) }
    }

    fn list(&mut self, excluded: &[String]) -> Result<HashMap<String, Meta>, String> {
        let v: Vec<Entry> = self.get_json(&format!("/v1/list?exclude={}", q(&excluded.join("\n"))))?;
        // Never trust a path from the other side: only plain relative paths are kept.
        Ok(v.into_iter()
            .filter(|e| proto::safe_rel(&e.rel).as_deref() == Some(e.rel.as_str()) && !crate::rules::path_unsynced(&e.rel))
            .map(|e| (e.rel, e.meta))
            .collect())
    }

    fn stat(&mut self, rel: &str) -> Option<Meta> {
        let r = self.req(Method::GET, &format!("/v1/stat?path={}", q(rel)), &[], Bytes::new(), None).ok()?;
        if r.status.is_success() { serde_json::from_slice(&r.body).ok() } else { None }
    }

    fn hash(&mut self, rel: &str) -> Result<[u8; 32], String> {
        #[derive(Deserialize)]
        struct H {
            hash: String,
        }
        let h: H = self.get_json(&format!("/v1/hash?path={}", q(rel)))?;
        let v = hex::decode(h.hash).map_err(|e| e.to_string())?;
        v.try_into().map_err(|_| "bad hash".to_string())
    }

    fn download(&mut self, rel: &str, dst: &Path, expect: Option<Meta>, progress: Progress) -> Result<Meta, String> {
        // A part left by an interrupted download of the same version is continued.
        let side = dst.with_extension("homebox-part");
        let want = expect.map(|m| m.mtime).unwrap_or(0);
        let have = std::fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
        let same_version = std::fs::read_to_string(&side).ok().and_then(|s| s.trim().parse::<i64>().ok()) == Some(want) && want != 0;
        let start = if same_version { have } else { 0 };
        std::fs::write(&side, want.to_string()).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(dst).map_err(|e| e.to_string())?;
        if start == 0 {
            f.set_len(0).map_err(|e| e.to_string())?;
        }
        f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let mut headers: Vec<(&str, String)> = vec![];
        if start > 0 {
            headers.push(("range", format!("bytes={start}-")));
            headers.push((H_IF_MTIME, want.to_string()));
        }
        let total = expect.map(|m| m.size).unwrap_or(0);
        let mut written = start;
        let mut last = std::time::Instant::now();
        let mut sink = |chunk: &[u8]| -> std::io::Result<()> {
            f.write_all(chunk)?;
            written += chunk.len() as u64;
            if last.elapsed() > Duration::from_millis(150) {
                last = std::time::Instant::now();
                progress(written, total.max(written));
            }
            Ok(())
        };
        let path = format!("/v1/file?path={}", q(rel));
        let r = {
            let sink_ref: &mut dyn FnMut(&[u8]) -> std::io::Result<()> = &mut sink;
            self.req(Method::GET, &path, &headers, Bytes::new(), Some(sink_ref))?
        };
        drop(sink);
        if r.status == StatusCode::OK && start > 0 {
            // The server sent the whole file (it changed): the start was overwritten
            // from offset `start`; redo cleanly next time.
            let _ = std::fs::remove_file(dst);
            let _ = std::fs::remove_file(&side);
            return Err("The file changed on the NAS; will try again".into());
        }
        if !(r.status == StatusCode::OK || r.status == StatusCode::PARTIAL_CONTENT) {
            let _ = std::fs::remove_file(&side);
            return Err(format!("The server answered {}", r.status));
        }
        let size: u64 = hdr(&r.headers, H_SIZE).and_then(|v| v.parse().ok()).unwrap_or(written);
        let mtime: i64 = hdr(&r.headers, H_MTIME).and_then(|v| v.parse().ok()).unwrap_or(want);
        let len = std::fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
        if len != size {
            return Err("Download stopped early; it will continue".into());
        }
        let _ = std::fs::remove_file(&side);
        Ok(Meta { dir: false, size, mtime })
    }

    fn upload(&mut self, rel: &str, src: &Path, meta: Meta, progress: Progress) -> Result<Meta, String> {
        let size = meta.size;
        // Continue an earlier upload of this same version when the server still has it.
        let mut url = None;
        let mut offset = 0u64;
        if let Some(st) = self.tus.get(rel).cloned() {
            if st.size == size && st.mtime == meta.mtime {
                if let Some(o) = self.tus_head(&st.url) {
                    url = Some(st.url.clone());
                    offset = o;
                }
            }
        }
        let url = match url {
            Some(u) => u,
            None => {
                let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
                let md = format!("path {},mtime {}", b64(rel), b64(&meta.mtime.to_string()));
                let r = self.req(
                    Method::POST,
                    "/v1/uploads",
                    &[("tus-resumable", TUS_VERSION.into()), ("upload-length", size.to_string()), ("upload-metadata", md)],
                    Bytes::new(),
                    None,
                )?;
                if r.status != StatusCode::CREATED {
                    return Err(format!("The server refused the upload: {}", String::from_utf8_lossy(&r.body)));
                }
                let u = hdr(&r.headers, "location").ok_or("no upload address")?;
                self.tus.insert(rel.to_string(), TusState { url: u.clone(), size, mtime: meta.mtime });
                self.save_tus();
                u
            }
        };
        let mut f = std::fs::File::open(src).map_err(|e| e.to_string())?;
        let mut final_headers = HeaderMap::new();
        loop {
            if offset >= size && size > 0 {
                break;
            }
            let now = std::fs::metadata(src).map(|m| Meta::of(&m)).map_err(|e| e.to_string())?;
            if now.size != meta.size || now.mtime != meta.mtime {
                let _ = self.req(Method::DELETE, &url, &[("tus-resumable", TUS_VERSION.into())], Bytes::new(), None);
                self.tus.remove(rel);
                self.save_tus();
                return Err("Changed while syncing; will try again".into());
            }
            let n = ((size - offset) as usize).min(TUS_CHUNK);
            let mut buf = vec![0u8; n];
            f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            f.read_exact(&mut buf).map_err(|e| e.to_string())?;
            let r = self.req(
                Method::PATCH,
                &url,
                &[
                    ("tus-resumable", TUS_VERSION.into()),
                    ("upload-offset", offset.to_string()),
                    ("content-type", "application/offset+octet-stream".into()),
                ],
                Bytes::from(buf),
                None,
            )?;
            match r.status {
                StatusCode::NO_CONTENT => {
                    offset = hdr(&r.headers, "upload-offset").and_then(|v| v.parse().ok()).unwrap_or(offset + n as u64);
                    final_headers = r.headers;
                    progress(offset, size);
                }
                StatusCode::CONFLICT => {
                    offset = self.tus_head(&url).ok_or("upload lost on the server")?;
                }
                StatusCode::NOT_FOUND | StatusCode::GONE => {
                    self.tus.remove(rel);
                    self.save_tus();
                    return Err("The server forgot the upload; it will start again".into());
                }
                s => return Err(format!("The server answered {s}")),
            }
            if size == 0 {
                break;
            }
        }
        self.tus.remove(rel);
        self.save_tus();
        let mtime = hdr(&final_headers, H_MTIME).and_then(|v| v.parse().ok());
        let rsize = hdr(&final_headers, H_SIZE).and_then(|v| v.parse().ok());
        match (mtime, rsize) {
            (Some(m), Some(s)) => Ok(Meta { dir: false, size: s, mtime: m }),
            _ => self.stat(rel).ok_or_else(|| "The upload finished but the file isn't there".into()),
        }
    }

    fn mkdir(&mut self, rel: &str) -> Result<Meta, String> {
        self.post_json(&format!("/v1/mkdir?path={}", q(rel)), Bytes::new())
    }

    fn delete(&mut self, rel: &str, dir: bool) -> Result<bool, String> {
        #[derive(Deserialize)]
        struct D {
            removed: bool,
        }
        let d: D = self.post_json(&format!("/v1/delete?path={}&dir={dir}", q(rel)), Bytes::new())?;
        Ok(d.removed)
    }

    fn free_space(&mut self) -> Option<u64> {
        #[derive(Deserialize)]
        struct P {
            free: Option<u64>,
        }
        self.get_json::<P>("/v1/ping").ok()?.free
    }
}

/// The server's error message ({"error": "..."}) or its plain text.
fn error_text(r: &Resp) -> String {
    #[derive(Deserialize)]
    struct E {
        error: String,
    }
    serde_json::from_slice::<E>(&r.body).map(|e| e.error).unwrap_or_else(|_| {
        let t = String::from_utf8_lossy(&r.body).trim().to_string();
        if t.is_empty() { format!("The server answered {}", r.status) } else { t }
    })
}

/// Turn what the person typed ("unas.example.com", "192.168.1.5:8443",
/// "https://host:9000") into a host and a port.
pub fn parse_address(a: &str) -> Option<(String, u16)> {
    let a = a.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
    if a.is_empty() {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        let port = p.strip_prefix(':').and_then(|x| x.parse().ok()).unwrap_or(8443);
        return Some((h.to_string(), port));
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ if a.matches(':').count() > 1 => Some((a.to_string(), 8443)),
        _ => Some((a.to_string(), 8443)),
    }
}

/// A connection for signing in: trusts the server's certificate on this first contact.
pub fn first_contact(address: &str) -> Result<HttpRemote, String> {
    if looks_like_server_id(address) {
        return HttpRemote::new(Pairing { v: 1, name: "HomeBox".into(), node: address.trim().to_string(), ..Default::default() });
    }
    let (host, port) = parse_address(address).ok_or("Type the server's address")?;
    HttpRemote::new(Pairing { v: 1, name: host.clone(), hosts: vec![host], port, ..Default::default() })
}

/// A Server ID is the server's 64-character public key.
pub fn looks_like_server_id(s: &str) -> bool {
    iroh::EndpointId::from_str(s.trim()).is_ok()
}
