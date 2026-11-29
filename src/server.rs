//! The HomeBox server: runs on the NAS (or any always-on computer at home) and
//! serves one folder to paired devices and share links.
//!
//! - TLS 1.3 only, with its own certificate that devices pin.
//! - HTTP/3 over QUIC on UDP, HTTP/1.1 and HTTP/2 over TCP on the same port.
//! - Downloads support HTTP Range requests (resume where they stopped).
//! - Uploads use the tus 1.0 resumable protocol (creation, expiration, termination).
//! - Devices use 256-bit random tokens; only their SHA-256 is stored.
//! - Share links expire and can be turned off on the server; opening one needs a
//!   password (Argon2id) and, optionally, a one-time code sent by email.

use crate::proto::{self, Entry, Meta, H_IF_MTIME, H_MTIME, H_SIZE, TUS_VERSION};
use crate::rules;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::body::Body;
use axum::extract::{Path as AxPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const UPLOAD_HOURS: i64 = 24;
const SESSION_HOURS: i64 = 12;
const CODE_MINUTES: i64 = 10;
const MAX_FAILS: u32 = 5;
const LOCK_MINUTES: i64 = 15;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub from: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub name: String,
    pub root: String,
    pub port: u16,
    /// A fixed name or address for outside (e.g. a DDNS name). Found by STUN when empty.
    pub public_host: String,
    pub smtp: Smtp,
    /// Port (this computer only) serving just the share pages to the tunnel.
    #[serde(default = "default_share_port")]
    pub share_port: u16,
    /// Keep share links reachable from anywhere through an outgoing tunnel.
    #[serde(default)]
    pub public_links: bool,
}

fn default_share_port() -> u16 {
    8444
}

impl Default for Config {
    fn default() -> Self {
        Config { name: "HomeBox server".into(), root: String::new(), port: 8443, public_host: String::new(), smtp: Smtp::default(), share_port: 8444, public_links: false }
    }
}

/// An account on this server. Each account has its own folder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    password_hash: String,
    pub approved: bool,
    pub owner: bool,
    pub created: i64,
}

/// A signed-in device: only the SHA-256 of its token is kept.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Tok {
    user: String,
    sha256: String,
    device: String,
    created: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Accounts {
    pub users: Vec<User>,
    tokens: Vec<Tok>,
}

/// Who a request comes from.
#[derive(Clone, Debug)]
pub struct UserCtx {
    pub name: String,
    pub owner: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserView {
    pub name: String,
    pub approved: bool,
    pub owner: bool,
    pub created: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Me {
    pub username: String,
    pub owner: bool,
    pub server_name: String,
    pub hosts: Vec<String>,
    pub port: u16,
    /// Peer-to-peer server ID (see `server_id`).
    #[serde(default)]
    pub node: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub device: String,
    /// Needed only for the very first account (the owner): shown in the server app.
    #[serde(default)]
    pub setup_code: String,
}

/// The one-time code that proves the first account is made by whoever runs the
/// server (shown in the server app and by `homebox-server setup-code`).
pub fn setup_code(data: &Path) -> String {
    let p = data.join("setup.code");
    if let Ok(c) = std::fs::read_to_string(&p) {
        if !c.trim().is_empty() {
            return c.trim().to_string();
        }
    }
    new_setup_code(data)
}

/// Make a fresh setup code: 12 characters from 32 symbols (60 bits), private file.
fn new_setup_code(data: &Path) -> String {
    const CH: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let raw: String = (0..12).map(|_| CH[rand::random_range(0..CH.len())] as char).collect();
    let code = format!("{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12]);
    let _ = std::fs::create_dir_all(data);
    let p = data.join("setup.code");
    let _ = std::fs::remove_file(&p);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&p) {
        use std::io::Write;
        let _ = f.write_all(code.as_bytes());
    }
    code
}

/// Compare without stopping at the first difference.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthReply {
    /// Present when signed in; absent when the account waits for approval.
    pub token: Option<String>,
    pub pending: bool,
    pub owner: bool,
    pub message: String,
}

/// Lower-case letters, digits, dot, dash and underscore; 3 to 32 long; starts with a letter or digit.
pub fn valid_username(u: &str) -> bool {
    let b = u.as_bytes();
    (3..=32).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

pub const MIN_PASSWORD: usize = 10;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    #[serde(default)]
    pub user: String,
    pub path: String,
    pub dir: bool,
    pub created: i64,
    pub expires: Option<i64>,
    pub revoked: bool,
    #[serde(default)]
    pub password_hash: String,
    pub email: Option<String>,
    pub downloads: u64,
}

impl Link {
    fn live(&self) -> bool {
        !self.revoked && self.expires.map(|e| now() < e).unwrap_or(true)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkView {
    pub id: String,
    pub url: String,
    pub path: String,
    pub dir: bool,
    pub expires: Option<i64>,
    pub revoked: bool,
    pub email: Option<String>,
    pub downloads: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Upload {
    id: String,
    #[serde(default)]
    user: String,
    path: String,
    length: u64,
    offset: u64,
    mtime: i64,
    expires: i64,
}

/// Live numbers for the server app's window.
#[derive(Default)]
pub struct Stats {
    pub started: Mutex<Option<std::time::Instant>>,
    pub online: std::sync::atomic::AtomicBool,
    /// The share pages are being served by this server on the share port.
    pub share_ready: std::sync::atomic::AtomicBool,
    pub requests: std::sync::atomic::AtomicU64,
    pub bytes_in: std::sync::atomic::AtomicU64,
    pub bytes_out: std::sync::atomic::AtomicU64,
    pub files_in: std::sync::atomic::AtomicU64,
    pub files_out: std::sync::atomic::AtomicU64,
    pub connections_now: std::sync::atomic::AtomicI64,
    pub connections_total: std::sync::atomic::AtomicU64,
    pub signins: std::sync::atomic::AtomicU64,
    pub failed_signins: std::sync::atomic::AtomicU64,
    pub events: Mutex<std::collections::VecDeque<(chrono::DateTime<chrono::Local>, String)>>,
    pub node: Mutex<String>,
    pub srv: Mutex<Option<Arc<Srv>>>,
}

impl Stats {
    pub fn event(&self, text: impl Into<String>) {
        if let Ok(mut e) = self.events.lock() {
            e.push_front((chrono::Local::now(), text.into()));
            e.truncate(200);
        }
    }
    fn add(a: &std::sync::atomic::AtomicU64, n: u64) {
        a.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }
}

pub struct Srv {
    stats: Arc<Stats>,
    root: PathBuf,
    data: PathBuf,
    cfg: Config,
    public_base: Mutex<String>,
    links: Mutex<Vec<Link>>,
    uploads: tokio::sync::Mutex<HashMap<String, Upload>>,
    sessions: Mutex<HashMap<String, (String, i64)>>,
    codes: Mutex<HashMap<String, (String, i64, u32)>>,
    fails: Mutex<HashMap<String, (u32, i64)>>,
    accounts: Mutex<Accounts>,
    login_fails: Mutex<HashMap<String, (u32, i64)>>,
    hosts: Vec<String>,
    node: String,
}

type St = State<Arc<Srv>>;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn read_json<T: for<'a> Deserialize<'a> + Default>(p: &Path) -> T {
    std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_json<T: Serialize>(p: &Path, v: &T) -> std::io::Result<()> {
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(tmp, p)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, msg.to_string()).into_response()
}

// ---------------------------------------------------------------- setup / CLI

pub fn load_config(data: &Path) -> Config {
    read_json(&data.join("config.json"))
}

pub fn save_config(data: &Path, c: &Config) -> std::io::Result<()> {
    std::fs::create_dir_all(data)?;
    write_json(&data.join("config.json"), c)
}

/// Load the server's certificate, making one the first time.
pub fn load_or_make_cert(data: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (c, k) = (data.join("cert.der"), data.join("key.der"));
    if let (Ok(cert), Ok(key)) = (std::fs::read(&c), std::fs::read(&k)) {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
    let (cert, key) = crate::tls::generate_cert(vec!["homebox".into(), "localhost".into()])?;
    std::fs::write(&c, &cert).map_err(|e| e.to_string())?;
    std::fs::write(&k, &key).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600));
    }
    Ok((cert, key))
}

/// The server's permanent peer-to-peer key (made the first time).
pub fn node_key(data: &Path) -> Result<iroh::SecretKey, String> {
    let p = data.join("node.key");
    if let Ok(b) = std::fs::read(&p) {
        if let Ok(arr) = <[u8; 32]>::try_from(b.as_slice()) {
            return Ok(iroh::SecretKey::from_bytes(&arr));
        }
    }
    std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
    let k = iroh::SecretKey::generate();
    std::fs::write(&p, k.to_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(k)
}

/// The Server ID people type in the app to reach this server from anywhere.
pub fn server_id(data: &Path) -> Result<String, String> {
    Ok(node_key(data)?.public().to_string())
}

pub fn load_accounts(data: &Path) -> Accounts {
    read_json(&data.join("accounts.json"))
}

fn save_accounts(data: &Path, a: &Accounts) {
    let _ = write_json(&data.join("accounts.json"), a);
}

pub fn list_users(data: &Path) -> Vec<UserView> {
    load_accounts(data).users.iter().map(|u| UserView { name: u.name.clone(), approved: u.approved, owner: u.owner, created: u.created }).collect()
}

/// Approve a waiting account (also from the command line). Returns false if there is none.
pub fn approve_user(data: &Path, name: &str) -> bool {
    let mut a = load_accounts(data);
    let found = a.users.iter_mut().find(|u| u.name == name).map(|u| u.approved = true).is_some();
    save_accounts(data, &a);
    found
}

/// Remove an account and sign out its devices. Its files stay on the NAS.
pub fn remove_user(data: &Path, name: &str) -> bool {
    let mut a = load_accounts(data);
    let before = a.users.len();
    a.users.retain(|u| u.name != name || u.owner);
    a.tokens.retain(|t| t.user != name || a.users.iter().any(|u| u.name == name));
    save_accounts(data, &a);
    let mut links: Vec<Link> = read_json(&data.join("links.json"));
    links.iter_mut().filter(|l| l.user == name).for_each(|l| l.revoked = true);
    let _ = write_json(&data.join("links.json"), &links);
    before != a.users.len()
}

/// Where the app can find this server: home addresses first, then outside.
pub fn server_hosts(cfg: &Config) -> Vec<String> {
    let mut hosts: Vec<String> = crate::stun::local_ips().iter().map(|i| i.to_string()).collect();
    if !cfg.public_host.trim().is_empty() {
        hosts.push(cfg.public_host.trim().to_string());
    } else if let Some(ip) = crate::stun::public_ip() {
        hosts.push(ip.to_string());
    }
    hosts.dedup();
    hosts
}

// ---------------------------------------------------------------- running

pub async fn run(data: PathBuf) -> Result<(), String> {
    run_with(data, Arc::new(Stats::default())).await
}

/// Run the server and keep its numbers in `stats` (the server app shows them).
pub async fn run_with(data: PathBuf, stats: Arc<Stats>) -> Result<(), String> {
    crate::tls::install_provider();
    let cfg = load_config(&data);
    if cfg.root.trim().is_empty() {
        return Err("No folder to serve yet: run `homebox-server init --root <folder>` first".into());
    }
    let root = PathBuf::from(cfg.root.trim());
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root.join(".homebox/uploads")).map_err(|e| e.to_string())?;
    let (cert, key) = load_or_make_cert(&data)?;

    // Where share links point: the public tunnel address once it's up (the server
    // app sets it), a fixed public name if configured, else this computer at home.
    let public_base = if !cfg.public_host.trim().is_empty() {
        format!("https://{}", cfg.public_host.trim().trim_start_matches("https://"))
    } else {
        let ip = crate::stun::local_ips().first().map(|i| i.to_string()).unwrap_or_else(|| "localhost".into());
        format!("https://{ip}:{}", cfg.port)
    };
    let mut uploads = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(root.join(".homebox/uploads")) {
        for e in rd.flatten() {
            if e.path().extension().map(|x| x == "json").unwrap_or(false) {
                if let Ok(u) = serde_json::from_slice::<Upload>(&std::fs::read(e.path()).unwrap_or_default()) {
                    uploads.insert(u.id.clone(), u);
                }
            }
        }
    }
    let hosts: Vec<String> = crate::stun::local_ips().iter().map(|i| i.to_string()).collect();
    let node_secret = node_key(&data)?;
    let node = node_secret.public().to_string();
    let fp_cert = crate::tls::fingerprint(&cert);
    eprintln!("Server fingerprint: {}", crate::tls::short_fingerprint(&fp_cert));
    let srv = Arc::new(Srv {
        stats: stats.clone(),
        accounts: Mutex::new(load_accounts(&data)),
        login_fails: Mutex::new(HashMap::new()),
        hosts,
        node: node.clone(),
        root,
        links: Mutex::new(read_json(&data.join("links.json"))),
        data: data.clone(),
        public_base: Mutex::new(public_base),
        cfg: cfg.clone(),
        uploads: tokio::sync::Mutex::new(uploads),
        sessions: Mutex::new(HashMap::new()),
        codes: Mutex::new(HashMap::new()),
        fails: Mutex::new(HashMap::new()),
    });
    let app = router(srv.clone(), cfg.port);
    if let Ok(mut n) = stats.node.lock() {
        *n = node.clone();
    }
    if let Ok(mut x) = stats.srv.lock() {
        *x = Some(srv.clone());
    }
    if let Ok(mut t) = stats.started.lock() {
        *t = Some(std::time::Instant::now());
    }
    stats.event("Server started");

    // Reachable from anywhere without open ports: peer-to-peer QUIC with NAT
    // traversal. The NAS only makes outgoing connections; when no direct path can
    // be punched, traffic goes through an encrypted relay that can't read it.
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(node_secret)
        .alpns(vec![proto::ALPN_P2P.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("peer-to-peer start failed: {e}"))?;
    let app_p2p = app.clone();
    let st = stats.clone();
    let ep2 = ep.clone();
    tokio::spawn(async move {
        ep2.online().await;
        st.online.store(true, std::sync::atomic::Ordering::Relaxed);
        st.event("Reachable from anywhere (no open ports)");
    });
    let st = stats.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let app = app_p2p.clone();
            let st = st.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                st.connections_now.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Stats::add(&st.connections_total, 1);
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let app = app.clone();
                    tokio::spawn(serve_stream(tokio::io::join(recv, send), app));
                }
                st.connections_now.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
        }
    });
    eprintln!("Server ID (type this in the HomeBox app): {node}");

    // Let the app find this server on the home network.
    let disc_name = cfg.name.clone();
    let disc_node = node.clone();
    tokio::spawn(async move {
        let _ = discovery_responder(disc_name, disc_node).await;
    });
    let addr = SocketAddr::from(([0, 0, 0, 0], cfg.port));

    // Expired uploads are cleaned up every hour.
    let s2 = srv.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            s2.expire_uploads().await;
        }
    });

    // HTTP/3 over QUIC.
    let h3cfg = crate::tls::server_config(&cert, &key, &[proto::ALPN_H3])?;
    let qcfg = quinn::crypto::rustls::QuicServerConfig::try_from(h3cfg).map_err(|e| e.to_string())?;
    let endpoint = quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(qcfg)), addr).map_err(|e| e.to_string())?;
    let app3 = app.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let app = app3.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = serve_h3(conn, app).await;
                }
            });
        }
    });

    // Share pages only (no sign-in, no file API), on this computer only, for the
    // outgoing tunnel that makes links open from anywhere without open ports.
    // The port must really be ours before a tunnel may point at it.
    let share_app = share_router(srv.clone());
    let share_listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.share_port))
        .await
        .map_err(|e| format!("Port {} for share links is in use ({e})", cfg.share_port))?;
    stats.share_ready.store(true, std::sync::atomic::Ordering::SeqCst);
    let st = stats.clone();
    tokio::spawn(async move {
        let _ = axum::serve(share_listener, share_app).await;
        st.share_ready.store(false, std::sync::atomic::Ordering::SeqCst);
    });

    // HTTP/1.1 + HTTP/2 over TCP (fallback when UDP is blocked).
    let tcfg = crate::tls::server_config(&cert, &key, &[b"h2", b"http/1.1"])?;
    let rcfg = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tcfg));
    eprintln!("HomeBox server: serving {} on port {} (TCP and UDP)", cfg.root, cfg.port);
    eprintln!("Share links start with {}", srv.public_base());
    axum_server::bind_rustls(addr, rcfg).serve(app.into_make_service()).await.map_err(|e| e.to_string())
}

/// Serve HTTP/1.1 over one peer-to-peer stream with the same routes as HTTPS.
async fn serve_stream<IO>(io: IO, app: Router)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let app = app.clone();
        async move { tower::ServiceExt::oneshot(app, req.map(Body::new)).await }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(true)
        .serve_connection(hyper_util::rt::TokioIo::new(io), svc)
        .await;
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Found {
    pub name: String,
    pub node: String,
    pub address: String,
}

/// Answer "HOMEBOX?" broadcasts from the app on the home network.
async fn discovery_responder(name: String, node: String) -> std::io::Result<()> {
    let sock = tokio::net::UdpSocket::bind(("0.0.0.0", proto::DISCOVERY_PORT)).await?;
    let mut buf = [0u8; 64];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        if &buf[..n] == b"HOMEBOX?" {
            let reply = serde_json::to_vec(&Found { name: name.clone(), node: node.clone(), address: String::new() }).unwrap_or_default();
            let _ = sock.send_to(&reply, from).await;
        }
    }
}

/// Look for HomeBox servers on the home network (about one second).
pub fn discover(wait: std::time::Duration) -> Vec<Found> {
    let mut out: Vec<Found> = vec![];
    let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else { return out };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    for _ in 0..2 {
        let _ = sock.send_to(b"HOMEBOX?", ("255.255.255.255", proto::DISCOVERY_PORT));
        let _ = sock.send_to(b"HOMEBOX?", ("127.0.0.1", proto::DISCOVERY_PORT));
    }
    let end = std::time::Instant::now() + wait;
    let mut buf = [0u8; 1024];
    while std::time::Instant::now() < end {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(mut f) = serde_json::from_slice::<Found>(&buf[..n]) {
                f.address = from.ip().to_string();
                if !out.iter().any(|x| x.node == f.node) {
                    out.push(f);
                }
            }
        }
    }
    out
}

async fn serve_h3(conn: quinn::Connection, app: Router) -> Result<(), String> {
    let mut h3c: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
    loop {
        match h3c.accept().await {
            Ok(Some(resolver)) => {
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok((req, stream)) = resolver.resolve_request().await else { return };
                    let (mut send, mut recv) = stream.split();
                    let body_stream = async_stream(move |tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>| async move {
                        loop {
                            match recv.recv_data().await {
                                Ok(Some(mut b)) => {
                                    let n = bytes::Buf::remaining(&b);
                                    let chunk = bytes::Buf::copy_to_bytes(&mut b, n);
                                    if tx.send(Ok(chunk)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                                    break;
                                }
                            }
                        }
                    });
                    let (parts, _) = req.into_parts();
                    let req = Request::from_parts(parts, Body::from_stream(body_stream));
                    let resp = match tower::ServiceExt::oneshot(app, req).await {
                        Ok(r) => r,
                        Err(e) => match e {},
                    };
                    let (parts, mut body) = resp.into_parts();
                    if send.send_response(http::Response::from_parts(parts, ())).await.is_err() {
                        return;
                    }
                    while let Some(frame) = body.frame().await {
                        match frame {
                            Ok(f) => {
                                if let Ok(data) = f.into_data() {
                                    if send.send_data(data).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(_) => return,
                        }
                    }
                    let _ = send.finish().await;
                });
            }
            Ok(None) => return Ok(()),
            Err(_) => return Ok(()),
        }
    }
}

/// A stream fed by a task through a small channel.
fn async_stream<F, Fut>(f: F) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>>
where
    F: FnOnce(tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(f(tx));
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

/// Only the share-link pages, for the public tunnel.
pub fn share_router(srv: Arc<Srv>) -> Router {
    Router::new()
        .route("/s/{id}", get(share_page))
        .route("/s/{id}/unlock", post(share_unlock))
        .route("/s/{id}/code", post(share_code))
        .route("/s/{id}/dl", get(share_download))
        .with_state(srv)
        .layer(axum::middleware::map_response(|mut r: Response| async move {
            let h = r.headers_mut();
            h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
            h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            r
        }))
}

pub fn router(srv: Arc<Srv>, port: u16) -> Router {
    let api = Router::new()
        .route("/v1/ping", get(ping))
        .route("/v1/auth/me", get(auth_me))
        .route("/v1/auth/logout", post(auth_logout))
        .route("/v1/admin/users", get(admin_users))
        .route("/v1/admin/users/{name}/approve", post(admin_approve))
        .route("/v1/admin/users/{name}", axum::routing::delete(admin_remove))
        .route("/v1/list", get(list))
        .route("/v1/stat", get(stat))
        .route("/v1/hash", get(hash))
        .route("/v1/file", get(file))
        .route("/v1/mkdir", post(mkdir))
        .route("/v1/delete", post(delete))
        .route("/v1/uploads", post(tus_create).options(tus_options))
        .route("/v1/uploads/{id}", axum::routing::head(tus_head).patch(tus_patch).delete(tus_delete).options(tus_options))
        .route("/v1/links", get(links_list).post(links_create))
        .route("/v1/links/{id}", axum::routing::delete(links_revoke))
        .route_layer(axum::middleware::from_fn_with_state(srv.clone(), auth));
    let public = Router::new()
        .route("/v1/auth/register", post(auth_register))
        .route("/v1/auth/login", post(auth_login))
        .route("/", get(home_page))
        .route("/s/{id}", get(share_page))
        .route("/s/{id}/unlock", post(share_unlock))
        .route("/s/{id}/code", post(share_code))
        .route("/s/{id}/dl", get(share_download));
    let alt = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).unwrap_or(HeaderValue::from_static(""));
    api.merge(public)
        .with_state(srv)
        .layer(axum::middleware::map_response(move |mut r: Response| {
            let alt = alt.clone();
            async move {
                let h = r.headers_mut();
                h.insert(header::ALT_SVC, alt);
                h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
                h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
                h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
                r
            }
        }))
}

async fn auth(State(s): St, mut req: Request, next: axum::middleware::Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string();
    let h = proto::sha256_hex(token.as_bytes());
    let who = s.accounts.lock().ok().and_then(|a| {
        let t = a.tokens.iter().find(|t| t.sha256 == h)?;
        let u = a.users.iter().find(|u| u.name == t.user && u.approved)?;
        Some(UserCtx { name: u.name.clone(), owner: u.owner })
    });
    match who {
        Some(u) if token.len() >= 32 => {
            Stats::add(&s.stats.requests, 1);
            req.extensions_mut().insert(u);
            next.run(req).await
        }
        _ => jerr(StatusCode::UNAUTHORIZED, "Please sign in again"),
    }
}

fn jerr(code: StatusCode, msg: &str) -> Response {
    (code, Json(serde_json::json!({"error": msg}))).into_response()
}

// ---------------------------------------------------------------- accounts

fn issue_token(s: &Srv, user: &str, device: &str) -> String {
    let token = proto::random_token();
    if let Ok(mut a) = s.accounts.lock() {
        a.tokens.push(Tok { user: user.to_string(), sha256: proto::sha256_hex(token.as_bytes()), device: device.chars().take(64).collect(), created: now() });
        save_accounts(&s.data, &a);
    }
    token
}

async fn auth_register(State(s): St, Json(c): Json<Credentials>) -> Response {
    let name = c.username.trim().to_lowercase();
    if !valid_username(&name) {
        return jerr(StatusCode::BAD_REQUEST, "Use 3 to 32 lower-case letters or digits for the user name (dots, dashes and underscores are fine too)");
    }
    if c.password.chars().count() < MIN_PASSWORD {
        return jerr(StatusCode::BAD_REQUEST, &format!("The password needs at least {MIN_PASSWORD} characters"));
    }
    let (taken, empty, waiting) = s
        .accounts
        .lock()
        .map(|a| (a.users.iter().any(|u| u.name == name), a.users.is_empty(), a.users.iter().filter(|u| !u.approved).count()))
        .unwrap_or((true, false, 0));
    if empty {
        let want = setup_code(&s.data);
        let got = c.setup_code.trim().to_uppercase();
        if got.is_empty() {
            return jerr(StatusCode::FORBIDDEN, "This is a new server: type the setup code shown in the HomeBox Server app to create the owner account");
        }
        // A correct code always works (also during a lock: the code was replaced, so
        // only someone who can see the server app knows it). Wrong codes are throttled.
        if !same_secret(&got, &want) {
            Stats::add(&s.stats.failed_signins, 1);
            let mut locked = false;
            if let Ok(mut m) = s.login_fails.lock() {
                let e = m.entry(" setup".into()).or_insert((0, 0));
                if e.1 != 0 && e.1 <= now() {
                    *e = (0, 0); // the last lock is over: start counting again
                }
                if e.1 > now() {
                    locked = true;
                } else {
                    e.0 += 1;
                    if e.0 >= MAX_FAILS {
                        e.1 = now() + LOCK_MINUTES * 60;
                        new_setup_code(&s.data);
                        s.stats.event("Several wrong setup codes: a new code was made");
                    }
                }
            }
            if locked {
                return jerr(StatusCode::TOO_MANY_REQUESTS, "Too many wrong setup codes. The server app shows a new code.");
            }
            return jerr(StatusCode::FORBIDDEN, "That setup code isn't right. Check the HomeBox Server app.");
        }
        s.login_fails.lock().map(|mut m| m.remove(" setup")).ok();
    }
    if taken {
        return jerr(StatusCode::CONFLICT, "That user name is taken");
    }
    if waiting >= 20 {
        return jerr(StatusCode::TOO_MANY_REQUESTS, "Too many accounts are waiting for approval");
    }
    let pw = c.password.clone();
    let Ok(Ok(hash)) = tokio::task::spawn_blocking(move || hash_password(&pw)).await else {
        return jerr(StatusCode::INTERNAL_SERVER_ERROR, "Couldn't protect the password");
    };
    let mut first = false;
    if let Ok(mut a) = s.accounts.lock() {
        if a.users.iter().any(|u| u.name == name) {
            return jerr(StatusCode::CONFLICT, "That user name is taken");
        }
        // Decided under the lock, and only with the right setup code (checked above).
        first = a.users.is_empty() && empty;
        if a.users.is_empty() && !empty {
            return jerr(StatusCode::CONFLICT, "Please try again");
        }
        a.users.push(User { name: name.clone(), password_hash: hash, approved: first, owner: first, created: now() });
        save_accounts(&s.data, &a);
    }
    if first {
        let _ = std::fs::remove_file(s.data.join("setup.code"));
    }
    let _ = tokio::fs::create_dir_all(s.root.join(&name)).await;
    if first {
        let token = issue_token(&s, &name, &c.device);
        s.stats.event(format!("{name} created the server's first account (owner)"));
        Json(AuthReply { token: Some(token), pending: false, owner: true, message: "Account created. You own this server.".into() }).into_response()
    } else {
        s.stats.event(format!("{name} asked for an account"));
        (StatusCode::ACCEPTED, Json(AuthReply { token: None, pending: true, owner: false, message: "Account created. The owner of this server needs to approve it before you can sign in.".into() }))
            .into_response()
    }
}

async fn auth_login(State(s): St, Json(c): Json<Credentials>) -> Response {
    let name = c.username.trim().to_lowercase();
    let locked = s.login_fails.lock().map(|m| m.get(&name).map(|(n, until)| *n >= MAX_FAILS && *until > now()).unwrap_or(false)).unwrap_or(false);
    if locked {
        return jerr(StatusCode::TOO_MANY_REQUESTS, "Too many wrong passwords. Wait 15 minutes and try again.");
    }
    let user = s.accounts.lock().ok().and_then(|a| a.users.iter().find(|u| u.name == name).cloned());
    // Check a password even for unknown names, so the answer takes the same time.
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password("not a real password").unwrap_or_default()).clone();
    let hash = user.as_ref().map(|u| u.password_hash.clone()).unwrap_or(dummy);
    let pw = c.password.clone();
    let ok = tokio::task::spawn_blocking(move || check_password(&pw, &hash)).await.unwrap_or(false) && user.is_some();
    if !ok {
        if let Ok(mut m) = s.login_fails.lock() {
            let e = m.entry(name).or_insert((0, 0));
            e.0 += 1;
            if e.0 >= MAX_FAILS {
                e.1 = now() + LOCK_MINUTES * 60;
            }
        }
        Stats::add(&s.stats.failed_signins, 1);
        s.stats.event("A sign-in with a wrong password was refused");
        return jerr(StatusCode::UNAUTHORIZED, "That user name or password isn't right");
    }
    s.login_fails.lock().map(|mut m| m.remove(&name)).ok();
    let user = user.unwrap();
    if !user.approved {
        return (StatusCode::FORBIDDEN, Json(AuthReply { token: None, pending: true, owner: false, message: "Your account is waiting for the owner's approval.".into() })).into_response();
    }
    let token = issue_token(&s, &name, &c.device);
    Stats::add(&s.stats.signins, 1);
    s.stats.event(format!("{name} signed in on {}", if c.device.is_empty() { "a device" } else { c.device.as_str() }));
    Json(AuthReply { token: Some(token), pending: false, owner: user.owner, message: "Signed in".into() }).into_response()
}

async fn auth_me(State(s): St, axum::Extension(u): axum::Extension<UserCtx>) -> Response {
    Json(Me { username: u.name, owner: u.owner, server_name: s.cfg.name.clone(), hosts: s.hosts.clone(), port: s.cfg.port, node: s.node.clone() }).into_response()
}

async fn auth_logout(State(s): St, headers: HeaderMap) -> Response {
    let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let h = proto::sha256_hex(token.as_bytes());
    if let Ok(mut a) = s.accounts.lock() {
        a.tokens.retain(|t| t.sha256 != h);
        save_accounts(&s.data, &a);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn admin_users(State(s): St, axum::Extension(u): axum::Extension<UserCtx>) -> Response {
    if !u.owner {
        return jerr(StatusCode::FORBIDDEN, "Only the owner can do this");
    }
    let v: Vec<UserView> = s
        .accounts
        .lock()
        .map(|a| a.users.iter().map(|u| UserView { name: u.name.clone(), approved: u.approved, owner: u.owner, created: u.created }).collect())
        .unwrap_or_default();
    Json(v).into_response()
}

async fn admin_approve(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, AxPath(name): AxPath<String>) -> Response {
    if !u.owner {
        return jerr(StatusCode::FORBIDDEN, "Only the owner can do this");
    }
    let mut found = false;
    if let Ok(mut a) = s.accounts.lock() {
        for x in a.users.iter_mut().filter(|x| x.name == name) {
            x.approved = true;
            found = true;
        }
        save_accounts(&s.data, &a);
    }
    if found { StatusCode::NO_CONTENT.into_response() } else { jerr(StatusCode::NOT_FOUND, "No such account") }
}

async fn admin_remove(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, AxPath(name): AxPath<String>) -> Response {
    if !u.owner {
        return jerr(StatusCode::FORBIDDEN, "Only the owner can do this");
    }
    if name == u.name {
        return jerr(StatusCode::BAD_REQUEST, "You can't remove your own account");
    }
    if let Ok(mut a) = s.accounts.lock() {
        a.users.retain(|x| x.name != name || x.owner);
        a.tokens.retain(|t| t.user != name);
        save_accounts(&s.data, &a);
    }
    s.revoke_links_of(&name);
    StatusCode::NO_CONTENT.into_response()
}

impl Srv {
    pub fn public_base(&self) -> String {
        self.public_base.lock().map(|b| b.clone()).unwrap_or_default()
    }

    /// Point share links at a public address (the tunnel), or back home.
    pub fn set_public_base(&self, base: &str) {
        if let Ok(mut b) = self.public_base.lock() {
            *b = base.trim_end_matches('/').to_string();
        }
    }

    pub fn users(&self) -> Vec<UserView> {
        self.accounts
            .lock()
            .map(|a| a.users.iter().map(|u| UserView { name: u.name.clone(), approved: u.approved, owner: u.owner, created: u.created }).collect())
            .unwrap_or_default()
    }

    pub fn approve(&self, name: &str) {
        if let Ok(mut a) = self.accounts.lock() {
            a.users.iter_mut().filter(|u| u.name == name).for_each(|u| u.approved = true);
            save_accounts(&self.data, &a);
        }
        self.stats.event(format!("{name} was approved"));
    }

    pub fn remove(&self, name: &str) {
        if let Ok(mut a) = self.accounts.lock() {
            a.users.retain(|u| u.name != name || u.owner);
            a.tokens.retain(|t| t.user != name);
            save_accounts(&self.data, &a);
        }
        self.revoke_links_of(name);
        self.stats.event(format!("{name} was removed (files kept)"));
    }

    pub fn devices(&self) -> usize {
        self.accounts.lock().map(|a| a.tokens.len()).unwrap_or(0)
    }

    pub fn live_links(&self) -> usize {
        self.links.lock().map(|l| l.iter().filter(|x| x.live()).count()).unwrap_or(0)
    }

    pub fn root(&self) -> PathBuf {
        self.root.clone()
    }

    fn user_root(&self, user: &str) -> PathBuf {
        self.root.join(user)
    }

    fn path_of(&self, user: &str, rel: &str) -> Option<PathBuf> {
        if !valid_username(user) {
            return None;
        }
        let rel = proto::safe_rel(rel)?;
        if rules::path_unsynced(&rel) {
            return None;
        }
        let mut p = self.user_root(user);
        for part in rel.split('/') {
            p.push(part);
        }
        // Never follow a link out of the served folder.
        let _ = std::fs::create_dir_all(self.user_root(user));
        let root = std::fs::canonicalize(self.user_root(user)).ok()?;
        let mut probe = p.as_path();
        loop {
            if let Ok(c) = std::fs::canonicalize(probe) {
                return c.starts_with(&root).then_some(p.clone());
            }
            probe = probe.parent()?;
        }
    }

    async fn expire_uploads(&self) {
        let mut ups = self.uploads.lock().await;
        let dir = self.root.join(".homebox/uploads");
        ups.retain(|id, u| {
            let keep = u.expires > now();
            if !keep {
                let _ = std::fs::remove_file(dir.join(format!("{id}.part")));
                let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
            }
            keep
        });
    }

    fn save_links(&self) {
        if let Ok(l) = self.links.lock() {
            let _ = write_json(&self.data.join("links.json"), &*l);
        }
    }

    fn view(&self, l: &Link) -> LinkView {
        LinkView {
            id: l.id.clone(),
            url: format!("{}/s/{}", self.public_base(), l.id),
            path: l.path.clone(),
            dir: l.dir,
            expires: l.expires,
            revoked: l.revoked,
            email: l.email.clone(),
            downloads: l.downloads,
        }
    }
}

#[derive(Deserialize)]
struct PathQ {
    path: String,
    #[serde(default)]
    dir: bool,
}

#[derive(Deserialize)]
struct ListQ {
    #[serde(default)]
    exclude: String,
}

async fn ping(State(s): St, axum::Extension(u): axum::Extension<UserCtx>) -> Response {
    let free = crate::nas::free_space(&s.user_root(&u.name));
    Json(serde_json::json!({"name": s.cfg.name, "free": free, "tus": TUS_VERSION})).into_response()
}

async fn list(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<ListQ>) -> Response {
    let excluded: Vec<String> = q.exclude.split('\n').filter(|x| !x.is_empty()).map(String::from).collect();
    let root = s.user_root(&u.name);
    let _ = tokio::fs::create_dir_all(&root).await;
    let res = tokio::task::spawn_blocking(move || {
        let mut out = vec![];
        let mut it = walkdir::WalkDir::new(&root).min_depth(1).follow_links(false).into_iter();
        while let Some(Ok(e)) = it.next() {
            let name = e.file_name().to_string_lossy().to_string();
            let rel = match e.path().strip_prefix(&root) {
                Ok(r) if !r.to_string_lossy().contains('\\') => r.to_string_lossy().to_string(),
                _ => continue,
            };
            let top = rel.split('/').next().unwrap_or("").to_string();
            if rules::is_unsynced(&name) || e.file_type().is_symlink() || excluded.contains(&top) {
                if e.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }
            if let Ok(m) = e.metadata() {
                out.push(Entry { rel, meta: Meta::of(&m) });
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    Json(res).into_response()
}

async fn stat(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<PathQ>) -> Response {
    let Some(p) = s.path_of(&u.name, &q.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    match tokio::fs::metadata(&p).await {
        Ok(m) => Json(Meta::of(&m)).into_response(),
        Err(_) => err(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn hash(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<PathQ>) -> Response {
    let Some(p) = s.path_of(&u.name, &q.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    match tokio::task::spawn_blocking(move || crate::sync::content_hash(&p)).await {
        Ok(Ok(h)) => Json(serde_json::json!({"hash": hex::encode(h)})).into_response(),
        _ => err(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn mkdir(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<PathQ>) -> Response {
    let Some(p) = s.path_of(&u.name, &q.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    if let Err(e) = tokio::fs::create_dir_all(&p).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    match tokio::fs::metadata(&p).await {
        Ok(m) => Json(Meta::of(&m)).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn delete(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<PathQ>) -> Response {
    let Some(p) = s.path_of(&u.name, &q.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    let root = s.user_root(&u.name);
    let rel = q.path.clone();
    let res = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        if !p.exists() {
            return Ok(true);
        }
        if q.dir || p.is_dir() {
            let has = walkdir::WalkDir::new(&p).min_depth(1).into_iter().filter_map(|e| e.ok()).any(|e| {
                e.file_type().is_file() && !rules::is_unsynced(&e.file_name().to_string_lossy())
            });
            if has {
                return Ok(false);
            }
            std::fs::remove_dir_all(&p)?;
            return Ok(true);
        }
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        let mut dst = root.join(rules::DELETED_DIR).join(day);
        for part in rel.trim_matches('/').split('/') {
            dst.push(part);
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut n = 1;
        let mut d2 = dst.clone();
        while d2.exists() {
            d2 = dst.with_file_name(format!("{} {n}", dst.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default()));
            n += 1;
        }
        std::fs::rename(&p, d2).or_else(|_| std::fs::remove_file(&p))?;
        Ok(true)
    })
    .await;
    match res {
        Ok(Ok(removed)) => Json(serde_json::json!({"removed": removed})).into_response(),
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// One byte range from a `Range: bytes=a-b` header (`a-` and `-n` too).
fn parse_range(h: &str, len: u64) -> Option<(u64, u64)> {
    let spec = h.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        (len.saturating_sub(n), len.checked_sub(1)?)
    } else {
        let s: u64 = a.parse().ok()?;
        let e: u64 = if b.is_empty() { len.checked_sub(1)? } else { b.parse::<u64>().ok()?.min(len.checked_sub(1)?) };
        (s, e)
    };
    (start <= end && end < len).then_some((start, end))
}

/// Send a file, honouring Range so interrupted downloads continue.
fn count_out(s: &Srv, r: &Response) {
    if r.status().is_success() {
        let n = r.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0);
        Stats::add(&s.stats.bytes_out, n);
        Stats::add(&s.stats.files_out, 1);
    }
}

async fn send_file(p: &Path, headers: &HeaderMap, attachment: Option<&str>) -> Response {
    let Ok(m) = tokio::fs::metadata(p).await else { return err(StatusCode::NOT_FOUND, "not found") };
    if m.is_dir() {
        return err(StatusCode::BAD_REQUEST, "is a folder");
    }
    let meta = Meta::of(&m);
    let len = meta.size;
    let same_version = headers
        .get(H_IF_MTIME)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.parse::<i64>().ok() == Some(meta.mtime))
        .unwrap_or(true);
    let range = if same_version {
        headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(|h| parse_range(h, len))
    } else {
        None
    };
    if let Some(None) = range {
        if len > 0 {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{len}"))
                .body(Body::empty())
                .unwrap();
        }
    }
    let (start, end, status) = match range.flatten() {
        Some((a, b)) => (a, b, StatusCode::PARTIAL_CONTENT),
        None => (0, len.saturating_sub(1), StatusCode::OK),
    };
    let Ok(mut f) = tokio::fs::File::open(p).await else { return err(StatusCode::NOT_FOUND, "not found") };
    if f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "seek failed");
    }
    let count = if len == 0 { 0 } else { end - start + 1 };
    let stream = futures_util::stream::unfold((f, count), |(mut f, left)| async move {
        if left == 0 {
            return None;
        }
        let mut buf = vec![0u8; (256 * 1024).min(left as usize)];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), (f, left - n as u64)))
            }
            Err(e) => Some((Err(e), (f, 0))),
        }
    });
    let mut b = Response::builder()
        .status(status)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, count)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header(H_MTIME, meta.mtime)
        .header(H_SIZE, len);
    if status == StatusCode::PARTIAL_CONTENT {
        b = b.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    if let Some(name) = attachment {
        b = b.header(header::CONTENT_DISPOSITION, format!("attachment; filename*=UTF-8''{}", urlencoding::encode(name)));
    }
    b.body(Body::from_stream(stream)).unwrap()
}

async fn file(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Query(q): Query<PathQ>, headers: HeaderMap) -> Response {
    let Some(p) = s.path_of(&u.name, &q.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    let r = send_file(&p, &headers, None).await;
    count_out(&s, &r);
    r
}

// ---------------------------------------------------------------- tus 1.0

fn tus(mut b: http::response::Builder) -> http::response::Builder {
    b = b.header("Tus-Resumable", TUS_VERSION).header(header::CACHE_CONTROL, "no-store");
    b
}

async fn tus_options() -> Response {
    tus(Response::builder().status(StatusCode::NO_CONTENT))
        .header("Tus-Version", TUS_VERSION)
        .header("Tus-Extension", "creation,expiration,termination")
        .header("Tus-Max-Size", (1u64 << 40).to_string())
        .body(Body::empty())
        .unwrap()
}

fn parse_metadata(h: &str) -> HashMap<String, String> {
    use base64::Engine as _;
    h.split(',')
        .filter_map(|pair| {
            let mut it = pair.trim().splitn(2, ' ');
            let k = it.next()?.to_string();
            let v = it.next().map(|v| base64::engine::general_purpose::STANDARD.decode(v.trim()).ok()).flatten().unwrap_or_default();
            Some((k, String::from_utf8_lossy(&v).to_string()))
        })
        .collect()
}

fn http_date(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).unwrap_or_default().format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

async fn tus_create(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, headers: HeaderMap) -> Response {
    let length: Option<u64> = headers.get("Upload-Length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    let Some(length) = length else { return err(StatusCode::BAD_REQUEST, "Upload-Length needed") };
    let md = parse_metadata(headers.get("Upload-Metadata").and_then(|v| v.to_str().ok()).unwrap_or(""));
    let path = md.get("path").cloned().unwrap_or_default();
    if s.path_of(&u.name, &path).is_none() {
        return err(StatusCode::BAD_REQUEST, "bad path");
    }
    let mtime: i64 = md.get("mtime").and_then(|v| v.parse().ok()).unwrap_or(0);
    let id = proto::random_token();
    let u = Upload { id: id.clone(), user: u.name.clone(), path, length, offset: 0, mtime, expires: now() + UPLOAD_HOURS * 3600 };
    let dir = s.root.join(".homebox/uploads");
    if tokio::fs::write(dir.join(format!("{id}.part")), b"").await.is_err()
        || write_json(&dir.join(format!("{id}.json")), &u).is_err()
    {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "can't store upload");
    }
    let expires = u.expires;
    s.uploads.lock().await.insert(id.clone(), u);
    tus(Response::builder().status(StatusCode::CREATED))
        .header(header::LOCATION, format!("/v1/uploads/{id}"))
        .header("Upload-Expires", http_date(expires))
        .body(Body::empty())
        .unwrap()
}

async fn tus_head(State(s): St, axum::Extension(who): axum::Extension<UserCtx>, AxPath(id): AxPath<String>) -> Response {
    let ups = s.uploads.lock().await;
    let Some(u) = ups.get(&id).filter(|u| u.user == who.name) else { return tus(Response::builder().status(StatusCode::NOT_FOUND)).body(Body::empty()).unwrap() };
    tus(Response::builder().status(StatusCode::OK))
        .header("Upload-Offset", u.offset)
        .header("Upload-Length", u.length)
        .header("Upload-Expires", http_date(u.expires))
        .body(Body::empty())
        .unwrap()
}

async fn tus_patch(State(s): St, axum::Extension(who): axum::Extension<UserCtx>, AxPath(id): AxPath<String>, req: Request) -> Response {
    let ct = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if ct != "application/offset+octet-stream" {
        return tus(Response::builder().status(StatusCode::UNSUPPORTED_MEDIA_TYPE)).body(Body::empty()).unwrap();
    }
    let claimed: Option<u64> = req.headers().get("Upload-Offset").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    // One writer per upload at a time: hold the lock while appending.
    let mut ups = s.uploads.lock().await;
    let Some(u) = ups.get_mut(&id).filter(|u| u.user == who.name) else { return tus(Response::builder().status(StatusCode::NOT_FOUND)).body(Body::empty()).unwrap() };
    if claimed != Some(u.offset) {
        return tus(Response::builder().status(StatusCode::CONFLICT)).header("Upload-Offset", u.offset).body(Body::empty()).unwrap();
    }
    let dir = s.root.join(".homebox/uploads");
    let part = dir.join(format!("{id}.part"));
    let Ok(mut f) = tokio::fs::OpenOptions::new().append(true).open(&part).await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "missing upload");
    };
    let mut body = req.into_body().into_data_stream();
    let mut failed = false;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(c) => {
                if u.offset + c.len() as u64 > u.length {
                    failed = true;
                    break;
                }
                if f.write_all(&c).await.is_err() {
                    failed = true;
                    break;
                }
                u.offset += c.len() as u64;
                Stats::add(&s.stats.bytes_in, c.len() as u64);
            }
            Err(_) => break, // connection dropped: keep what arrived
        }
    }
    let _ = f.flush().await;
    let _ = f.sync_all().await;
    drop(f);
    let _ = write_json(&dir.join(format!("{id}.json")), &*u);
    if failed {
        return err(StatusCode::BAD_REQUEST, "upload is larger than announced");
    }
    let mut b = tus(Response::builder().status(StatusCode::NO_CONTENT)).header("Upload-Offset", u.offset);
    if u.offset == u.length {
        let Some(target) = s.path_of(&u.user, &u.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
        if let Some(parent) = target.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if u.mtime > 0 {
            let ft = filetime::FileTime::from_unix_time(u.mtime.div_euclid(1_000_000_000), u.mtime.rem_euclid(1_000_000_000) as u32);
            let _ = filetime::set_file_mtime(&part, ft);
        }
        if let Err(e) = tokio::fs::rename(&part, &target).await {
            return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("can't finish upload: {e}"));
        }
        let _ = tokio::fs::remove_file(dir.join(format!("{id}.json"))).await;
        Stats::add(&s.stats.files_in, 1);
        s.stats.event(format!("{} uploaded {}", u.user, u.path));
        ups.remove(&id);
        if let Ok(m) = tokio::fs::metadata(&target).await {
            let m = Meta::of(&m);
            b = b.header(H_MTIME, m.mtime).header(H_SIZE, m.size);
        }
    }
    b.body(Body::empty()).unwrap()
}

async fn tus_delete(State(s): St, axum::Extension(who): axum::Extension<UserCtx>, AxPath(id): AxPath<String>) -> Response {
    let dir = s.root.join(".homebox/uploads");
    {
        let mut ups = s.uploads.lock().await;
        if ups.get(&id).map(|u| u.user != who.name).unwrap_or(true) {
            return tus(Response::builder().status(StatusCode::NOT_FOUND)).body(Body::empty()).unwrap();
        }
        ups.remove(&id);
    }
    let _ = tokio::fs::remove_file(dir.join(format!("{id}.part"))).await;
    let _ = tokio::fs::remove_file(dir.join(format!("{id}.json"))).await;
    tus(Response::builder().status(StatusCode::NO_CONTENT)).body(Body::empty()).unwrap()
}

// ---------------------------------------------------------------- share links

#[derive(Deserialize)]
pub struct NewLink {
    pub path: String,
    pub expires_hours: Option<u64>,
    pub password: String,
    pub email: Option<String>,
}

fn hash_password(pw: &str) -> Result<String, String> {
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>()).map_err(|e| e.to_string())?;
    argon2::Argon2::default().hash_password(pw.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

fn check_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| argon2::Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

async fn links_list(State(s): St, axum::Extension(u): axum::Extension<UserCtx>) -> Response {
    let v: Vec<LinkView> = s.links.lock().map(|l| l.iter().filter(|x| x.user == u.name).map(|x| s.view(x)).collect()).unwrap_or_default();
    Json(v).into_response()
}

async fn links_create(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, Json(n): Json<NewLink>) -> Response {
    let Some(p) = s.path_of(&u.name, &n.path) else { return err(StatusCode::BAD_REQUEST, "bad path") };
    let Ok(m) = tokio::fs::metadata(&p).await else { return err(StatusCode::NOT_FOUND, "not found on the server") };
    if n.password.chars().count() < 8 {
        return err(StatusCode::BAD_REQUEST, "the password needs at least 8 characters");
    }
    let email = n.email.map(|e| e.trim().to_string()).filter(|e| !e.is_empty());
    if email.is_some() && s.cfg.smtp.host.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "email codes need an SMTP account on the server");
    }
    let pw = n.password.clone();
    let Ok(Ok(hash)) = tokio::task::spawn_blocking(move || hash_password(&pw)).await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "couldn't protect the password");
    };
    let link = Link {
        id: proto::random_token()[..22].to_string(),
        user: u.name.clone(),
        path: proto::safe_rel(&n.path).unwrap_or_default(),
        dir: m.is_dir(),
        created: now(),
        expires: n.expires_hours.map(|h| now() + h as i64 * 3600),
        revoked: false,
        password_hash: hash,
        email,
        downloads: 0,
    };
    let v = s.view(&link);
    if let Ok(mut l) = s.links.lock() {
        l.push(link);
    }
    s.save_links();
    (StatusCode::CREATED, Json(v)).into_response()
}

async fn links_revoke(State(s): St, axum::Extension(u): axum::Extension<UserCtx>, AxPath(id): AxPath<String>) -> Response {
    let mut found = false;
    if let Ok(mut l) = s.links.lock() {
        for x in l.iter_mut().filter(|x| x.id == id && x.user == u.name) {
            x.revoked = true;
            found = true;
        }
    }
    s.save_links();
    s.sessions.lock().map(|mut m| m.retain(|_, (lid, _)| *lid != id)).ok();
    if found { StatusCode::NO_CONTENT.into_response() } else { err(StatusCode::NOT_FOUND, "no such link") }
}

fn get_link(s: &Srv, id: &str) -> Option<Link> {
    let l = s.links.lock().ok()?.iter().find(|l| l.id == id && l.live()).cloned()?;
    let owner_ok = s.accounts.lock().ok()?.users.iter().any(|u| u.name == l.user && u.approved);
    owner_ok.then_some(l)
}

impl Srv {
    /// Turn off every share link of an account and end their visitors' sessions.
    fn revoke_links_of(&self, user: &str) {
        let mut ids = vec![];
        if let Ok(mut l) = self.links.lock() {
            for x in l.iter_mut().filter(|x| x.user == user) {
                x.revoked = true;
                ids.push(x.id.clone());
            }
        }
        self.save_links();
        if let Ok(mut m) = self.sessions.lock() {
            m.retain(|_, (lid, _)| !ids.contains(lid));
        }
    }
}

fn session_ok(s: &Srv, id: &str, headers: &HeaderMap) -> bool {
    let cookie_name = format!("hb_{id}=");
    let Some(v) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else { return false };
    let Some(tok) = v.split(';').map(str::trim).find_map(|c| c.strip_prefix(&cookie_name)) else { return false };
    let key = proto::sha256_hex(tok.as_bytes());
    s.sessions.lock().map(|m| m.get(&key).map(|(lid, exp)| lid == id && *exp > now()).unwrap_or(false)).unwrap_or(false)
}

fn page(title: &str, body: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>{t}</title>
<style>body{{margin:0;font:15px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif;background:#f7f5f2;color:#050505}}
main{{max-width:520px;margin:64px auto;background:#fff;border-radius:16px;padding:28px 28px 24px;box-shadow:0 1px 3px #0000001a}}
h1{{font-size:20px;margin:0 0 6px}}p{{color:#65696e;margin:0 0 16px}}label{{display:block;font-size:13px;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #00000024;border-radius:10px;font:inherit}}
button,.btn{{display:inline-block;margin-top:16px;background:#0061fe;color:#fff;border:0;border-radius:10px;padding:10px 16px;font:inherit;text-decoration:none;cursor:pointer}}
.ghost{{background:#f7f5f2;color:#050505}}.err{{color:#9b0032}}ul{{list-style:none;padding:0;margin:0}}li{{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-top:1px solid #00000014}}
li a{{color:#0061fe;text-decoration:none;word-break:break-all}}.mark{{width:36px;height:36px;border-radius:9px;background:#0061fe;margin-bottom:14px}}</style></head>
<body><main><div class="mark"></div>{b}</main></body></html>"#,
        t = esc(title),
        b = body
    );
    let mut r = Html(html).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"),
    );
    r
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn mask_email(e: &str) -> String {
    match e.split_once('@') {
        Some((a, d)) => format!("{}***@{d}", a.chars().next().unwrap_or('*')),
        None => "***".into(),
    }
}

async fn home_page() -> Response {
    page("HomeBox Server", "<h1>HomeBox Server</h1><p>Open the HomeBox app to sign in.</p>")
}

fn gone() -> Response {
    let mut r = page("Link unavailable", "<h1>This link isn't available</h1><p>It may have expired or been turned off by its owner.</p>");
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

#[derive(Deserialize, Default)]
struct SubQ {
    #[serde(default)]
    p: String,
}

fn share_target(s: &Srv, l: &Link, sub: &str) -> Option<(PathBuf, String)> {
    let rel = if sub.is_empty() {
        l.path.clone()
    } else {
        if !l.dir {
            return None;
        }
        format!("{}/{}", l.path, proto::safe_rel(sub)?)
    };
    Some((s.path_of(&l.user, &rel)?, rel))
}

async fn share_page(State(s): St, AxPath(id): AxPath<String>, Query(q): Query<SubQ>, headers: HeaderMap) -> Response {
    let Some(l) = get_link(&s, &id) else { return gone() };
    let name = l.path.rsplit('/').next().unwrap_or(&l.path).to_string();
    if !session_ok(&s, &id, &headers) {
        let mut form = format!(
            r#"<h1>{n}</h1><p>Shared from a HomeBox. Enter the password to open it.</p><form method="post" action="/s/{id}/unlock"><label>Password</label><input type="password" name="password" autocomplete="current-password" required autofocus>"#,
            n = esc(&name),
            id = esc(&id)
        );
        if let Some(e) = &l.email {
            form.push_str(&format!(
                r#"<label>Code sent to {m}</label><input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" required>"#,
                m = esc(&mask_email(e))
            ));
        }
        form.push_str(r#"<button type="submit">Open</button></form>"#);
        if l.email.is_some() {
            form.push_str(&format!(
                r#"<form method="post" action="/s/{id}/code"><button class="ghost" type="submit">Email me a code</button></form>"#,
                id = esc(&id)
            ));
        }
        if let Some(exp) = l.expires {
            form.push_str(&format!("<p style=\"margin-top:18px;font-size:13px\">Available until {}</p>", esc(&http_date(exp))));
        }
        return page(&name, &form);
    }
    let Some((p, _)) = share_target(&s, &l, &q.p) else { return gone() };
    let Ok(m) = tokio::fs::metadata(&p).await else { return gone() };
    if !m.is_dir() {
        let size = crate::sync::human_bytes(m.len());
        let dl = format!("/s/{}/dl?p={}", esc(&id), urlencoding::encode(&q.p));
        return page(&name, &format!(r#"<h1>{}</h1><p>{size}</p><a class="btn" href="{dl}">Download</a>"#, esc(&name)));
    }
    let mut rows = String::new();
    if !q.p.is_empty() {
        let up = q.p.rsplit_once('/').map(|(a, _)| a).unwrap_or("");
        rows.push_str(&format!(r#"<li><a href="/s/{}?p={}">← Back</a><span></span></li>"#, esc(&id), urlencoding::encode(up)));
    }
    let mut entries: Vec<(bool, String, u64)> = vec![];
    if let Ok(mut rd) = tokio::fs::read_dir(&p).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let n = e.file_name().to_string_lossy().to_string();
            if rules::is_unsynced(&n) {
                continue;
            }
            if let Ok(md) = e.metadata().await {
                entries.push((md.is_dir(), n, md.len()));
            }
        }
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    for (d, n, size) in entries {
        let sub = if q.p.is_empty() { n.clone() } else { format!("{}/{}", q.p, n) };
        if d {
            rows.push_str(&format!(r#"<li><a href="/s/{}?p={}">{}/</a><span></span></li>"#, esc(&id), urlencoding::encode(&sub), esc(&n)));
        } else {
            rows.push_str(&format!(
                r#"<li><a href="/s/{}/dl?p={}">{}</a><span style="color:#65696e">{}</span></li>"#,
                esc(&id),
                urlencoding::encode(&sub),
                esc(&n),
                crate::sync::human_bytes(size)
            ));
        }
    }
    let title = if q.p.is_empty() { name.clone() } else { format!("{name}/{}", q.p) };
    page(&name, &format!("<h1>{}</h1><ul>{rows}</ul>", esc(&title)))
}

#[derive(Deserialize)]
struct UnlockForm {
    password: String,
    #[serde(default)]
    code: String,
}

async fn share_unlock(State(s): St, AxPath(id): AxPath<String>, Form(f): Form<UnlockForm>) -> Response {
    let Some(l) = get_link(&s, &id) else { return gone() };
    // Slow down guessing: after MAX_FAILS wrong tries the link is locked for a while.
    let locked = s.fails.lock().map(|m| m.get(&id).map(|(n, until)| *n >= MAX_FAILS && *until > now()).unwrap_or(false)).unwrap_or(false);
    if locked {
        return page("Try later", "<h1>Too many tries</h1><p class=\"err\">Wait 15 minutes and try again.</p>");
    }
    let hash = l.password_hash.clone();
    let pw = f.password.clone();
    let pw_ok = tokio::task::spawn_blocking(move || check_password(&pw, &hash)).await.unwrap_or(false);
    let code_ok = match &l.email {
        None => true,
        Some(_) => {
            let mut ok = false;
            if let Ok(mut m) = s.codes.lock() {
                if let Some((h, exp, tries)) = m.get_mut(&id) {
                    *tries += 1;
                    ok = *exp > now() && *tries <= 5 && *h == proto::sha256_hex(f.code.trim().as_bytes());
                    if ok {
                        m.remove(&id);
                    }
                }
            }
            ok
        }
    };
    if !(pw_ok && code_ok) {
        if let Ok(mut m) = s.fails.lock() {
            let e = m.entry(id.clone()).or_insert((0, 0));
            e.0 += 1;
            if e.0 >= MAX_FAILS {
                e.1 = now() + LOCK_MINUTES * 60;
            }
        }
        let msg = if pw_ok { "The code is wrong or has expired." } else { "That password isn't right." };
        let mut r = page("Wrong password", &format!(r#"<h1>Couldn't open</h1><p class="err">{msg}</p><a class="btn ghost" href="/s/{}">Try again</a>"#, esc(&id)));
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        return r;
    }
    s.fails.lock().map(|mut m| m.remove(&id)).ok();
    let tok = proto::random_token();
    s.sessions.lock().map(|mut m| m.insert(proto::sha256_hex(tok.as_bytes()), (id.clone(), now() + SESSION_HOURS * 3600))).ok();
    if let Ok(mut ls) = s.links.lock() {
        for x in ls.iter_mut().filter(|x| x.id == id) {
            x.downloads += 1;
        }
    }
    s.save_links();
    let mut r = Redirect::to(&format!("/s/{id}")).into_response();
    *r.status_mut() = StatusCode::SEE_OTHER;
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!("hb_{id}={tok}; Path=/s/{id}; Max-Age={}; HttpOnly; Secure; SameSite=Strict", SESSION_HOURS * 3600))
            .unwrap_or(HeaderValue::from_static("")),
    );
    r
}

async fn share_code(State(s): St, AxPath(id): AxPath<String>) -> Response {
    let Some(l) = get_link(&s, &id) else { return gone() };
    let Some(email) = l.email.clone() else { return gone() };
    let recent = s.codes.lock().map(|m| m.get(&id).map(|(_, exp, _)| *exp - CODE_MINUTES * 60 + 60 > now()).unwrap_or(false)).unwrap_or(false);
    if !recent {
        let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
        s.codes.lock().map(|mut m| m.insert(id.clone(), (proto::sha256_hex(code.as_bytes()), now() + CODE_MINUTES * 60, 0))).ok();
        if let Err(e) = send_code(&s.cfg.smtp, &email, &code).await {
            eprintln!("email code failed: {e}");
            return page("Couldn't send", "<h1>Couldn't send the code</h1><p class=\"err\">The server couldn't send email right now.</p>");
        }
    }
    page(
        "Code sent",
        &format!(
            r#"<h1>Check your email</h1><p>A 6-digit code was sent to {}. It works for {CODE_MINUTES} minutes.</p><a class="btn" href="/s/{}">Enter the code</a>"#,
            esc(&mask_email(&email)),
            esc(&id)
        ),
    )
}

async fn send_code(smtp: &Smtp, to: &str, code: &str) -> Result<(), String> {
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    let msg = Message::builder()
        .from(smtp.from.parse().map_err(|e: lettre::address::AddressError| e.to_string())?)
        .to(to.parse().map_err(|e: lettre::address::AddressError| e.to_string())?)
        .subject("Your HomeBox code")
        .body(format!("Your code to open the shared item is {code}.\nIt works for {CODE_MINUTES} minutes. If you didn't ask for it, ignore this email."))
        .map_err(|e| e.to_string())?;
    let builder = if smtp.port == 587 {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
    }
    .map_err(|e| e.to_string())?;
    let t = builder
        .port(if smtp.port == 0 { 465 } else { smtp.port })
        .credentials(lettre::transport::smtp::authentication::Credentials::new(smtp.user.clone(), smtp.pass.clone()))
        .build();
    t.send(msg).await.map(|_| ()).map_err(|e| e.to_string())
}

async fn share_download(State(s): St, AxPath(id): AxPath<String>, Query(q): Query<SubQ>, headers: HeaderMap) -> Response {
    let Some(l) = get_link(&s, &id) else { return gone() };
    if !session_ok(&s, &id, &headers) {
        return Redirect::to(&format!("/s/{id}")).into_response();
    }
    let Some((p, rel)) = share_target(&s, &l, &q.p) else { return gone() };
    let name = rel.rsplit('/').next().unwrap_or("file").to_string();
    let r = send_file(&p, &headers, Some(&name)).await;
    count_out(&s, &r);
    s.stats.event(format!("Someone opened the share link for {name}"));
    r
}

#[allow(dead_code)]
fn method_is(m: &Method, x: Method) -> bool {
    *m == x
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_range("bytes=50-", 100), Some((50, 99)));
        assert_eq!(parse_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_range("bytes=100-", 100), None);
        let md = parse_metadata("path cGhvdG9zL2EuanBn,mtime MTIz");
        assert_eq!(md["path"], "photos/a.jpg");
        assert_eq!(md["mtime"], "123");
    }
}
