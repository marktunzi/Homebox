//! Runs the real server on localhost and syncs through it, over HTTP/3 and over TCP.
use homebox::config::Settings;
use homebox::net::{HttpRemote, NewLinkReq};
use homebox::proto::Pairing;
use homebox::server::Credentials;
use homebox::remote::Remote;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn start_server(port: u16) -> (PathBuf, PathBuf, Pairing) {
    let t = std::env::temp_dir().join(format!("hb-e2e-{port}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&t);
    let (data, root) = (t.join("data"), t.join("nas"));
    fs::create_dir_all(&root).unwrap();
    let mut c = homebox::server::Config::default();
    c.root = root.to_string_lossy().to_string();
    c.port = port;
    c.share_port = port + 1000;
    c.public_host = "127.0.0.1".into();
    homebox::server::save_config(&data, &c).unwrap();
    let d2 = data.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(homebox::server::run(d2)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(800));

    // Sign up: the first account owns the server and is signed in at once.
    let code = homebox::server::setup_code(&data);
    let creds = |u: &str, pw: &str| Credentials { username: u.into(), password: pw.into(), device: "test".into(), setup_code: code.clone() };
    // Without the setup code nobody can claim a new server.
    let mut probe = homebox::net::first_contact(&format!("127.0.0.1:{port}")).unwrap();
    assert!(probe.account(true, &Credentials { username: "intruder".into(), password: "a long password".into(), device: "x".into(), setup_code: String::new() }).is_err());
    let mut first = homebox::net::first_contact(&format!("127.0.0.1:{port}")).unwrap();
    let short = first.account(true, &creds("mark", "short"));
    assert!(short.is_err(), "short passwords are refused");
    let (reply, fp) = first.account(true, &creds("mark", "a long password")).unwrap();
    assert!(reply.owner && !reply.pending);
    let token = reply.token.unwrap();
    assert_eq!(fp.len(), 64);
    let p = Pairing { v: 1, name: "test".into(), hosts: vec!["127.0.0.1".into()], port, fp: fp.clone(), token, node: String::new() };

    // A second account waits for the owner's approval.
    let (r2, _) = first.account(true, &creds("anna", "another long one")).unwrap();
    assert!(r2.pending && r2.token.is_none());
    let mut owner = HttpRemote::new(p.clone()).unwrap();
    assert_eq!(owner.me().unwrap().username, "mark");
    assert!(owner.users().unwrap().iter().any(|u| u.name == "anna" && !u.approved));
    let (r3, _) = first.account(false, &creds("anna", "another long one")).unwrap();
    assert!(r3.pending, "can't sign in before approval");
    owner.approve("anna").unwrap();
    let (r4, _) = first.account(false, &creds("anna", "another long one")).unwrap();
    assert!(r4.token.is_some());
    assert!(first.account(false, &creds("anna", "wrong password!!")).is_err());

    // Anna's files are separate from Mark's.
    let pa = Pairing { token: r4.token.unwrap(), ..p.clone() };
    let mut anna = HttpRemote::new(pa).unwrap();
    anna.mkdir("Private").unwrap();
    assert!(root.join("anna/Private").is_dir());
    assert!(owner.stat("Private").is_none());
    (t, root.join("mark"), p)
}

#[test]
fn sync_over_http3_and_tcp() {
    std::env::set_var("HOMEBOX_DATA_DIR", std::env::temp_dir().join(format!("hb-e2e-app-{}", std::process::id())));
    let (t, root, p) = start_server(18443);

    // Direct API: HTTP/3 first.
    let mut r = HttpRemote::new(p.clone()).unwrap();
    r.connect().unwrap();
    assert!(r.transport.contains("HTTP/3"), "transport: {}", r.transport);

    // Upload a file bigger than one tus piece (8 MiB) and read it back with Range resume.
    let src = t.join("big.bin");
    let data: Vec<u8> = (0..(9 * 1024 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
    fs::write(&src, &data).unwrap();
    let meta = homebox::proto::Meta::of(&fs::metadata(&src).unwrap());
    let mut prog = |_: u64, _: u64| {};
    let rm = r.upload("Videos/big.bin", &src, meta, &mut prog).unwrap();
    assert_eq!(rm.size, data.len() as u64);
    assert_eq!(fs::read(root.join("Videos/big.bin")).unwrap(), data);

    // A half-finished download continues from where it stopped.
    let dst = t.join(".homebox-tmp-big.bin");
    fs::write(&dst, &data[..1_000_000]).unwrap();
    fs::write(dst.with_extension("homebox-part"), rm.mtime.to_string()).unwrap();
    let got = r.download("Videos/big.bin", &dst, Some(rm), &mut prog).unwrap();
    assert_eq!(got.size, data.len() as u64);
    assert_eq!(fs::read(&dst).unwrap(), data);

    // Share links: create, list, turn off. Short passwords are refused.
    let bad = r.create_link(&NewLinkReq { path: "Videos/big.bin".into(), expires_hours: Some(24), password: "short".into(), email: None });
    assert!(bad.is_err());
    let link = r
        .create_link(&NewLinkReq { path: "Videos/big.bin".into(), expires_hours: Some(24), password: "correct horse".into(), email: None })
        .unwrap();
    assert!(link.url.contains("/s/"));
    assert_eq!(r.links().unwrap().len(), 1);
    r.revoke_link(&link.id).unwrap();
    assert!(r.links().unwrap()[0].revoked);

    // A wrong token is refused.
    let mut bad_p = p.clone();
    bad_p.token = homebox::proto::random_token();
    let mut bad_r = HttpRemote::new(bad_p).unwrap();
    assert!(bad_r.connect().is_err());

    // TCP fallback works the same.
    let mut tcp = HttpRemote::new(p.clone()).unwrap();
    tcp.tcp_only = true;
    tcp.connect().unwrap();
    assert!(tcp.transport.contains("TCP"), "transport: {}", tcp.transport);
    let listed = tcp.list(&[]).unwrap();
    assert!(listed.contains_key("Videos/big.bin"));
    assert!(tcp.delete("Videos/big.bin", false).unwrap());
    assert!(tcp.stat("Videos/big.bin").is_none());

    // Full two-way sync through the server.
    let local = t.join("mac");
    fs::create_dir_all(local.join("Docs")).unwrap();
    fs::write(local.join("Docs/note.txt"), "from mac").unwrap();
    fs::write(root.join("from-nas.txt"), "from nas").unwrap();
    let mut s = Settings::default();
    s.local_folder = local.to_string_lossy().to_string();
    s.server_address = "127.0.0.1:18443".into();
    s.server_user = "mark".into();
    s.server_fp = p.fp.clone();
    homebox::config::token_set(&s.token_key(), &p.token).unwrap();
    s.device_name = "Test Mac".into();
    let status: homebox::sync::Shared = Default::default();
    let tx = homebox::sync::spawn(s, status.clone());
    let mut ok = false;
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(250));
        if root.join("Docs/note.txt").exists() && local.join("from-nas.txt").exists() {
            ok = true;
            break;
        }
    }
    let _ = tx.send(homebox::sync::Command::Quit);
    assert!(ok, "status: {:?}", status.lock().unwrap().phase);
    assert_eq!(fs::read_to_string(root.join("Docs/note.txt")).unwrap(), "from mac");
    assert_eq!(fs::read_to_string(local.join("from-nas.txt")).unwrap(), "from nas");
    let _ = fs::remove_dir_all(&t);
}

/// Reaching the server by its Server ID only (peer-to-peer QUIC, no open ports).
/// Needs internet access for address lookup and the relay.
#[test]
fn reach_by_server_id() {
    std::env::set_var("HOMEBOX_DATA_DIR", std::env::temp_dir().join(format!("hb-e2e-p2p-{}", std::process::id())));
    let (t, root, p) = start_server(18447);
    let data = t.join("data");
    let id = homebox::server::server_id(&data).unwrap();
    // Found on the home network by broadcast.
    let found = homebox::server::discover(Duration::from_millis(1200));
    // (Both test servers share this process; only one can answer on the discovery port.)
    assert!(!found.is_empty(), "no server found on the network");
    let mut r = HttpRemote::new(Pairing { node: id.clone(), token: p.token.clone(), ..Default::default() }).unwrap();
    r.connect().unwrap();
    assert!(r.transport.contains("peer-to-peer"));
    assert_eq!(r.me().unwrap().node, id);
    r.mkdir("ViaP2P").unwrap();
    assert!(root.join("ViaP2P").is_dir());
    let _ = fs::remove_dir_all(&t);
}
