//! Make share links open from anywhere without opening a port: the server
//! computer starts an *outgoing* tunnel and the tunnel service forwards visitors
//! to the share pages (and only those) on this computer.
//!
//! - Tailscale Funnel (preferred): a fixed address like `https://mac-mini.tail1234.ts.net`;
//!   the encryption ends on this computer, so Tailscale can't read the files.
//! - Cloudflare quick tunnel (when Tailscale isn't set up): works without an
//!   account, but its `trycloudflare.com` address changes when it restarts, and
//!   Cloudflare decrypts the traffic on its way through.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Tailscale,
    Cloudflare,
}

impl Provider {
    pub fn name(self) -> &'static str {
        match self {
            Provider::Tailscale => "Tailscale Funnel",
            Provider::Cloudflare => "Cloudflare Tunnel",
        }
    }
}

fn first_existing(paths: &[&str]) -> Option<PathBuf> {
    paths.iter().map(PathBuf::from).find(|p| p.exists())
}

pub fn tailscale_path() -> Option<PathBuf> {
    first_existing(&[
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
        "/usr/bin/tailscale",
    ])
}

pub fn cloudflared_path() -> Option<PathBuf> {
    first_existing(&["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "/usr/bin/cloudflared"])
}

/// Which tunnel this computer can use, best first.
pub fn available() -> Vec<Provider> {
    let mut v = vec![];
    if tailscale_path().is_some() {
        v.push(Provider::Tailscale);
    }
    if cloudflared_path().is_some() {
        v.push(Provider::Cloudflare);
    }
    v
}

/// Run a command and give up after `limit`.
fn run(cmd: &mut Command, limit: Duration) -> Result<(bool, String), String> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(st) => {
                let out = child.wait_with_output().map_err(|e| e.to_string())?;
                let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                return Ok((st.success(), text));
            }
            None if start.elapsed() > limit => {
                let _ = child.kill();
                return Err("The tunnel program didn't answer in time".into());
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// This computer's Tailscale name (`mac-mini.tail1234.ts.net`), when signed in.
pub fn tailscale_name() -> Result<String, String> {
    let ts = tailscale_path().ok_or("Tailscale isn't installed")?;
    let (_, out) = run(Command::new(ts).args(["status", "--json"]), Duration::from_secs(10))?;
    let v: serde_json::Value = serde_json::from_str(&out).map_err(|_| "Open Tailscale and sign in first".to_string())?;
    if v["BackendState"].as_str() != Some("Running") {
        return Err("Open Tailscale and sign in first".into());
    }
    let name = v["Self"]["DNSName"].as_str().unwrap_or("").trim_end_matches('.').to_string();
    if name.is_empty() {
        return Err("Tailscale has no name for this computer yet".into());
    }
    Ok(name)
}

/// A running tunnel and the public address it gave.
pub struct Tunnel {
    pub provider: Provider,
    pub url: String,
    child: Option<Child>,
}

impl Tunnel {
    /// Start a tunnel to `http://127.0.0.1:{port}` (the share pages only).
    pub fn start(provider: Provider, port: u16) -> Result<Tunnel, String> {
        match provider {
            Provider::Tailscale => {
                let ts = tailscale_path().ok_or("Tailscale isn't installed")?;
                let name = tailscale_name()?;
                // Clear anything left from an earlier run, then run Funnel as our own
                // child process: it ends when HomeBox Server stops.
                let _ = run(Command::new(&ts).args(["funnel", "reset"]), Duration::from_secs(10));
                let target = format!("http://127.0.0.1:{port}");
                let mut child = Command::new(&ts)
                    .args(["funnel", &target])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| e.to_string())?;
                let out: Arc<Mutex<String>> = Default::default();
                for pipe in [child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)].into_iter().flatten() {
                    let o = out.clone();
                    std::thread::spawn(move || {
                        for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                            if let Ok(mut o) = o.lock() {
                                o.push_str(&line);
                                o.push('\n');
                            }
                        }
                    });
                }
                let start = Instant::now();
                loop {
                    let text = out.lock().map(|o| o.clone()).unwrap_or_default();
                    if let Ok(Some(_)) = child.try_wait() {
                        let link = text.split_whitespace().find(|w| w.starts_with("https://login.tailscale.com")).unwrap_or("");
                        return Err(if link.is_empty() {
                            format!("Tailscale Funnel couldn't start: {}", text.trim())
                        } else {
                            format!("Allow Funnel for this computer once at {link}, then try again")
                        });
                    }
                    if text.to_lowercase().contains("not enabled") {
                        let _ = child.kill();
                        let link = text.split_whitespace().find(|w| w.starts_with("https://login.tailscale.com")).unwrap_or("the Tailscale admin page");
                        return Err(format!("Allow Funnel for this computer once at {link}, then try again"));
                    }
                    if text.contains("Available on the internet") || start.elapsed() > Duration::from_secs(8) {
                        return Ok(Tunnel { provider, url: format!("https://{name}"), child: Some(child) });
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            Provider::Cloudflare => {
                let cf = cloudflared_path().ok_or("cloudflared isn't installed")?;
                let mut child = Command::new(cf)
                    .args(["tunnel", "--no-autoupdate", "--url", &format!("http://127.0.0.1:{port}")])
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| e.to_string())?;
                let stderr = child.stderr.take().ok_or("no output from cloudflared")?;
                let found: Arc<Mutex<Option<String>>> = Default::default();
                let f2 = found.clone();
                // Keep reading its output for as long as it runs (so it never blocks).
                std::thread::spawn(move || {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if let Some(i) = line.find("https://") {
                            let url: String = line[i..].chars().take_while(|c| !c.is_whitespace() && *c != '|').collect();
                            if url.ends_with(".trycloudflare.com") {
                                if let Ok(mut f) = f2.lock() {
                                    f.get_or_insert(url);
                                }
                            }
                        }
                    }
                });
                let start = Instant::now();
                loop {
                    if let Some(url) = found.lock().ok().and_then(|f| f.clone()) {
                        return Ok(Tunnel { provider, url, child: Some(child) });
                    }
                    if let Ok(Some(_)) = child.try_wait() {
                        return Err("cloudflared stopped; check the internet connection".into());
                    }
                    if start.elapsed() > Duration::from_secs(40) {
                        let _ = child.kill();
                        return Err("Cloudflare didn't give an address in time".into());
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    pub fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if self.provider == Provider::Tailscale {
            if let Some(ts) = tailscale_path() {
                let _ = run(Command::new(ts).args(["funnel", "reset"]), Duration::from_secs(10));
            }
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
        }
    }
}
