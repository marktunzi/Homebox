//! Settings saved between runs.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Only for tests: sync with this local folder instead of a HomeBox server.
    pub custom_remote_path: String,
    /// Folder on this Mac that is kept in sync.
    pub local_folder: String,
    /// Name used in conflicted copies, e.g. "Mark's MacBook".
    pub device_name: String,
    /// Top-level folders that stay on the NAS only (selective sync).
    pub excluded_folders: Vec<String>,
    /// The HomeBox server's address as typed (e.g. `unas.example.com` or `192.168.1.5:8443`).
    pub server_address: String,
    /// The account this Mac is signed in with (empty when signed out).
    pub server_user: String,
    /// The server's certificate fingerprint, remembered at the first sign-in.
    pub server_fp: String,
    /// The server's peer-to-peer ID; with it the app connects from anywhere
    /// without open ports, always the same way.
    pub server_node: String,
    /// Addresses the server reported (home first, then outside), and its port.
    pub server_hosts: Vec<String>,
    pub server_port: u16,
    pub server_name: String,
    pub server_owner: bool,
    /// Seconds between scans.
    pub interval_secs: u64,
    /// Show a notification-style entry for every change (activity list always records them).
    pub notify_changes: bool,
}

impl Default for Settings {
    fn default() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
        Settings {
            custom_remote_path: String::new(),
            local_folder: home.join("HomeBox").to_string_lossy().to_string(),
            device_name: default_device_name(),
            excluded_folders: vec![],
            server_address: String::new(),
            server_user: String::new(),
            server_fp: String::new(),
            server_node: String::new(),
            server_hosts: vec![],
            server_port: 8443,
            server_name: String::new(),
            server_owner: false,
            interval_secs: 10,
            notify_changes: true,
        }
    }
}


fn default_device_name() -> String {
    let out = std::process::Command::new("scutil").args(["--get", "ComputerName"]).output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "This Mac".into()
}

impl Settings {
    /// Syncing goes through the HomeBox server (the normal case); a fixed folder
    /// path is only used for testing.
    pub fn uses_server(&self) -> bool {
        self.custom_remote_path.trim().is_empty()
    }

    /// Key under which this account's device token is kept.
    pub fn token_key(&self) -> String {
        format!("{}@{}", self.server_user, self.server_address.trim())
    }

    /// Everything needed to reach the server as the signed-in account.
    pub fn pairing(&self) -> Option<crate::proto::Pairing> {
        if self.server_user.is_empty() {
            return None;
        }
        let token = token_get(&self.token_key())?;
        if !self.server_node.is_empty() {
            // Always the same encrypted peer-to-peer connection, at home and away.
            return Some(crate::proto::Pairing { v: 1, name: self.server_name.clone(), token, node: self.server_node.clone(), ..Default::default() });
        }
        if self.server_fp.is_empty() {
            return None;
        }
        let (host, port) = crate::net::parse_address(&self.server_address)?;
        Some(crate::proto::Pairing { v: 1, name: self.server_name.clone(), hosts: vec![host], port, fp: self.server_fp.clone(), token, node: String::new() })
    }

    pub fn signed_in(&self) -> bool {
        self.pairing().is_some()
    }

    pub fn is_configured(&self) -> bool {
        if self.uses_server() {
            return self.signed_in();
        }
        true
    }

    /// Only for tests: the folder used instead of a server.
    pub fn remote_root(&self) -> PathBuf {
        PathBuf::from(self.custom_remote_path.trim())
    }

    pub fn local_root(&self) -> PathBuf {
        PathBuf::from(self.local_folder.trim())
    }

    pub fn nas_label(&self) -> String {
        if self.uses_server() {
            if self.server_user.is_empty() {
                return "Not signed in".into();
            }
            let name = if !self.server_name.is_empty() {
                self.server_name.clone()
            } else if crate::net::looks_like_server_id(&self.server_address) {
                "HomeBox server".to_string()
            } else {
                self.server_address.trim().to_string()
            };
            return format!("{} on {name}", self.server_user);
        }
        self.custom_remote_path.trim().to_string()
    }
}

pub fn data_dir() -> PathBuf {
    if let Ok(over) = std::env::var("HOMEBOX_DATA_DIR") {
        let d = PathBuf::from(over);
        let _ = std::fs::create_dir_all(&d);
        return d;
    }
    let d = dirs::data_dir().unwrap_or_else(|| PathBuf::from("/tmp")).join("HomeBox");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn load() -> Settings {
    let p = data_dir().join("settings.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save(s: &Settings) {
    let p = data_dir().join("settings.json");
    if let Ok(j) = serde_json::to_string_pretty(s) {
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, j).is_ok() {
            let _ = std::fs::rename(tmp, p);
        }
    }
}

// ------------------------------------------------------------------ device token
//
// The token a server gives this Mac at sign-in is kept in the macOS keychain
// (in a private file when HOMEBOX_DATA_DIR is set, for tests).

fn token_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, Option<String>>> {
    static C: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Option<String>>>> = std::sync::OnceLock::new();
    C.get_or_init(Default::default)
}

const KEYCHAIN_SERVICE: &str = "HomeBox";

fn token_file(key: &str) -> PathBuf {
    data_dir().join(format!("token-{}", &crate::proto::sha256_hex(key.as_bytes())[..16]))
}

fn use_keychain() -> bool {
    cfg!(target_os = "macos") && std::env::var("HOMEBOX_DATA_DIR").is_err()
}

pub fn token_get(key: &str) -> Option<String> {
    if let Some(v) = token_cache().lock().ok().and_then(|c| c.get(key).cloned()) {
        return v;
    }
    let v = if use_keychain() {
        keychain_get(key)
    } else {
        std::fs::read_to_string(token_file(key)).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    if let Ok(mut c) = token_cache().lock() {
        c.insert(key.to_string(), v.clone());
    }
    v
}

pub fn token_set(key: &str, token: &str) -> Result<(), String> {
    if use_keychain() {
        keychain_set(key, token)?;
    } else {
        let p = token_file(key);
        std::fs::write(&p, token).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
    }
    if let Ok(mut c) = token_cache().lock() {
        c.insert(key.to_string(), Some(token.to_string()));
    }
    Ok(())
}

pub fn token_delete(key: &str) {
    if use_keychain() {
        keychain_delete(key);
    } else {
        let _ = std::fs::remove_file(token_file(key));
    }
    if let Ok(mut c) = token_cache().lock() {
        c.insert(key.to_string(), None);
    }
}

#[cfg(target_os = "macos")]
fn keychain_get(key: &str) -> Option<String> {
    security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, key).ok().and_then(|b| String::from_utf8(b).ok())
}
#[cfg(target_os = "macos")]
fn keychain_set(key: &str, token: &str) -> Result<(), String> {
    security_framework::passwords::set_generic_password(KEYCHAIN_SERVICE, key, token.as_bytes()).map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn keychain_delete(key: &str) {
    let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, key);
}
#[cfg(not(target_os = "macos"))]
fn keychain_get(_key: &str) -> Option<String> {
    None
}
#[cfg(not(target_os = "macos"))]
fn keychain_set(_key: &str, _token: &str) -> Result<(), String> {
    Err("no keychain".into())
}
#[cfg(not(target_os = "macos"))]
fn keychain_delete(_key: &str) {}
