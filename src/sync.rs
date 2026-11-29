//! The two-way sync engine: keeps a folder on this Mac and a folder on the NAS
//! the same, using a record of the last synced state to tell edits from deletes.
//! The NAS side is either a mounted share or the HomeBox server (see remote.rs).
//! Rules are in MECHANICS.md.

use crate::config::{self, Settings};
pub use crate::proto::Meta;
use crate::remote::{rel_to_path, unique, FsRemote, Remote};
use crate::rules;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Content hash block size (4 MiB). Estimated, see MECHANICS.md.
const HASH_BLOCK: usize = 4 * 1024 * 1024;
const MAX_ACTIVITY: usize = 300;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct BaseEntry {
    dir: bool,
    local: Meta,
    remote: Meta,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    NotSetUp,
    Connecting,
    Offline(String),
    Indexing,
    Syncing,
    UpToDate,
    Paused,
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Uploaded,
    Downloaded,
    DeletedOnNas,
    MovedToTrash,
    Conflict,
    FolderCreated,
    Note,
}

#[derive(Clone, Debug)]
pub struct Activity {
    pub when: DateTime<Local>,
    pub path: String,
    pub kind: Kind,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct Transfer {
    pub path: String,
    pub upload: bool,
    pub done: u64,
    pub total: u64,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub phase: Phase,
    pub remaining: usize,
    pub transfer: Option<Transfer>,
    pub activity: VecDeque<Activity>,
    pub issues: Vec<Issue>,
    pub last_sync: Option<DateTime<Local>>,
    pub paused_until: Option<DateTime<Local>>,
    pub paused: bool,
    pub file_count: usize,
    pub total_bytes: u64,
    pub nas_free: Option<u64>,
    pub unread: usize,
    /// Changes on this Mac waiting while the NAS can't be reached.
    pub pending: usize,
    /// How the NAS is reached right now (share, HTTP/3, HTTPS over TCP).
    pub transport: String,
}

impl Default for Status {
    fn default() -> Self {
        Status {
            phase: Phase::NotSetUp,
            remaining: 0,
            transfer: None,
            activity: VecDeque::new(),
            issues: vec![],
            last_sync: None,
            paused_until: None,
            paused: false,
            file_count: 0,
            total_bytes: 0,
            nas_free: None,
            unread: 0,
            pending: 0,
            transport: String::new(),
        }
    }
}

pub type Shared = Arc<Mutex<Status>>;

pub enum Command {
    SyncNow,
    Pause(Option<DateTime<Local>>),
    Resume,
    Settings(Settings),
    Quit,
}

struct Plan {
    rel: String,
    action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    Upload,
    Download,
    MkdirRemote,
    MkdirLocal,
    DeleteRemote,
    DeleteLocal,
    Compare, // both sides new or both changed: same content → record, else conflict
    Record,
    Forget,
}

/// The NAS side for these settings.
pub fn make_remote(s: &Settings) -> Result<Box<dyn Remote>, String> {
    if s.uses_server() {
        let p = s.pairing().ok_or("Not signed in to a HomeBox server")?;
        Ok(Box::new(crate::net::HttpRemote::new(p)?))
    } else {
        Ok(Box::new(FsRemote::new(s.clone())))
    }
}

pub struct Engine {
    settings: Settings,
    status: Shared,
    rx: Receiver<Command>,
    base: HashMap<String, BaseEntry>,
    remote: Option<Box<dyn Remote>>,
    remote_err: Option<String>,
}

pub fn spawn(settings: Settings, status: Shared) -> Sender<Command> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("sync".into())
        .spawn(move || {
            let mut e = Engine::new(settings, status, rx);
            e.run();
        })
        .expect("sync thread");
    tx
}

/// Same file state: directories always match; files match on size and time
/// (to the second, since network shares round times).
fn same(a: &Meta, b: &Meta) -> bool {
    if a.dir != b.dir {
        return false;
    }
    a.dir || (a.size == b.size && (a.mtime.div_euclid(1_000_000_000) == b.mtime.div_euclid(1_000_000_000)))
}

pub fn content_hash(p: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = fs::File::open(p)?;
    let mut outer = Sha256::new();
    let mut buf = vec![0u8; HASH_BLOCK];
    loop {
        let mut filled = 0;
        while filled < HASH_BLOCK {
            let n = f.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        outer.update(Sha256::digest(&buf[..filled]));
        if filled < HASH_BLOCK {
            break;
        }
    }
    Ok(outer.finalize().into())
}

fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn parent_rel(rel: &str) -> Option<&str> {
    rel.rsplit_once('/').map(|(a, _)| a)
}

fn local_meta(p: &Path) -> Result<Meta, String> {
    fs::metadata(p).map(|m| Meta::of(&m)).map_err(|e| e.to_string())
}

fn set_mtime(p: &Path, mtime: i64) {
    let ft = filetime::FileTime::from_unix_time(mtime.div_euclid(1_000_000_000), mtime.rem_euclid(1_000_000_000) as u32);
    let _ = filetime::set_file_mtime(p, ft);
}

impl Engine {
    fn new(settings: Settings, status: Shared, rx: Receiver<Command>) -> Engine {
        let mut e = Engine { settings, status, rx, base: HashMap::new(), remote: None, remote_err: None };
        e.base = e.load_base();
        e.rebuild_remote();
        e
    }

    fn rebuild_remote(&mut self) {
        if !self.settings.is_configured() {
            self.remote = None;
            self.remote_err = None;
            return;
        }
        match make_remote(&self.settings) {
            Ok(r) => {
                self.remote = Some(r);
                self.remote_err = None;
            }
            Err(e) => {
                self.remote = None;
                self.remote_err = Some(e);
            }
        }
    }

    fn base_path(&self) -> PathBuf {
        let key = format!("{}|{}|HomeBox", self.settings.local_root().display(), self.settings.nas_label());
        let h = Sha256::digest(key.as_bytes());
        let tag: String = h.iter().take(6).map(|b| format!("{b:02x}")).collect();
        config::data_dir().join(format!("state-{tag}.json"))
    }

    fn load_base(&self) -> HashMap<String, BaseEntry> {
        fs::read_to_string(self.base_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    fn save_base(&self) {
        let p = self.base_path();
        if let Ok(j) = serde_json::to_string(&self.base) {
            let tmp = p.with_extension("json.tmp");
            if fs::write(&tmp, j).is_ok() {
                let _ = fs::rename(tmp, p);
            }
        }
    }

    fn st<F: FnOnce(&mut Status)>(&self, f: F) {
        if let Ok(mut s) = self.status.lock() {
            f(&mut s);
        }
    }

    fn log(&self, path: &str, kind: Kind, size: u64) {
        self.st(|s| {
            s.activity.push_front(Activity { when: Local::now(), path: path.to_string(), kind, size });
            s.activity.truncate(MAX_ACTIVITY);
            s.unread += 1;
        });
    }

    fn issue(&self, path: &str, message: String) {
        self.st(|s| {
            if !s.issues.iter().any(|i| i.path == path && i.message == message) {
                s.issues.push(Issue { path: path.to_string(), message });
            }
        });
    }

    fn is_paused(&self) -> bool {
        let mut paused = false;
        self.st(|s| {
            if let Some(u) = s.paused_until {
                if Local::now() >= u {
                    s.paused_until = None;
                    s.paused = false;
                }
            }
            paused = s.paused;
        });
        paused
    }

    /// Handle a command. Returns false when the app is quitting.
    fn handle(&mut self, c: Command) -> bool {
        match c {
            Command::Quit => return false,
            Command::SyncNow => {}
            Command::Pause(until) => self.st(|s| {
                s.paused = true;
                s.paused_until = until;
                s.phase = Phase::Paused;
                s.transfer = None;
            }),
            Command::Resume => self.st(|s| {
                s.paused = false;
                s.paused_until = None;
            }),
            Command::Settings(new) => {
                let old_key = self.base_path();
                let old_conn = (self.settings.uses_server(), self.settings.token_key(), self.settings.server_fp.clone());
                let newly_excluded: Vec<String> =
                    new.excluded_folders.iter().filter(|f| !self.settings.excluded_folders.contains(f)).cloned().collect();
                self.settings = new;
                let new_conn = (self.settings.uses_server(), self.settings.token_key(), self.settings.server_fp.clone());
                if old_conn != new_conn || self.remote.is_none() || !self.settings.uses_server() {
                    // The mounted-share side reads its paths from the settings, so it is
                    // always rebuilt; the server connection only when it changed.
                    self.rebuild_remote();
                }
                if old_key != self.base_path() {
                    self.base = self.load_base();
                    self.st(|s| s.issues.clear());
                } else {
                    for f in newly_excluded {
                        self.apply_exclusion(&f);
                    }
                }
            }
        }
        true
    }

    /// A folder was unticked: forget its synced state. Its copy on this Mac is
    /// removed by `cleanup_excluded` once the NAS is reachable and holds every file.
    fn apply_exclusion(&mut self, folder: &str) {
        let prefix = format!("{folder}/");
        self.base.retain(|k, _| k != folder && !k.starts_with(&prefix));
        self.save_base();
    }

    fn progress(&self, rel: &str, upload: bool, total: u64) -> impl FnMut(u64, u64) {
        let status = self.status.clone();
        let path = rel.to_string();
        if let Ok(mut s) = status.lock() {
            s.transfer = Some(Transfer { path: path.clone(), upload, done: 0, total });
        }
        move |done, total| {
            if let Ok(mut s) = status.lock() {
                s.transfer = Some(Transfer { path: path.clone(), upload, done, total });
            }
        }
    }

    /// For each unticked folder still on this Mac: make sure every file in it is
    /// on the NAS (missing ones are uploaded, differing ones are uploaded as a
    /// conflicted copy), then move the Mac's copy to the Trash.
    fn cleanup_excluded(&mut self, remote: &mut dyn Remote, lroot: &Path) {
        for folder in self.settings.excluded_folders.clone() {
            let local = rel_to_path(lroot, &folder);
            if !local.is_dir() {
                continue;
            }
            let mut ok = true;
            for entry in walkdir::WalkDir::new(&local).min_depth(1).into_iter().filter_map(|e| e.ok()) {
                if !entry.file_type().is_file() {
                    continue;
                }
                let Ok(sub) = entry.path().strip_prefix(lroot) else { continue };
                let rel = sub.to_string_lossy().replace('\\', "/");
                if rel.split('/').any(rules::is_unsynced) {
                    continue;
                }
                let lp = entry.path().to_path_buf();
                let Ok(lm) = local_meta(&lp) else {
                    ok = false;
                    continue;
                };
                let rm = remote.stat(&rel);
                let identical = match rm {
                    Some(rm) if same(&lm, &rm) => true,
                    Some(rm) if rm.size == lm.size => matches!((content_hash(&lp), remote.hash(&rel)), (Ok(a), Ok(b)) if a == b),
                    _ => false,
                };
                if identical {
                    continue;
                }
                let target = if rm.is_none() {
                    rel.clone()
                } else {
                    match self.free_conflict_name(&rel, |c| remote.stat(c).is_some()) {
                        Ok(n) => n,
                        Err(_) => {
                            ok = false;
                            continue;
                        }
                    }
                };
                let mut prog = self.progress(&target, true, lm.size);
                match remote.upload(&target, &lp, lm, &mut prog) {
                    Ok(_) => self.log(&target, if rm.is_none() { Kind::Uploaded } else { Kind::Conflict }, lm.size),
                    Err(e) => {
                        ok = false;
                        self.issue(&rel, e);
                    }
                }
            }
            self.st(|s| s.transfer = None);
            if ok {
                if move_to_trash(&local).is_ok() {
                    self.log(&folder, Kind::Note, 0);
                }
            } else {
                self.issue(&folder, "Kept on this Mac: some files couldn't be copied to the NAS yet".into());
            }
        }
    }

    /// Count changes on this Mac that are waiting for the NAS.
    fn count_pending(&mut self) -> usize {
        let root = self.settings.local_root();
        let excluded = self.settings.excluded_folders.clone();
        let Ok((l, skip)) = scan_local(&root, &excluded) else { return 0 };
        let changed = l.iter().filter(|(k, m)| !matches!(self.base.get(*k), Some(b) if same(m, &b.local))).count();
        changed + self.base.keys().filter(|k| !l.contains_key(*k) && !skip.contains(*k)).count()
    }

    fn run(&mut self) {
        loop {
            while let Ok(c) = self.rx.try_recv() {
                if !self.handle(c) {
                    return;
                }
            }
            self.cycle();
            let wait = Duration::from_secs(self.settings.interval_secs.clamp(2, 3600));
            match self.rx.recv_timeout(wait) {
                Ok(c) => {
                    if !self.handle(c) {
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    pub fn cycle(&mut self) {
        if !self.settings.is_configured() {
            self.st(|s| s.phase = Phase::NotSetUp);
            return;
        }
        if self.is_paused() {
            self.st(|s| s.phase = Phase::Paused);
            return;
        }
        if self.remote.is_none() {
            self.rebuild_remote();
        }
        let Some(mut remote) = self.remote.take() else {
            let msg = self.remote_err.clone().unwrap_or_else(|| "Not set up".into());
            self.st(|s| s.phase = Phase::Error(msg));
            return;
        };
        self.cycle_with(remote.as_mut());
        // Settings may have replaced the remote during the cycle; keep the newer one.
        if self.remote.is_none() {
            self.remote = Some(remote);
        }
    }

    fn cycle_with(&mut self, remote: &mut dyn Remote) {
        let local_root = self.settings.local_root();
        if fs::create_dir_all(&local_root).is_err() {
            self.st(|s| s.phase = Phase::Error(format!("Can't access {}", local_root.display())));
            return;
        }
        self.st(|s| s.phase = Phase::Connecting);
        if let Err(e) = remote.connect() {
            let pending = self.count_pending();
            self.st(|s| {
                s.phase = Phase::Offline(e);
                s.pending = pending;
                s.transfer = None;
                s.transport.clear();
            });
            return;
        }
        let transport = remote.describe();
        self.st(|s| {
            s.pending = 0;
            s.phase = Phase::Indexing;
            s.issues.clear();
            s.transport = transport;
        });

        let excluded = self.settings.excluded_folders.clone();
        let (l, lskip) = match scan_local(&local_root, &excluded) {
            Ok(v) => v,
            Err(e) => {
                self.st(|s| s.phase = Phase::Error(format!("Can't read your folder: {e}")));
                return;
            }
        };
        let (r, rskip) = match remote.list(&excluded) {
            Ok(v) => split_delayed(v),
            Err(e) => {
                self.st(|s| s.phase = Phase::Offline(e));
                return;
            }
        };

        // Safety: a side that suddenly looks empty is far more likely a mount
        // or disk problem than a person deleting everything.
        let synced = self.base.values().filter(|b| !b.dir).count();
        let lfiles = l.values().filter(|m| !m.dir).count();
        let rfiles = r.values().filter(|m| !m.dir).count();
        if synced >= 5 && (lfiles == 0 || rfiles == 0) && lfiles + rfiles > 0 {
            let side = if rfiles == 0 { "The NAS folder" } else { "Your folder" };
            self.st(|s| s.phase = Phase::Error(format!("{side} looks empty, so syncing stopped to keep your files safe")));
            return;
        }

        self.cleanup_excluded(remote, &local_root);
        let mut skip: BTreeSet<String> = lskip;
        skip.extend(rskip);
        let plans = self.plan(&l, &r, &skip);
        let total_work = plans.iter().filter(|p| !matches!(p.action, Action::Record | Action::Forget)).count();
        self.st(|s| {
            s.remaining = total_work;
            if total_work > 0 {
                s.phase = Phase::Syncing;
            }
        });

        let mut done = 0usize;
        let mut changed_base = false;
        for p in &plans {
            while let Ok(c) = self.rx.try_recv() {
                if !self.handle(c) {
                    self.save_base();
                    std::process::exit(0);
                }
            }
            if self.is_paused() {
                self.st(|s| {
                    s.phase = Phase::Paused;
                    s.transfer = None;
                });
                self.save_base();
                return;
            }
            match self.apply(remote, p, &l, &r, &local_root) {
                Err(e) => self.issue(&p.rel, e),
                Ok(()) => changed_base = true,
            }
            self.st(|s| s.transfer = None);
            if !matches!(p.action, Action::Record | Action::Forget) {
                done += 1;
                self.st(|s| s.remaining = total_work.saturating_sub(done));
            }
        }
        if changed_base {
            self.save_base();
        }

        let free = remote.free_space();
        let files = self.base.values().filter(|b| !b.dir).count();
        let bytes: u64 = self.base.values().filter(|b| !b.dir).map(|b| b.local.size).sum();
        self.st(|s| {
            s.transfer = None;
            s.remaining = 0;
            s.file_count = files;
            s.total_bytes = bytes;
            s.nas_free = free;
            s.last_sync = Some(Local::now());
            s.phase = if s.paused { Phase::Paused } else { Phase::UpToDate };
        });
    }

    fn plan(&self, l: &HashMap<String, Meta>, r: &HashMap<String, Meta>, skip: &BTreeSet<String>) -> Vec<Plan> {
        let mut keys: BTreeSet<&String> = BTreeSet::new();
        keys.extend(l.keys());
        keys.extend(r.keys());
        keys.extend(self.base.keys());
        let excluded = &self.settings.excluded_folders;
        let mut forward = vec![];
        let mut deletes = vec![];
        for k in keys {
            let top = k.split('/').next().unwrap_or("");
            if skip.contains(k) || rules::path_unsynced(k) || excluded.iter().any(|x| x == top) || crate::proto::safe_rel(k).as_deref() != Some(k.as_str()) {
                continue;
            }
            let lm = l.get(k);
            let rm = r.get(k);
            let b = self.base.get(k);
            let lchg = match (lm, b) {
                (Some(x), Some(b)) => !same(x, &b.local),
                (Some(_), None) => true,
                _ => false,
            };
            let rchg = match (rm, b) {
                (Some(x), Some(b)) => !same(x, &b.remote),
                (Some(_), None) => true,
                _ => false,
            };
            let action = match (lm, rm) {
                (Some(a), Some(c)) => {
                    if a.dir && c.dir {
                        Action::Record
                    } else if b.is_none() || (lchg && rchg) {
                        Action::Compare
                    } else if lchg {
                        Action::Upload
                    } else if rchg {
                        Action::Download
                    } else {
                        continue;
                    }
                }
                (Some(a), None) => {
                    if b.is_none() || lchg {
                        if a.dir { Action::MkdirRemote } else { Action::Upload }
                    } else {
                        Action::DeleteLocal
                    }
                }
                (None, Some(c)) => {
                    if b.is_none() || rchg {
                        if c.dir { Action::MkdirLocal } else { Action::Download }
                    } else {
                        Action::DeleteRemote
                    }
                }
                (None, None) => Action::Forget,
            };
            let p = Plan { rel: k.clone(), action };
            if matches!(action, Action::DeleteLocal | Action::DeleteRemote) {
                deletes.push(p);
            } else {
                forward.push(p);
            }
        }
        // Delete children before their folders.
        deletes.sort_by(|a, b| b.rel.cmp(&a.rel));
        forward.extend(deletes);
        forward
    }

    fn record(&mut self, rel: &str, local: Meta, remote: Meta) {
        self.base.insert(rel.to_string(), BaseEntry { dir: local.dir, local, remote });
    }

    /// Bring the NAS file `rel` to `dst` on this Mac through a temporary name.
    fn fetch(&self, remote: &mut dyn Remote, rel: &str, dst: &Path, expect: Option<Meta>) -> Result<Meta, String> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Couldn't create folder: {e}"))?;
        }
        let tmp = dst.with_file_name(format!(".homebox-tmp-{}", dst.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()));
        let mut prog = self.progress(rel, false, expect.map(|m| m.size).unwrap_or(0));
        // An interrupted download leaves `tmp` behind so the server side can continue it.
        let rm = remote.download(rel, &tmp, expect, &mut prog)?;
        set_mtime(&tmp, rm.mtime);
        fs::rename(&tmp, dst).map_err(|e| format!("Couldn't save: {e}"))?;
        Ok(rm)
    }

    fn apply(&mut self, remote: &mut dyn Remote, p: &Plan, l: &HashMap<String, Meta>, r: &HashMap<String, Meta>, lroot: &Path) -> Result<(), String> {
        let rel = p.rel.as_str();
        let lp = rel_to_path(lroot, rel);
        match p.action {
            Action::Forget => {
                self.base.remove(rel);
                Ok(())
            }
            Action::Record => {
                let (Some(a), Some(c)) = (l.get(rel), r.get(rel)) else { return Ok(()) };
                self.record(rel, *a, *c);
                Ok(())
            }
            Action::MkdirRemote => {
                let rm = remote.mkdir(rel)?;
                self.log(rel, Kind::FolderCreated, 0);
                self.record(rel, local_meta(&lp)?, rm);
                Ok(())
            }
            Action::MkdirLocal => {
                fs::create_dir_all(&lp).map_err(|e| format!("Couldn't create folder: {e}"))?;
                self.log(rel, Kind::FolderCreated, 0);
                let rm = r.get(rel).copied().unwrap_or(Meta { dir: true, size: 0, mtime: 0 });
                self.record(rel, local_meta(&lp)?, rm);
                Ok(())
            }
            Action::Upload => {
                let lm = local_meta(&lp)?;
                if let Some(scanned) = l.get(rel) {
                    if !same(&lm, scanned) {
                        return Err("Changed while syncing; will try again".into());
                    }
                }
                let mut prog = self.progress(rel, true, lm.size);
                let rm = remote.upload(rel, &lp, lm, &mut prog)?;
                self.log(rel, Kind::Uploaded, lm.size);
                self.record(rel, lm, rm);
                Ok(())
            }
            Action::Download => {
                // Don't overwrite an edit made since the scan.
                if let (Ok(now), Some(scanned)) = (local_meta(&lp), l.get(rel)) {
                    if !same(&now, scanned) {
                        return Ok(());
                    }
                }
                let expect = r.get(rel).copied();
                let rm = self.fetch(remote, rel, &lp, expect)?;
                self.log(rel, Kind::Downloaded, rm.size);
                self.record(rel, local_meta(&lp)?, rm);
                Ok(())
            }
            Action::DeleteRemote => {
                let is_dir = r.get(rel).map(|m| m.dir).unwrap_or(false);
                let removed = remote.delete(rel, is_dir)?;
                if removed {
                    if !is_dir {
                        self.log(rel, Kind::DeletedOnNas, 0);
                    }
                    self.base.remove(rel);
                } else {
                    // The folder still holds files: keep it on both sides.
                    let _ = fs::create_dir_all(&lp);
                    let rm = r.get(rel).copied().unwrap_or(Meta { dir: true, size: 0, mtime: 0 });
                    self.record(rel, local_meta(&lp)?, rm);
                }
                Ok(())
            }
            Action::DeleteLocal => {
                let is_dir = l.get(rel).map(|m| m.dir).unwrap_or(false);
                if is_dir {
                    if crate::remote::dir_has_synced(&lp) {
                        let rm = remote.mkdir(rel)?;
                        self.record(rel, local_meta(&lp)?, rm);
                        return Ok(());
                    }
                    let _ = fs::remove_dir_all(&lp);
                } else {
                    move_to_trash(&lp).map_err(|e| format!("Couldn't move to the Trash: {e}"))?;
                    self.log(rel, Kind::MovedToTrash, 0);
                }
                self.base.remove(rel);
                Ok(())
            }
            Action::Compare => {
                let (Some(a), Some(c)) = (l.get(rel).copied(), r.get(rel).copied()) else { return Ok(()) };
                if !a.dir && !c.dir {
                    if a.size == c.size {
                        let ha = content_hash(&lp).map_err(|e| e.to_string())?;
                        let hc = remote.hash(rel)?;
                        if ha == hc {
                            self.record(rel, a, c);
                            return Ok(());
                        }
                    }
                    return self.conflict(remote, rel, &lp, c, lroot);
                }
                // A file on one side, a folder on the other: keep both.
                let name = self.free_conflict_name(rel, |x| rel_to_path(lroot, x).exists())?;
                if a.dir {
                    // NAS file → saved here as a conflicted copy; the NAS gets the folder.
                    self.fetch(remote, rel, &rel_to_path(lroot, &name), Some(c))?;
                    remote.delete(rel, false)?;
                    let rm = remote.mkdir(rel)?;
                    self.record(rel, a, rm);
                } else {
                    fs::rename(&lp, rel_to_path(lroot, &name)).map_err(|e| e.to_string())?;
                    fs::create_dir_all(&lp).map_err(|e| e.to_string())?;
                    self.record(rel, local_meta(&lp)?, c);
                }
                self.log(&name, Kind::Conflict, 0);
                Ok(())
            }
        }
    }

    fn free_conflict_name(&self, rel: &str, mut taken: impl FnMut(&str) -> bool) -> Result<String, String> {
        let day = Local::now().format("%Y-%m-%d").to_string();
        let parent = parent_rel(rel);
        for n in 0..=rules::CONFLICT_LIMIT {
            let name = rules::conflict_name(file_name(rel), &self.settings.device_name, &day, n);
            let candidate = match parent {
                Some(pp) => format!("{pp}/{name}"),
                None => name,
            };
            if !taken(&candidate) {
                return Ok(candidate);
            }
        }
        Err("Conflicted copy possibilities exhausted".into())
    }

    /// Both sides changed: keep this Mac's version as a conflicted copy (it
    /// uploads on the next round) and take the NAS version under the name.
    fn conflict(&mut self, remote: &mut dyn Remote, rel: &str, lp: &Path, rmeta: Meta, lroot: &Path) -> Result<(), String> {
        let name = self.free_conflict_name(rel, |x| rel_to_path(lroot, x).exists())?;
        let dst = rel_to_path(lroot, &name);
        fs::rename(lp, &dst).map_err(|e| format!("Couldn't make a conflicted copy: {e}"))?;
        let rm = self.fetch(remote, rel, lp, Some(rmeta))?;
        self.log(&name, Kind::Conflict, rm.size);
        self.record(rel, local_meta(lp)?, rm);
        Ok(())
    }
}

/// List this Mac's folder; fresh temp-like files are left for later.
fn scan_local(root: &Path, excluded: &[String]) -> std::io::Result<(HashMap<String, Meta>, BTreeSet<String>)> {
    Ok(split_delayed(crate::remote::walk(root, excluded)?))
}

/// Leave out temp-like files that changed in the last moments; they sync later.
fn split_delayed(all: HashMap<String, Meta>) -> (HashMap<String, Meta>, BTreeSet<String>) {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0);
    let wait = rules::DELAYED_WAIT_SECS as i64 * 1_000_000_000;
    let mut skip = BTreeSet::new();
    let mut out = HashMap::new();
    for (rel, m) in all {
        if !m.dir && rules::is_delayed(file_name(&rel)) && now - m.mtime < wait {
            skip.insert(rel);
        } else {
            out.insert(rel, m);
        }
    }
    (out, skip)
}

/// Move a file or folder into the user's Trash.
pub fn move_to_trash(p: &Path) -> std::io::Result<()> {
    let trash = dirs::home_dir().unwrap_or_default().join(".Trash");
    let name = p.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    let dst = unique(&trash.join(name));
    match fs::rename(p, &dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            if p.is_dir() {
                fs::remove_dir_all(p)
            } else {
                fs::remove_file(p)
            }
        }
    }
}

pub fn human_bytes(b: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", units[i])
    } else {
        format!("{v:.1} {}", units[i])
    }
}

#[cfg(test)]
pub(crate) fn test_engine(settings: Settings) -> (Engine, Sender<Command>) {
    let (tx, rx) = std::sync::mpsc::channel();
    (Engine::new(settings, Arc::new(Mutex::new(Status::default())), rx), tx)
}

#[cfg(test)]
pub(crate) fn test_status(e: &Engine) -> Status {
    e.status.lock().unwrap().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_ns() -> i64 {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos() as i64
    }

    fn engine(local: &Path, remote: &Path) -> (Engine, Sender<Command>) {
        let mut s = Settings::default();
        s.local_folder = local.to_string_lossy().to_string();
        s.custom_remote_path = remote.to_string_lossy().to_string();
        s.device_name = "Test Mac".into();
        let (mut e, tx) = test_engine(s);
        e.base.clear();
        (e, tx)
    }

    #[test]
    fn two_way() {
        let t = std::env::temp_dir().join(format!("homebox-test-{}", now_ns()));
        let (l, r) = (t.join("l"), t.join("r"));
        fs::create_dir_all(&l).unwrap();
        fs::create_dir_all(&r).unwrap();
        fs::write(l.join("a.txt"), "local").unwrap();
        fs::create_dir_all(r.join("docs")).unwrap();
        fs::write(r.join("docs/b.txt"), "remote").unwrap();
        fs::write(l.join(".DS_Store"), "x").unwrap();
        let (mut e, _tx) = engine(&l, &r);
        e.cycle();
        assert_eq!(fs::read_to_string(r.join("a.txt")).unwrap(), "local");
        assert_eq!(fs::read_to_string(l.join("docs/b.txt")).unwrap(), "remote");
        assert!(!r.join(".DS_Store").exists());

        std::thread::sleep(Duration::from_millis(1100));
        fs::write(r.join("a.txt"), "remote edit").unwrap();
        e.cycle();
        assert_eq!(fs::read_to_string(l.join("a.txt")).unwrap(), "remote edit");

        std::thread::sleep(Duration::from_millis(1100));
        fs::write(r.join("a.txt"), "nas v3").unwrap();
        fs::write(l.join("a.txt"), "mac v3!").unwrap();
        e.cycle();
        assert_eq!(fs::read_to_string(l.join("a.txt")).unwrap(), "nas v3");
        let day = Local::now().format("%Y-%m-%d").to_string();
        let cc = format!("a (Test Mac's conflicted copy {day}).txt");
        assert_eq!(fs::read_to_string(l.join(&cc)).unwrap(), "mac v3!");
        e.cycle();
        assert!(r.join(&cc).exists());

        fs::remove_file(l.join("docs/b.txt")).unwrap();
        e.cycle();
        assert!(!r.join("docs/b.txt").exists());
        assert!(r.join(rules::DELETED_DIR).join(&day).join("docs/b.txt").exists());
        let _ = fs::remove_dir_all(&t);
    }

    #[test]
    fn selective_sync_and_offline() {
        let t = std::env::temp_dir().join(format!("homebox-sel-{}", now_ns()));
        let (l, r) = (t.join("l"), t.join("r"));
        fs::create_dir_all(l.join("Photos")).unwrap();
        fs::create_dir_all(&r).unwrap();
        fs::write(l.join("Photos/a.jpg"), "pic").unwrap();
        fs::write(l.join("keep.txt"), "k").unwrap();
        let (mut e, _tx) = engine(&l, &r);
        e.cycle();
        assert!(r.join("Photos/a.jpg").exists());

        fs::write(l.join("Photos/new.jpg"), "fresh").unwrap();
        let mut s2 = e.settings.clone();
        s2.excluded_folders = vec!["Photos".into()];
        e.handle(Command::Settings(s2));
        e.cycle();
        assert!(!l.join("Photos").exists(), "unticked folder leaves this Mac");
        assert_eq!(fs::read_to_string(r.join("Photos/new.jpg")).unwrap(), "fresh");
        assert!(r.join("Photos/a.jpg").exists(), "and stays on the NAS");

        fs::write(r.join("Photos/b.jpg"), "nas only").unwrap();
        e.cycle();
        assert!(!l.join("Photos").exists());

        let mut s3 = e.settings.clone();
        s3.excluded_folders.clear();
        e.handle(Command::Settings(s3));
        e.cycle();
        assert_eq!(fs::read_to_string(l.join("Photos/b.jpg")).unwrap(), "nas only");

        let hidden = t.join("r-away");
        fs::rename(&r, &hidden).unwrap();
        fs::write(l.join("keep.txt"), "edited away").unwrap();
        e.cycle();
        assert!(matches!(e.status.lock().unwrap().phase, Phase::Offline(_)));
        assert_eq!(e.status.lock().unwrap().pending, 1);
        assert!(l.join("Photos/a.jpg").exists());
        fs::rename(&hidden, &r).unwrap();
        e.cycle();
        assert_eq!(fs::read_to_string(r.join("keep.txt")).unwrap(), "edited away");
        assert!(l.join("Photos/a.jpg").exists() && r.join("Photos/a.jpg").exists());
        let _ = fs::remove_dir_all(&t);
    }
}
