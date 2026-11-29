//! The NAS side of syncing, behind one interface: either a mounted share
//! (home network or VPN) or the HomeBox server over HTTPS (anywhere).

use crate::config::Settings;
use crate::proto::Meta;
use crate::rules;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub type Progress<'a> = &'a mut dyn FnMut(u64, u64);

pub trait Remote: Send {
    /// Make sure the NAS can be reached; an error means "offline, try later".
    fn connect(&mut self) -> Result<(), String>;
    /// Every synced file and folder, except unsynced names and excluded top folders.
    fn list(&mut self, excluded: &[String]) -> Result<HashMap<String, Meta>, String>;
    fn stat(&mut self, rel: &str) -> Option<Meta>;
    fn hash(&mut self, rel: &str) -> Result<[u8; 32], String>;
    /// Write the NAS file into `dst` (a temporary file this side owns; a part
    /// already there may be continued). Returns the NAS file's facts.
    fn download(&mut self, rel: &str, dst: &Path, expect: Option<Meta>, progress: Progress) -> Result<Meta, String>;
    /// Put `src` on the NAS under `rel` with `meta.mtime`. Returns the NAS facts.
    fn upload(&mut self, rel: &str, src: &Path, meta: Meta, progress: Progress) -> Result<Meta, String>;
    fn mkdir(&mut self, rel: &str) -> Result<Meta, String>;
    /// Files go to the NAS's deleted-files folder; folders are removed only when
    /// they hold no synced files (returns false then).
    fn delete(&mut self, rel: &str, dir: bool) -> Result<bool, String>;
    fn free_space(&mut self) -> Option<u64>;
    /// How the NAS is reached, for the status line.
    fn describe(&self) -> String {
        String::new()
    }
    /// Where to open the NAS side in Finder, if it is a folder on this Mac.
    fn local_path(&self) -> Option<PathBuf> {
        None
    }
}

/// `root/rel`, refusing anything that could leave `root` (`..`, `.`, empty or
/// absolute parts): such a path maps to a name inside `.homebox-refused` instead.
pub fn rel_to_path(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    if crate::proto::safe_rel(rel).as_deref() != Some(rel) {
        p.push(".homebox-refused");
        p.push(crate::proto::sha256_hex(rel.as_bytes()));
        return p;
    }
    for part in rel.split('/') {
        p.push(part);
    }
    if !p.starts_with(root) {
        let mut r = root.to_path_buf();
        r.push(".homebox-refused");
        r.push(crate::proto::sha256_hex(rel.as_bytes()));
        return r;
    }
    p
}

/// Copy a file in pieces, reporting progress. Keeps the source's modification time.
pub fn copy_with_progress(src: &Path, dst: &Path, progress: Progress) -> std::io::Result<()> {
    let md = fs::metadata(src)?;
    let total = md.len();
    let mut fin = fs::File::open(src)?;
    let mut fout = fs::File::create(dst)?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut done = 0u64;
    let mut last = Instant::now();
    loop {
        let n = fin.read(&mut buf)?;
        if n == 0 {
            break;
        }
        fout.write_all(&buf[..n])?;
        done += n as u64;
        if last.elapsed() > Duration::from_millis(150) {
            last = Instant::now();
            progress(done, total);
        }
    }
    fout.flush()?;
    fout.sync_all()?;
    drop(fout);
    let _ = filetime::set_file_mtime(dst, filetime::FileTime::from_last_modification_time(&md));
    Ok(())
}

pub fn unique(p: &Path) -> PathBuf {
    if !p.exists() {
        return p.to_path_buf();
    }
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for i in 1..10_000 {
        let c = p.with_file_name(format!("{stem} {i}{ext}"));
        if !c.exists() {
            return c;
        }
    }
    p.to_path_buf()
}

/// Walk a folder into relative path → facts, skipping unsynced names and excluded top folders.
pub fn walk(root: &Path, excluded: &[String]) -> std::io::Result<HashMap<String, Meta>> {
    fs::read_dir(root)?;
    let mut out = HashMap::new();
    let mut it = walkdir::WalkDir::new(root).min_depth(1).follow_links(false).into_iter();
    while let Some(entry) = it.next() {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = match entry.path().strip_prefix(root) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        let top = rel.split('/').next().unwrap_or("");
        if rules::is_unsynced(&name) || entry.file_type().is_symlink() || excluded.iter().any(|x| x == top) {
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        if let Ok(md) = entry.metadata() {
            out.insert(rel, Meta::of(&md));
        }
    }
    Ok(out)
}

pub fn dir_has_synced(p: &Path) -> bool {
    walkdir::WalkDir::new(p).min_depth(1).into_iter().filter_map(|e| e.ok()).any(|e| {
        e.file_type().is_file() && !rules::is_unsynced(&e.file_name().to_string_lossy())
    })
}

// ------------------------------------------------------------------ plain folder

/// A plain folder as the NAS side. Only used by the tests; the app always
/// syncs through the HomeBox server.
pub struct FsRemote {
    settings: Settings,
}

impl FsRemote {
    pub fn new(settings: Settings) -> Self {
        FsRemote { settings }
    }

    fn root(&self) -> PathBuf {
        self.settings.remote_root()
    }

    fn p(&self, rel: &str) -> PathBuf {
        rel_to_path(&self.root(), rel)
    }
}

impl Remote for FsRemote {
    fn connect(&mut self) -> Result<(), String> {
        if fs::read_dir(self.root()).is_err() {
            return Err(format!("Can't reach {}", self.settings.nas_label()));
        }
        Ok(())
    }

    fn list(&mut self, excluded: &[String]) -> Result<HashMap<String, Meta>, String> {
        walk(&self.root(), excluded).map_err(|e| format!("Can't read the NAS folder: {e}"))
    }

    fn stat(&mut self, rel: &str) -> Option<Meta> {
        fs::metadata(self.p(rel)).ok().map(|m| Meta::of(&m))
    }

    fn hash(&mut self, rel: &str) -> Result<[u8; 32], String> {
        crate::sync::content_hash(&self.p(rel)).map_err(|e| e.to_string())
    }

    fn download(&mut self, rel: &str, dst: &Path, _expect: Option<Meta>, progress: Progress) -> Result<Meta, String> {
        let src = self.p(rel);
        let m = fs::metadata(&src).map_err(|e| format!("Couldn't read: {e}"))?;
        copy_with_progress(&src, dst, progress).map_err(|e| format!("Couldn't copy: {e}"))?;
        Ok(Meta::of(&m))
    }

    fn upload(&mut self, rel: &str, src: &Path, _meta: Meta, progress: Progress) -> Result<Meta, String> {
        let dst = self.p(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Couldn't create folder: {e}"))?;
        }
        let tmp = dst.with_file_name(format!(".homebox-tmp-{}", dst.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()));
        let r = copy_with_progress(src, &tmp, progress).and_then(|_| fs::rename(&tmp, &dst));
        if let Err(e) = r {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Couldn't copy: {e}"));
        }
        fs::metadata(&dst).map(|m| Meta::of(&m)).map_err(|e| e.to_string())
    }

    fn mkdir(&mut self, rel: &str) -> Result<Meta, String> {
        let p = self.p(rel);
        fs::create_dir_all(&p).map_err(|e| format!("Couldn't create folder on the NAS: {e}"))?;
        fs::metadata(&p).map(|m| Meta::of(&m)).map_err(|e| e.to_string())
    }

    fn delete(&mut self, rel: &str, dir: bool) -> Result<bool, String> {
        let p = self.p(rel);
        if !p.exists() {
            return Ok(true);
        }
        if dir || p.is_dir() {
            if dir_has_synced(&p) {
                return Ok(false);
            }
            let _ = fs::remove_dir_all(&p);
            return Ok(true);
        }
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        let dst = rel_to_path(&self.root().join(rules::DELETED_DIR).join(day), rel);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::rename(&p, unique(&dst)).or_else(|_| fs::remove_file(&p)).map_err(|e| format!("Couldn't remove from the NAS: {e}"))?;
        Ok(true)
    }

    fn free_space(&mut self) -> Option<u64> {
        crate::nas::free_space(&self.root())
    }

    fn local_path(&self) -> Option<PathBuf> {
        Some(self.root())
    }

    fn describe(&self) -> String {
        "Folder".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_stay_inside() {
        let root = Path::new("/tmp/hb-root");
        assert_eq!(rel_to_path(root, "a/b.txt"), root.join("a").join("b.txt"));
        for bad in ["../x", "a/../../x", "/etc/passwd", "a//b", "./a"] {
            assert!(rel_to_path(root, bad).starts_with(root.join(".homebox-refused")), "{bad}");
        }
    }
}
