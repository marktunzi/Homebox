//! Facts about the disk that holds a folder.

use std::path::Path;
use std::process::Command;

/// Free space on the volume that holds `p`, in bytes (via `df`).
pub fn free_space(p: &Path) -> Option<u64> {
    let out = Command::new("df").arg("-k").arg(p).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    cols.get(3)?.parse::<u64>().ok().map(|k| k * 1024)
}
