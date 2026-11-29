//! Which names are never synced, which are synced only after they settle,
//! and how conflicted copies are named. See MECHANICS.md.

use regex::RegexSet;
use std::path::Path;
use std::sync::OnceLock;

/// Seconds a "delayed" (temp-like) file must stay unchanged before it syncs. Estimated.
pub const DELAYED_WAIT_SECS: u64 = 30;
/// Highest number tried for a conflicted copy name before giving up. Estimated.
pub const CONFLICT_LIMIT: u32 = 100;
/// Folder on the NAS where deleted files are kept.
pub const DELETED_DIR: &str = ".homebox-deleted";

fn unsynced() -> &'static RegexSet {
    static S: OnceLock<RegexSet> = OnceLock::new();
    S.get_or_init(|| {
        RegexSet::new([
            r"(?i)^icon\r$",
            r"(?i)^\.dropbox$",
            r"(?i)^\.dropbox.attr$",
            r"(?i)^desktop\.ini$",
            r"(?i)^\.~.*$",
            r"(?i)^~.*\.tmp$",
            r"(?i)^~\$.*$",
            r"^\.DS_Store$",
            r"^\.localized$",
            r"^\.homebox.*$",
            r"^\._.*$", // macOS resource-fork shadows written on SMB shares
            r"^\.TemporaryItems$",
            r"^\.Trashes$",
            r"^\.fseventsd$",
            r"^\.Spotlight-V100$",
            r"^#recycle$",
            r"^@eaDir$",
        ])
        .expect("unsynced rules")
    })
}

fn delayed() -> &'static RegexSet {
    static S: OnceLock<RegexSet> = OnceLock::new();
    S.get_or_init(|| {
        RegexSet::new([
            r"\.(tmp|TMP|bak|BAK)$",
            r"^(A|a)bleton(T|t)mp-[0-9]{4}$",
            r"^sw[0-9]{4}$",
            r"~$",
            r"\.(pwb|pwd|PWB|PWD)$",
            r"^(aa[a-z]|AA[A-Z])[0-9]{5}$",
            r"\.HistoryToken(-tmp)?\.plist$",
            r"\.download$",
            r"\.part$",
            r"\.partial$",
            r"\.\$\$\$$",
            r"\.idlk$",
            r"\.xd\.~tmp$",
        ])
        .expect("delayed rules")
    })
}

/// True when a single file or folder name must never be synced.
pub fn is_unsynced(name: &str) -> bool {
    unsynced().is_match(name)
}

/// True when a name looks like a temporary file that should wait before syncing.
pub fn is_delayed(name: &str) -> bool {
    delayed().is_match(name)
}

/// True when any part of a relative path is unsynced.
pub fn path_unsynced(rel: &str) -> bool {
    rel.split('/').any(is_unsynced)
}

/// `report.pdf` → `report (Mac's conflicted copy 2026-11-29).pdf`; `n` > 0 adds a number.
pub fn conflict_name(file_name: &str, device: &str, date: &str, n: u32) -> String {
    let p = Path::new(file_name);
    let (stem, ext) = match (p.file_stem(), p.extension()) {
        (Some(s), Some(e)) if !file_name.starts_with('.') || file_name.matches('.').count() > 1 => {
            (s.to_string_lossy().to_string(), format!(".{}", e.to_string_lossy()))
        }
        _ => (file_name.to_string(), String::new()),
    };
    let tag = if n == 0 {
        format!("{device}'s conflicted copy {date}")
    } else {
        format!("{device}'s conflicted copy {date} {n}")
    };
    format!("{stem} ({tag}){ext}")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert!(is_unsynced(".DS_Store"));
        assert!(is_unsynced("Desktop.INI"));
        assert!(is_unsynced("~$report.docx"));
        assert!(!is_unsynced("report.docx"));
        assert!(is_delayed("movie.mp4.part"));
        assert!(is_delayed("file.download"));
        assert!(!is_delayed("photo.jpg"));
        assert_eq!(
            conflict_name("report.pdf", "Mark's Mac", "2026-11-29", 0),
            "report (Mark's Mac's conflicted copy 2026-11-29).pdf"
        );
        assert_eq!(
            conflict_name("notes", "Mac", "2026-11-29", 2),
            "notes (Mac's conflicted copy 2026-11-29 2)"
        );
    }
}
