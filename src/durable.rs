//! Replacing a file so that a power cut leaves the old one or the new one.
//!
//! A rename is atomic for the *name* only.  Without a sync first the new name
//! can come back over an empty or half-written file, and several of the files
//! written this way are never written again once they exist (the SSH host key,
//! the bundled terminal programs) -- so the damage would be permanent.

use std::io::Write;
use std::path::Path;

/// Write `bytes` to `tmp`, sync them, and rename it over `dst`.
///
/// `tmp` must be in `dst`'s folder and be a name only this call uses; a file
/// already there is a dead process's leftover and is removed first.  With
/// `private`, the file is readable by its owner only from the moment it exists
/// (Unix).  On failure `tmp` is removed and `dst` is as it was.
pub(crate) fn replace(tmp: &Path, dst: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    let _ = std::fs::remove_file(tmp);
    let placed = write_synced(tmp, bytes, private).and_then(|()| std::fs::rename(tmp, dst));
    if let Err(e) = placed {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    // The name too.  Best effort: the file is in place and whole either way,
    // and some filesystems refuse to sync a folder.
    let _ = crate::cpm::image::sync_dir_of(dst);
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Sync a file some other call wrote.  Opened for writing, which Windows needs
/// to flush it; a file that will not open so is left to the system.
pub(crate) fn sync_file(path: &Path) {
    let _ = std::fs::OpenOptions::new().write(true).open(path).and_then(|f| f.sync_all());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("egw_durable_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_replace_swaps_the_file_and_leaves_no_temporary() {
        let d = scratch("swap");
        let (tmp, dst) = (d.join("f.tmp"), d.join("f"));
        std::fs::write(&dst, b"old").unwrap();
        std::fs::write(&tmp, b"a dead process's leftover").unwrap();
        replace(&tmp, &dst, b"new", true).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"new");
        assert!(!tmp.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn test_a_failed_replace_keeps_the_old_file_and_removes_its_own() {
        let d = scratch("fail");
        // A folder holding a file cannot be renamed over.
        let (tmp, dst) = (d.join("f.tmp"), d.join("f"));
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("inside"), b"x").unwrap();
        assert!(replace(&tmp, &dst, b"new", false).is_err());
        assert!(dst.join("inside").exists());
        assert!(!tmp.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Nothing observable tells a synced file from an unsynced one, so the
    /// order is read from the source.
    #[test]
    fn test_the_bytes_are_synced_before_the_rename() {
        let src = include_str!("durable.rs").replace("\r\n", "\n");
        let at = src.find("pub(crate) fn replace(").unwrap();
        let body = &src[at..at + src[at..].find("\n}\n").unwrap()];
        let write = body.find("write_synced(").expect("the synced write");
        let rename = body.find("std::fs::rename(").expect("the rename");
        let dir = body.find("sync_dir_of(").expect("the folder's sync");
        assert!(write < rename && rename < dir);
        let at = src.find("fn write_synced(").unwrap();
        let body = &src[at..at + src[at..].find("\n}\n").unwrap()];
        assert!(body.contains("f.sync_all()"));
    }
}
