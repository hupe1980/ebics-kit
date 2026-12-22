//! Downloaded files: complete under their final name or absent, never replacing another
//! file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ebics_kit::Timestamp;

/// `<yyyymmddThhmmssZ>-<name>`: the time and a message name, never bank text.
pub(crate) fn base_name(now: Timestamp, name: &str) -> String {
    let secs = now.unix_millis().div_euclid(1000);
    let day = secs.rem_euclid(86_400);
    let date = now
        .date()
        .map_or_else(|| "00000000".to_owned(), |d| format!("{:04}{:02}{:02}", d.year(), d.month(), d.day()));
    format!("{date}T{:02}{:02}{:02}Z-{name}", day / 3600, day % 3600 / 60, day % 60)
}

/// The ending for a file from an archive: the one of its name there if it is short and
/// plain, otherwise `xml`. Nothing else of that name is used.
pub(crate) fn extension(name: Option<&str>) -> String {
    let ext = name.and_then(|n| n.rsplit_once('.')).map(|(_, e)| e.to_ascii_lowercase());
    ext.filter(|e| (1..=4).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "xml".to_owned())
}

/// Writes all of `items` (ending, data) as [`write_new`] does, or none: if one fails, those
/// already written are removed.
pub(crate) fn write_all(dir: &Path, base: &str, items: &[(String, &[u8])]) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(items.len());
    for (ext, data) in items {
        match write_new(dir, base, ext, data) {
            Ok(path) => paths.push(path),
            Err(e) => {
                for path in &paths {
                    let _ = fs::remove_file(path);
                }
                return Err(e);
            }
        }
    }
    Ok(paths)
}

/// Writes `data` to `<dir>/<base>.<ext>`, or `<base>-2.<ext>` and so on if that exists.
///
/// The data goes to a hidden `.part` file first, is synced, and is then linked under the
/// final name, which fails rather than replaces when another process took the name. The
/// directory is synced before the function returns, so a receipt sent afterwards never
/// acknowledges a file a crash could lose.
pub(crate) fn write_new(dir: &Path, base: &str, ext: &str, data: &[u8]) -> io::Result<PathBuf> {
    for n in 1u32..10_000 {
        let name = if n == 1 { format!("{base}.{ext}") } else { format!("{base}-{n}.{ext}") };
        let target = dir.join(&name);
        if fs::symlink_metadata(&target).is_ok() {
            continue;
        }
        let part = dir.join(format!(".{name}.part"));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&part) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let placed = file.write_all(data).and_then(|()| file.sync_all()).and_then(|()| {
            drop(file);
            place(&part, &target)
        });
        let _ = fs::remove_file(&part);
        match placed {
            Ok(true) => {
                sync_dir(dir)?;
                return Ok(target);
            }
            Ok(false) => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("10 000 files with the same name and second"))
}

/// Links `part` as `target`; `false` if `target` appeared meanwhile.
fn place(part: &Path, target: &Path) -> io::Result<bool> {
    match fs::hard_link(part, target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        // File systems without hard links: rename, after checking the name is free.
        Err(_) if fs::symlink_metadata(target).is_err() => fs::rename(part, target).map(|()| true),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_time_and_message() {
        let t = Timestamp::from_unix_millis(1_764_930_905_123); // 2025-12-05T10:35:05.123Z
        assert_eq!(base_name(t, "camt.053"), "20251205T103505Z-camt.053");
    }

    /// 004-settle-and-unpack/SR-008
    #[test]
    fn a_name_from_an_archive_only_gives_a_plain_ending() {
        for (name, ext) in [
            ("a.XML", "xml"),
            ("a.b.txt", "txt"),
            ("../../etc/passwd", "xml"),
            ("a.x/y", "xml"),
            ("a.\u{202e}", "xml"),
            ("a.", "xml"),
            ("a.jsonl", "xml"),
        ] {
            assert_eq!(extension(Some(name)), ext, "{name}");
        }
        assert_eq!(extension(None), "xml");
    }

    /// 004-settle-and-unpack/SR-010: the second item cannot be written.
    #[test]
    fn all_files_or_none() {
        let dir = std::env::temp_dir().join(format!("ebics-cmd-all-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let items = [("xml".to_owned(), &b"one"[..]), ("missing/xml".to_owned(), b"two")];
        assert!(write_all(&dir, "x", &items).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(write_all(&dir, "x", &items[..1]).unwrap().len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn never_replaces_and_leaves_no_part_file() {
        let dir = std::env::temp_dir().join(format!("ebics-cmd-files-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x.zip"), b"old").unwrap();
        let a = write_new(&dir, "x", "zip", b"one").unwrap();
        let b = write_new(&dir, "x", "zip", b"two").unwrap();
        assert_eq!(a.file_name().unwrap(), "x-2.zip");
        assert_eq!(b.file_name().unwrap(), "x-3.zip");
        assert_eq!(fs::read(dir.join("x.zip")).unwrap(), b"old");
        assert_eq!(fs::read(&b).unwrap(), b"two");
        let names: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
