//! ZIP containers (`Container containerType="ZIP"` of a BTF).
//!
//! Banks wrap statements and status reports in a ZIP archive. This reader takes what those
//! archives use, stored and deflated entries found through the central directory, and
//! refuses the rest by name. Every entry is checked before the first one is returned.

use core::fmt;
use std::borrow::Cow;

use crate::error::{Error, ErrorKind};
use crate::limits::Limits;
use crate::pipeline::{Inflate, inflate};

/// One document of a download ([`Downloaded::files`](crate::Downloaded::files), [`unpack`]).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct File<'a> {
    /// The name in the archive; `None` if the download is not an archive.
    ///
    /// Whoever made the archive chose it: it may hold path parts such as `../` or control
    /// characters. Do not use it as a path.
    pub name: Option<String>,
    /// The content, exactly as delivered.
    pub data: Cow<'a, [u8]>,
}

impl fmt::Debug for File<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File").field("name", &self.name).field("bytes", &self.data.len()).finish()
    }
}

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
/// The end record without its comment.
const END_LEN: usize = 22;

/// The documents of a downloaded file: the entries of a ZIP archive, or the file itself.
///
/// An archive is recognised by its content, because banks also send a bare file under a
/// BTF that names a ZIP container. Directories are left out; an archive inside the archive
/// is returned as it is. All entries are checked (structure, size, CRC-32) before any is
/// returned. [`Limits::max_files`] and [`Limits::max_unpacked_bytes`] bound the work.
///
/// ```
/// use ebics_kit::{Limits, testbank, unpack};
///
/// let zip = testbank::zip(&[("a.xml", b"<a/>"), ("b.xml", b"<b/>")]);
/// let files = unpack(&zip, &Limits::default())?;
/// assert_eq!(files[1].name.as_deref(), Some("b.xml"));
/// assert_eq!(&*files[1].data, b"<b/>");
///
/// let files = unpack(b"<Document/>", &Limits::default())?;
/// assert_eq!((files.len(), &files[0].name), (1, &None));
/// # Ok::<(), ebics_kit::Error>(())
/// ```
///
/// # Errors
/// [`ErrorKind::Container`] for an archive that is damaged or uses something bank archives
/// do not (encryption, ZIP64, several volumes, another compression);
/// [`ErrorKind::Limit`] if it holds too much.
pub fn unpack<'a>(data: &'a [u8], limits: &Limits) -> Result<Vec<File<'a>>, Error> {
    if !data.starts_with(LOCAL) && !data.starts_with(END) {
        return Ok(vec![File { name: None, data: Cow::Borrowed(data) }]);
    }
    let broken = |problem| bad(None, problem);
    let end = end_record(data).ok_or_else(|| broken("it has no end record, so it is cut short"))?;
    let e = &data[end..];
    if u16_at(e, 4) != 0 || u16_at(e, 6) != 0 || u16_at(e, 8) != u16_at(e, 10) {
        return Err(broken("it spans several volumes"));
    }
    let (count, size, start) = (usize::from(u16_at(e, 10)), u32_at(e, 12), u32_at(e, 16));
    if count == 0xFFFF || size == u32::MAX || start == u32::MAX {
        return Err(broken("it uses ZIP64"));
    }
    if count > limits.max_files {
        return Err(Error::limit("max_files", limits.max_files, count));
    }
    let directory = (start as usize)
        .checked_add(size as usize)
        .filter(|&stop| stop <= end)
        .map(|stop| &data[start as usize..stop])
        .ok_or_else(|| broken("its directory lies outside the file"))?;

    let mut rest = directory;
    let mut files = Vec::with_capacity(count);
    let mut total = 0usize;
    for n in 1..=count {
        let (entry, after) =
            Entry::read(rest).ok_or_else(|| bad(Some(n), "its directory record is broken"))?;
        rest = after;
        if [entry.packed, entry.size, entry.offset].contains(&(u32::MAX as usize)) {
            return Err(bad(Some(n), "it uses ZIP64"));
        }
        total = total.saturating_add(entry.size);
        if total > limits.max_unpacked_bytes {
            return Err(Error::limit("max_unpacked_bytes", limits.max_unpacked_bytes, total));
        }
        let content = entry.content(data).map_err(|problem| bad(Some(n), problem))?;
        if !entry.name.ends_with(b"/") {
            let name = String::from_utf8_lossy(entry.name).into_owned();
            files.push(File { name: Some(name), data: content });
        }
    }
    if !rest.is_empty() {
        return Err(broken("its directory holds more than it announces"));
    }
    Ok(files)
}

fn bad(entry: Option<usize>, problem: &'static str) -> Error {
    Error::new(ErrorKind::Container { entry, problem })
}

/// The caller guarantees `at + 2 <= b.len()`.
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

/// The caller guarantees `at + 4 <= b.len()`.
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The end record: its comment must reach exactly to the end of the data.
fn end_record(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(END_LEN)?;
    let first = last.saturating_sub(usize::from(u16::MAX));
    (first..=last).rev().find(|&at| {
        data[at..].starts_with(END) && at + END_LEN + usize::from(u16_at(data, at + 20)) == data.len()
    })
}

/// One record of the central directory.
struct Entry<'a> {
    flags: u16,
    method: u16,
    crc: u32,
    packed: usize,
    size: usize,
    offset: usize,
    name: &'a [u8],
}

impl<'a> Entry<'a> {
    fn read(b: &'a [u8]) -> Option<(Self, &'a [u8])> {
        const LEN: usize = 46;
        if b.len() < LEN || !b.starts_with(CENTRAL) {
            return None;
        }
        let name_end = LEN + usize::from(u16_at(b, 28));
        let next = name_end + usize::from(u16_at(b, 30)) + usize::from(u16_at(b, 32));
        let entry = Self {
            flags: u16_at(b, 8),
            method: u16_at(b, 10),
            crc: u32_at(b, 16),
            packed: u32_at(b, 20) as usize,
            size: u32_at(b, 24) as usize,
            offset: u32_at(b, 42) as usize,
            name: b.get(LEN..name_end)?,
        };
        Some((entry, b.get(next..)?))
    }

    fn content(&self, data: &'a [u8]) -> Result<Cow<'a, [u8]>, &'static str> {
        const LEN: usize = 30;
        if self.flags & 1 != 0 {
            return Err("it is encrypted");
        }
        let local = data
            .get(self.offset..)
            .filter(|b| b.len() >= LEN && b.starts_with(LOCAL))
            .ok_or("its local header is missing")?;
        // Two readers must not see two different files: both headers have to agree.
        let name_end = LEN + usize::from(u16_at(local, 26));
        if u16_at(local, 8) != self.method || local.get(LEN..name_end) != Some(self.name) {
            return Err("its two headers disagree");
        }
        let start = name_end + usize::from(u16_at(local, 28));
        let packed = local.get(start..).and_then(|b| b.get(..self.packed)).ok_or("it is cut short")?;
        let content = match self.method {
            0 if self.packed == self.size => Cow::Borrowed(packed),
            0 => return Err("its sizes disagree"),
            8 => Cow::Owned(match inflate(packed, false, self.size, self.size) {
                Ok(v) if v.len() == self.size => v,
                Ok(_) | Err(Inflate::TooLong(_)) => return Err("it does not have the size it announces"),
                Err(_) => return Err("its compressed data is broken"),
            }),
            _ => return Err("its compression is neither stored nor deflated"),
        };
        let mut crc = flate2::Crc::new();
        crc.update(&content);
        if crc.sum() == self.crc { Ok(content) } else { Err("its checksum does not match") }
    }
}

#[cfg(all(test, feature = "testbank"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::testbank::zip;

    fn limits() -> Limits {
        Limits::default()
    }

    fn problem(data: &[u8]) -> (Option<usize>, &'static str) {
        match unpack(data, &limits()).unwrap_err().kind() {
            ErrorKind::Container { entry, problem } => (*entry, problem),
            k => panic!("{k}"),
        }
    }

    fn two() -> Vec<u8> {
        zip(&[("a.xml", &[b'a'; 500]), ("b.xml", b"<b/>")])
    }

    /// Where the n-th central directory record starts.
    fn central(z: &[u8], n: usize) -> usize {
        z.windows(4).enumerate().filter(|(_, w)| *w == CENTRAL).nth(n).unwrap().0
    }

    #[test]
    fn entries_in_order_without_directories() {
        let z = zip(&[("dir/", b""), ("dir/a.xml", b"<a/>"), ("empty", b""), ("n.zip", &two())]);
        let f = unpack(&z, &limits()).unwrap();
        let names: Vec<_> = f.iter().map(|f| f.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["dir/a.xml", "empty", "n.zip"]);
        assert_eq!(&*f[2].data, two(), "an inner archive stays packed");
        assert!(unpack(&zip(&[]), &limits()).unwrap().is_empty());
    }

    #[test]
    fn anything_else_is_one_file_without_a_copy() {
        for data in [&b"<Document/>"[..], b"", b"PK", b":20:MT940"] {
            let f = unpack(data, &limits()).unwrap();
            assert_eq!(f.len(), 1);
            assert!(matches!(&f[0].data, Cow::Borrowed(d) if *d == data));
        }
    }

    /// 004-settle-and-unpack/SR-005
    #[test]
    fn limits_on_count_and_total() {
        let l = Limits { max_files: 1, ..limits() };
        assert!(unpack(&two(), &l).unwrap_err().to_string().contains("max_files (2 > 1)"));
        let l = Limits { max_unpacked_bytes: 503, ..limits() };
        assert!(unpack(&two(), &l).unwrap_err().to_string().contains("max_unpacked_bytes (504 > 503)"));
        assert!(unpack(&two(), &Limits { max_unpacked_bytes: 504, ..limits() }).is_ok());
    }

    /// 004-settle-and-unpack/SR-005: two directory records for the same bytes.
    #[test]
    fn overlapping_entries_count_every_time() {
        let mut z = zip(&[("a", &[0; 100_000])]);
        let (c, end) = (central(&z, 0), z.len() - END_LEN);
        let record = z[c..end].to_vec();
        z.splice(end..end, record.clone());
        let e = z.len() - END_LEN;
        z[e + 8] = 2;
        z[e + 10] = 2;
        z[e + 12..e + 16].copy_from_slice(&u32::try_from(record.len() * 2).unwrap().to_le_bytes());
        assert_eq!(unpack(&z, &limits()).unwrap().len(), 2);
        assert!(unpack(&z, &Limits { max_unpacked_bytes: 150_000, ..limits() }).is_err());
    }

    /// 004-settle-and-unpack/SR-005: more or less than announced.
    #[test]
    fn a_size_that_lies_is_refused() {
        for size in [100u32, 499, 501, 5_000_000] {
            let mut z = two();
            let c = central(&z, 0);
            z[c + 24..c + 28].copy_from_slice(&size.to_le_bytes());
            assert_eq!(problem(&z), (Some(1), "it does not have the size it announces"), "{size}");
        }
    }

    /// 004-settle-and-unpack/SR-007
    #[test]
    fn damage_anywhere_returns_nothing_and_names_the_entry() {
        let z = two();
        let patch = |at: usize, v: u8| {
            let mut z = z.clone();
            z[at] = v;
            problem(&z)
        };
        let (c1, c2) = (central(&z, 0), central(&z, 1));
        assert_eq!(patch(c2 + 16, z[c2 + 16] ^ 1), (Some(2), "its checksum does not match"));
        assert_eq!(patch(c1 + 8, 1), (Some(1), "it is encrypted"));
        assert_eq!(patch(c1 + 10, 12), (Some(1), "its two headers disagree"));
        assert_eq!(patch(30, b'x'), (Some(1), "its two headers disagree"), "another local name");
        assert_eq!(patch(0x1e + 5, 0xFF), (Some(1), "its compressed data is broken"));
        assert_eq!(patch(c2, 0), (Some(2), "its directory record is broken"));
        let mut z64 = z.clone();
        z64[c1 + 24..c1 + 28].fill(0xFF);
        assert!(
            unpack(&z64, &limits())
                .unwrap_err()
                .to_string()
                .contains("entry 1 of the ZIP container: it uses ZIP64")
        );
        let mut other = z.clone();
        (other[8], other[c1 + 10]) = (12, 12);
        assert_eq!(problem(&other).1, "its compression is neither stored nor deflated");
    }

    /// 004-settle-and-unpack/SR-007: every length but the right one.
    #[test]
    fn cut_short_or_extended_is_refused() {
        let z = two();
        for n in 4..z.len() {
            assert!(unpack(&z[..n], &limits()).is_err(), "cut at {n}");
        }
        let mut longer = z.clone();
        longer.push(0);
        assert_eq!(problem(&longer), (None, "it has no end record, so it is cut short"));
        let e = z.len() - END_LEN;
        let mut fewer = z.clone();
        (fewer[e + 8], fewer[e + 10]) = (1, 1);
        assert_eq!(problem(&fewer).1, "its directory holds more than it announces");
        let mut volumes = z;
        volumes[e + 4] = 1;
        assert_eq!(problem(&volumes).1, "it spans several volumes");
    }

    /// 004-settle-and-unpack/SR-014
    #[test]
    fn debug_shows_no_content() {
        let f = unpack(b"DE02120300000000202051", &limits()).unwrap();
        assert_eq!(format!("{:?}", f[0]), "File { name: None, bytes: 22 }");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(at in 0usize..700, v in proptest::prelude::any::<u8>(), cut in 0usize..700) {
            let mut z = two();
            let at = at % z.len();
            z[at] = v;
            let _ = unpack(&z, &limits());
            z.truncate(cut);
            let _ = unpack(&z, &limits());
        }
    }
}
