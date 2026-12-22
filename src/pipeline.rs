//! Order data on the wire: zlib → E002 → base64 → segments, and back.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

use crate::error::{Error, Verification};

/// Characters of base64 per segment: 1 MB, divisible by four.
pub(crate) const SEGMENT_CHARS: usize = 1_000_000;

pub(crate) fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decodes base64, ignoring whitespace (banks wrap lines).
pub(crate) fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    unb64_segments(&[s])
}

/// Decodes base64 spread over segments, ignoring whitespace, without joining the
/// segments first: the peak is the decoded data plus one 64 KiB chunk. As strict as
/// decoding the joined string: padding is accepted only at the very end.
pub(crate) fn unb64_segments<S: AsRef<str>>(segments: &[S]) -> Result<Vec<u8>, Error> {
    const CHUNK: usize = 1 << 16; // a multiple of four
    let bad = || Error::untrusted(Verification::Malformed("invalid base64".into()));
    let total: usize = segments.iter().map(|s| s.as_ref().len()).sum();
    let mut out = Vec::with_capacity(total / 4 * 3 + 3);
    let mut chunk = Vec::with_capacity(CHUNK);
    for b in segments.iter().flat_map(|s| s.as_ref().bytes()) {
        if b.is_ascii_whitespace() {
            continue;
        }
        if chunk.len() == CHUNK {
            if chunk.last() == Some(&b'=') {
                return Err(bad());
            }
            STANDARD.decode_vec(&chunk, &mut out).map_err(|_| bad())?;
            chunk.clear();
        }
        chunk.push(b);
    }
    STANDARD.decode_vec(&chunk, &mut out).map_err(|_| bad())?;
    Ok(out)
}

pub(crate) fn compress(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = Compress::new(Compression::default(), true);
    // Linear growth: doubling would reserve twice the size of incompressible data.
    let step = (data.len() / 4).max(4096);
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    loop {
        if out.capacity() - out.len() < 1024 {
            out.reserve_exact(step);
        }
        let consumed = usize::try_from(c.total_in()).map_err(|_| Error::crypto("compression failed"))?;
        let status = c
            .compress_vec(&data[consumed..], &mut out, FlushCompress::Finish)
            .map_err(|_| Error::crypto("compression failed"))?;
        if status == Status::StreamEnd {
            return Ok(out);
        }
    }
}

/// Why [`inflate`] refused a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inflate {
    Broken,
    Truncated,
    Trailing,
    /// The output reached this many bytes, more than the cap.
    TooLong(usize),
}

/// Inflates a zlib (`zlib`) or raw deflate stream strictly: it must end, nothing may follow
/// it, a zlib checksum must match, and the output may not exceed `cap` bytes. `expect` sizes
/// the first allocation, as far as the input can fill it.
pub(crate) fn inflate(data: &[u8], zlib: bool, expect: usize, cap: usize) -> Result<Vec<u8>, Inflate> {
    /// Deflate expands at most this much.
    const MAX_RATIO: usize = 1032;
    let mut d = Decompress::new(zlib);
    let most = cap.saturating_add(1);
    let first = expect.saturating_add(1).min(data.len().saturating_mul(MAX_RATIO)).max(64).min(most);
    let mut out: Vec<u8> = Vec::with_capacity(first);
    loop {
        if out.len() == out.capacity() {
            let grow = out.capacity().max(64).min(most - out.len());
            out.reserve_exact(grow);
        }
        let before = (d.total_in(), d.total_out());
        let consumed = usize::try_from(d.total_in()).map_err(|_| Inflate::Broken)?;
        let status = d
            .decompress_vec(&data[consumed..], &mut out, FlushDecompress::None)
            .map_err(|_| Inflate::Broken)?;
        if out.len() > cap {
            return Err(Inflate::TooLong(out.len()));
        }
        if status == Status::StreamEnd {
            let all = usize::try_from(d.total_in()).ok() == Some(data.len());
            return if all { Ok(out) } else { Err(Inflate::Trailing) };
        }
        if (d.total_in(), d.total_out()) == before && out.len() < out.capacity() {
            return Err(Inflate::Truncated);
        }
    }
}

/// Inflates order data: a whole zlib stream of at most `cap` bytes.
pub(crate) fn decompress(data: &[u8], cap: usize) -> Result<Vec<u8>, Error> {
    inflate(data, true, data.len().saturating_mul(4), cap).map_err(|e| match e {
        Inflate::Broken => Error::integrity("zlib stream is broken or its checksum does not match"),
        Inflate::Truncated => Error::integrity("the zlib stream is truncated"),
        Inflate::Trailing => Error::integrity("bytes follow the end of the zlib stream"),
        Inflate::TooLong(n) => Error::limit("max_order_data_bytes", cap, n),
    })
}

/// The base64 of `data` in segments of `chars` characters (a multiple of four), the last
/// one shorter, without building the whole base64 string first.
pub(crate) fn segments(data: &[u8], chars: usize) -> Vec<String> {
    data.chunks(chars / 4 * 3).map(b64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zlib_roundtrip() {
        for len in [0usize, 1, 1000, 300_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            assert_eq!(decompress(&compress(&data).unwrap(), usize::MAX).unwrap(), data);
        }
    }

    #[test]
    fn zlib_is_strict() {
        let z = compress(b"hello hello hello").unwrap();
        let mut bad_sum = z.clone();
        let n = bad_sum.len();
        bad_sum[n - 1] ^= 1;
        assert!(decompress(&bad_sum, 1000).is_err(), "checksum");
        // SR-004: the last byte removed, or one byte appended: distinct integrity errors.
        let integrity = |e: Error| match e.kind() {
            crate::ErrorKind::Integrity(what) => *what,
            _ => panic!("not an integrity error: {e}"),
        };
        let truncated = integrity(decompress(&z[..n - 1], 1000).unwrap_err());
        let mut extended = z.clone();
        extended.push(0);
        let trailing = integrity(decompress(&extended, 1000).unwrap_err());
        assert_ne!(truncated, trailing);
        assert!(decompress(&z, 5).is_err(), "cap");
        assert!(decompress(b"", 1000).is_err(), "empty");
    }

    #[test]
    fn bomb_is_capped() {
        let z = compress(&vec![0u8; 50_000_000]).unwrap();
        assert!(z.len() < 100_000);
        let e = decompress(&z, 1 << 20).unwrap_err();
        assert!(e.to_string().contains("max_order_data_bytes"), "{e}");
    }

    #[test]
    fn segments_are_one_megabyte() {
        let data = vec![7u8; SEGMENT_CHARS / 4 * 3 * 2 + 1];
        let parts = segments(&data, SEGMENT_CHARS);
        assert_eq!(parts.iter().map(String::len).collect::<Vec<_>>(), [SEGMENT_CHARS, SEGMENT_CHARS, 4]);
        assert_eq!(parts.concat(), b64(&data));
        assert!(segments(&[], SEGMENT_CHARS).is_empty());
    }

    #[test]
    fn segments_decode_across_any_split_and_padding_only_at_the_end() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let s = b64(&data);
        for n in [1, 3, 5, 65_535, 65_536, 65_537, 199_999] {
            let parts: Vec<&str> = s.as_bytes().chunks(n).map(|c| core::str::from_utf8(c).unwrap()).collect();
            assert_eq!(unb64_segments(&parts).unwrap(), data, "split every {n}");
        }
        assert_eq!(unb64(" QU\nJD ").unwrap(), b"ABC");
        // Padding inside the data is refused even when it falls on a chunk boundary.
        let mut padded = "A".repeat((1 << 16) - 4);
        padded.push_str("AA==AAAA");
        assert!(unb64(&padded).is_err());
        assert!(unb64("AA==AAAA").is_err());
    }

    proptest::proptest! {
        #[test]
        fn decompress_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300)) {
            let _ = decompress(&data, 10_000);
        }
    }
}
