#![no_main]
//! The hash values a user types from the bank's letter: authentication, a newline,
//! encryption.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let (a, e) = s.split_once('\n').unwrap_or((s, ""));
        let _ = ebics_kit::ExpectedHashes::parse(a, e);
    }
});
