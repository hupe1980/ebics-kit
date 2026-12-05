#![no_main]
//! The keyring file reader. A header that passes costs one PBKDF2 run, so most inputs
//! stop before the key derivation.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = ebics_kit::Keyring::from_bytes(data, "correct horse battery");
});
