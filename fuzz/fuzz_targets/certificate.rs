#![no_main]
//! The DER walker that finds a certificate's public key.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(c) = ebics_kit::Certificate::from_der(data) {
        let _ = c.hash();
    }
});
