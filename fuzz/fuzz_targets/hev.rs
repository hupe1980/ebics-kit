#![no_main]
//! The HEV answer (H000).
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = ebics_kit::core::hev::parse(data, &ebics_kit::Limits::default());
});
