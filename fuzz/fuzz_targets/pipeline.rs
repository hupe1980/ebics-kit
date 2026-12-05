#![no_main]
//! Base64 and the strict zlib reader.
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::pipeline(data));
