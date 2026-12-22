#![no_main]
//! The customer protocol: the reader, the grouping and the status table.
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::hac(data));
