#![no_main]
//! The order data of HTD, HKD, HAA and HPD.
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::info(data));
