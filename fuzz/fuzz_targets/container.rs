#![no_main]
//! ZIP containers.
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::container(data));
