#![no_main]
//! The unsigned key-management response (INI, HIA).
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::keymgmt(data));
