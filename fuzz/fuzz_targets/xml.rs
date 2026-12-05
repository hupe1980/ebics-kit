#![no_main]
//! The XML reader, C14N and the writer over whatever the reader accepts.
libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::xml(data));
