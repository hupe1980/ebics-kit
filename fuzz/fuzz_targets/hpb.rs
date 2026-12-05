#![no_main]
//! The HPB response and its order data, for an onboarded test-bank subscriber.
use std::sync::OnceLock;

use ebics_kit::Session;
use ebics_kit::testbank::TestBank;

fn session() -> &'static Session {
    static S: OnceLock<Session> = OnceLock::new();
    S.get_or_init(|| {
        let bank = TestBank::new();
        bank.onboard("PARTNER1", "USER1").and_then(|k| k.session()).expect("test bank onboards")
    })
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| ebics_kit::fuzzing::hpb(session(), data));
