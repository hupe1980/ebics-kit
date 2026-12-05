#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::sync::OnceLock;

use ebics_kit::testbank::TestBank;
use ebics_kit::{Client, Keyring, Keys, KeysPkcs8, SystemRng, Timestamp};

/// Key generation is slow; the tests share one key set, certified per subscriber.
pub fn keys(partner: &str, user: &str) -> Keys {
    static PKCS8: OnceLock<KeysPkcs8> = OnceLock::new();
    let bank = TestBank::new();
    let sub = bank.subscriber(partner, user).unwrap();
    let p = PKCS8.get_or_init(|| Keys::generate(&sub).unwrap().to_pkcs8().unwrap());
    Keys::import(&sub, p, Timestamp::now(), &mut SystemRng).unwrap()
}

pub fn onboarded(bank: &TestBank) -> Keyring {
    bank.onboard_with("PARTNER1", "USER1", keys("PARTNER1", "USER1")).unwrap()
}

pub fn client() -> (TestBank, Client<TestBank>) {
    let bank = TestBank::new();
    let keyring = onboarded(&bank);
    let client = Client::with_transport(keyring.session().unwrap(), bank.clone());
    (bank, client)
}

pub const PASS: &str = "correct horse battery staple";

/// Incompressible test data (xorshift).
pub fn noise(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}
