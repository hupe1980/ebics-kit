//! Against a real bank: PostFinance's EBICS test platform or any other bank that issued
//! test access. Ignored by default; nothing here is run in CI.
//!
//! ```console
//! EBICS_KEYRING=postfinance.ebics EBICS_PASSPHRASE='…' \
//!     cargo test --test live -- --ignored --nocapture
//! ```
//!
//! The keyring must be `Ready` (run `examples/onboarding.rs` against the bank first, with
//! its URL and IDs). Only orders that change nothing at the bank are sent: HEV, HPD, HTD
//! and HAA. No download is acknowledged and nothing is uploaded.
#![cfg(feature = "ureq")]
#![allow(clippy::unwrap_used, clippy::panic)]

use ebics_kit::{Client, Keyring};

fn keyring() -> Option<Keyring> {
    let path = std::env::var("EBICS_KEYRING").ok()?;
    let pass = std::env::var("EBICS_PASSPHRASE").expect("EBICS_PASSPHRASE is set with EBICS_KEYRING");
    Some(Keyring::open(path, &pass).unwrap())
}

#[test]
#[ignore = "talks to a real bank; set EBICS_KEYRING and EBICS_PASSPHRASE"]
fn read_only_orders_against_a_real_bank() {
    let Some(keyring) = keyring() else {
        eprintln!("EBICS_KEYRING is not set; nothing to do");
        return;
    };
    println!("subscriber: {}", keyring.subscriber());
    let mut client = Client::new(keyring.session().unwrap()).unwrap();

    let versions = client.hev().unwrap();
    println!("HEV: {versions:?}");
    assert!(versions.iter().any(|v| v.protocol == "H005"), "the bank offers H005");

    let params = client.hpd().unwrap();
    println!("HPD: {params:?}");

    let rights = client.refresh_rights().unwrap();
    println!("HTD: {} accounts, {} permissions", rights.accounts.len(), rights.permissions.len());

    for btf in client.haa().unwrap() {
        println!("HAA: {btf}");
    }
}
