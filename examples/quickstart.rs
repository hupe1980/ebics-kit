//! Daily use: statements down, a payment file up, the customer protocol.
//!
//! Runs against the in-process test bank, so it needs no bank and no network:
//!
//! ```console
//! cargo run --example quickstart --features testbank
//! ```
//!
//! Against a real bank the only change is the first lines: open the keyring that
//! `examples/onboarding.rs` wrote and build the client with `Client::new`, which speaks
//! HTTPS through `ureq`.
//!
//! ```no_run
//! # fn main() -> Result<(), ebics_kit::Error> {
//! let keyring = ebics_kit::Keyring::open("acme.ebics", "the passphrase")?;
//! let mut client = ebics_kit::Client::new(keyring.session()?)?;
//! # Ok(()) }
//! ```

use ebics_kit::testbank::TestBank;
use ebics_kit::{Client, btf};

fn main() -> Result<(), ebics_kit::Error> {
    // The test bank plays the bank, and onboarding (INI, HIA, letter, HPB) is done.
    let bank = TestBank::new();
    bank.add_download(&btf::de::CAMT_053, b"<Document>end-of-day statement</Document>".to_vec());
    let keyring = bank.onboard("PARTNER1", "USER1")?;
    let mut client = Client::with_transport(keyring.session()?, bank.clone());

    // Statements: download, store, then acknowledge. Without the receipt the bank
    // offers the same file again next time; nothing is lost if the program stops here.
    while let Some(statement) = client.download(&btf::de::CAMT_053)? {
        println!("camt.053: {} bytes", statement.data.len());
        statement.acknowledge()?;
    }

    // A payment file: the bank answers with an order ID before it processes the file.
    let order = client.upload(&btf::de::SCT, b"<Document>pain.001</Document>")?;
    println!("uploaded pain.001 as order {order}");

    // What the bank allows this subscriber, and what it did with recent orders.
    let rights = client.refresh_rights()?;
    println!("{} permissions, {} accounts", rights.permissions.len(), rights.accounts.len());
    if let Some(protocol) = client.hac(None)? {
        println!("customer protocol (HAC): {} bytes", protocol.data.len());
        protocol.acknowledge()?;
    }
    Ok(())
}
