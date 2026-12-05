//! Onboarding a new subscriber, step by step, as a program run once per step would do it.
//!
//! ```console
//! cargo run --example onboarding --features testbank
//! ```
//!
//! The keyring file records where onboarding stands, so each step may run in a separate
//! process, days apart. Each call is idempotent: a second `send_ini` sends nothing.

use ebics_kit::testbank::TestBank;
use ebics_kit::{ErrorKind, ExpectedHashes, Keyring, Lang, State};

const PASSPHRASE: &str = "correct horse battery staple";

fn main() -> Result<(), ebics_kit::Error> {
    let bank = TestBank::new();
    let mut transport = bank.clone();
    let path = std::env::temp_dir().join(format!("ebics-kit-example-{}.ebics", std::process::id()));

    // 1. Keys: three RSA 3072 keys with self-signed certificates, in an encrypted file.
    //    Against a real bank: Subscriber::new(url, host, partner, user) from its letter.
    let keyring = Keyring::create(bank.subscriber("PARTNER1", "USER1")?)?;
    keyring.save(&path, PASSPHRASE)?;
    println!("1. {:?}: {}", keyring.state(), keyring.state().next_step());

    // 2. Send the public keys. INI carries the signature key, HIA the other two.
    let mut keyring = Keyring::open(&path, PASSPHRASE)?;
    keyring.send_ini(&mut transport)?;
    keyring.send_hia(&mut transport)?;
    keyring.save(&path, PASSPHRASE)?;
    println!("2. {:?}: {}", keyring.state(), keyring.state().next_step());

    // 3. The initialisation letter: print it, sign it, send it to the bank.
    let letter = keyring.letter();
    let html = letter.to_html(Lang::En);
    println!("3. letter ready ({} bytes of HTML); first lines:", html.len());
    for line in letter.to_text(Lang::En).lines().take(4) {
        println!("   | {line}");
    }

    // 4. Until the bank activates the subscriber, HPB says so and nothing changes.
    let e = keyring.fetch_bank_keys(&mut transport).map(|_| ()).expect_err("not activated yet");
    assert!(matches!(e.kind(), ErrorKind::AwaitingActivation { .. }));
    println!("4. {e}");
    bank.activate("PARTNER1", "USER1"); // the bank clerk, days later

    // 5. The bank's keys arrive unverified. Compare their hashes with the ones the bank
    //    published (its letter or portal), typed in by a person, never read from the wire.
    let offered = keyring.fetch_bank_keys(&mut transport)?.clone();
    println!("5. {offered}");
    let published = bank.expected_hashes();
    let typed =
        ExpectedHashes::parse(&published.authentication.to_string(), &published.encryption.to_string())?;
    keyring.accept(offered.confirm(&typed)?)?;
    keyring.save(&path, PASSPHRASE)?;
    assert_eq!(keyring.state(), State::Ready);
    println!("6. {:?}: {}", keyring.state(), keyring.state().next_step());

    std::fs::remove_file(&path).ok();
    Ok(())
}
