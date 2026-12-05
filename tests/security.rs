//! Security scenarios across the public API that unit tests do not cover: tampered
//! responses, replays, leaked secrets, hostile input.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{PASS, client, keys};
use ebics_kit::testbank::{Fault, TestBank};
use ebics_kit::{ErrorKind, Keyring, KeyringError, ReturnCode, SystemRng, Verification, btf};

fn keyring() -> Keyring {
    let bank = TestBank::new();
    common::onboarded(&bank)
}

// SR-007: nothing readable in the keyring file.
#[test]
fn keyring_file_reveals_nothing() {
    let k = keyring();
    let bytes = k.to_bytes(PASS, &mut SystemRng).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    for secret in ["PARTNER1", "USER1", "TESTBANK", "testbank.invalid"] {
        assert!(!text.contains(secret), "{secret} visible");
    }
    // A certificate in base64. (Three characters like "MII" would match ciphertext by
    // chance: compare 40.)
    let cert = base64_of(k.keys().signature_certificate().der());
    assert!(!text.contains(&cert[40..80]), "certificate visible");
    let pkcs8 = k.keys().to_pkcs8().unwrap();
    let b64 = base64_of(&pkcs8.signature[40..70]);
    assert!(!text.contains(&b64[..20]));
}

fn base64_of(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3)
        .flat_map(|c| {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            [18, 12, 6, 0].map(|s| T[(n >> s & 63) as usize] as char)
        })
        .collect()
}

// SR-008: every byte is authenticated; a wrong passphrase and tampering look the same.
#[test]
fn keyring_tamper_and_insertion_are_detected() {
    let k = keyring();
    let bytes = k.to_bytes(PASS, &mut SystemRng).unwrap();
    let wrong = Keyring::from_bytes(&bytes, "another long passphrase").unwrap_err();
    assert!(matches!(wrong.kind(), ErrorKind::Keyring(KeyringError::WrongPassphraseOrTampered)));

    // Flip one character of the base64 body.
    let mut flipped = bytes.clone();
    let pos = flipped.len() - 10;
    flipped[pos] = if flipped[pos] == b'A' { b'B' } else { b'A' };
    let e = Keyring::from_bytes(&flipped, PASS).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Keyring(KeyringError::WrongPassphraseOrTampered)), "{e}");

    // Lower the iteration count in the header (associated data).
    let text = String::from_utf8(bytes.clone()).unwrap().replacen(" 600000 ", " 100000 ", 1);
    let e = Keyring::from_bytes(text.as_bytes(), PASS).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Keyring(KeyringError::WrongPassphraseOrTampered)), "{e}");

    // Insert a block before the tag.
    let text = String::from_utf8(bytes).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    let last = lines.len() - 1;
    lines.insert(last, "AAAAAAAAAAAAAAAAAAAAAAAA");
    let e = Keyring::from_bytes(lines.join("\n").as_bytes(), PASS).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Keyring(_)), "{e}");
}

// SR-009: short passphrases are refused; the file is private to its owner.
#[test]
fn keyring_passphrase_length_and_file_mode() {
    let k = keyring();
    let e = k.to_bytes("short", &mut SystemRng).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Keyring(KeyringError::WeakPassphrase { min: 12 })));
    let dir = std::env::temp_dir().join(format!("ebics-kit-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("acme.ebics");
    k.save(&path, PASS).unwrap();
    k.save(&path, PASS).unwrap(); // atomic replace
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let back = Keyring::open(&path, PASS).unwrap();
    assert_eq!(back.state(), k.state());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary files left");
    std::fs::remove_dir_all(&dir).unwrap();
}

// SR-006: Debug never shows private keys.
#[test]
fn debug_output_is_redacted() {
    let k = keyring();
    let dbg = format!("{k:?} {:?} {:?} {:?}", k.keys(), k.keys().to_pkcs8().unwrap(), k.session().unwrap());
    let pkcs8 = k.keys().to_pkcs8().unwrap();
    assert!(!dbg.contains(&format!("{:?}", &pkcs8.signature[..8])), "{dbg}");
    assert!(dbg.contains("KeysPkcs8 { .. }"));
}

// SR-002: a response signed with another key is refused.
#[test]
fn foreign_signature_is_untrusted() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    bank.inject(Fault::ForeignSignature);
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Untrusted(Verification::Signature)), "{e}");
}

// SR-002/SR-003: a changed signed field is refused.
#[test]
fn tampered_signed_field_is_untrusted() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    bank.inject(Fault::Tamper {
        from: "<ReturnCode authenticate=\"true\">000000".into(),
        to: "<ReturnCode authenticate=\"true\">090005".into(),
    });
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Untrusted(Verification::Digest)), "{e}");
}

// SR-004/SR-017: tampered order data fails one integrity check, never yields data.
#[test]
fn tampered_order_data_fails_integrity() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, common::noise(5000));
    bank.inject(Fault::Tamper { from: "<OrderData>".into(), to: "<OrderData>AAAA".into() });
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Integrity(_)), "{e}");
    assert_eq!(bank.pending_downloads(), 1);
}

// SR-013: segments must arrive in order.
#[test]
fn segment_out_of_order_is_refused() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, common::noise(5000));
    bank.set_segment_chars(2000);
    bank.inject_after(
        1,
        Fault::Tamper { from: "lastSegment=\"false\">2<".into(), to: "lastSegment=\"false\">3<".into() },
    );
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    // The segment number is signed: changing it breaks the digest first.
    assert!(matches!(e.kind(), ErrorKind::Untrusted(_) | ErrorKind::Integrity(_)), "{e}");
}

// SR-014: the segment count is bounded.
#[test]
fn too_many_segments_hit_the_limit() {
    let bank = TestBank::new();
    let session = common::onboarded(&bank)
        .session()
        .unwrap()
        .with_limits(ebics_kit::Limits { max_segments: 2, ..Default::default() });
    let mut client = ebics_kit::Client::with_transport(session, bank.clone());
    bank.add_download(&btf::de::CAMT_053, common::noise(5000));
    bank.set_segment_chars(1000);
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Limit { name: "max_segments", .. }), "{e}");
}

// SR-005 and the common failures: actionable messages.
#[test]
fn non_ebics_answers_and_changed_bank_keys() {
    let (bank, mut client) = client();
    bank.inject(Fault::Http(503));
    let e = client.htd().unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::NotEbics { status: 503, .. }), "{e}");
    assert!(e.is_retryable());
    bank.inject(Fault::Technical(ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED));
    let e = client.htd().unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::BankKeysChanged), "{e}");
    assert!(e.to_string().contains("changed its keys"));
}

// SR-011: nonces never repeat; the bank's replay check never fires.
#[test]
fn nonces_are_unique() {
    let (_bank, mut client) = client();
    for _ in 0..50 {
        client.hpd().unwrap();
    }
}

// SR-011: a clock before 2026 is refused before sending.
#[test]
fn wrong_clock_is_refused() {
    use ebics_kit::core::{Env, download};
    let bank = TestBank::new();
    let session = common::onboarded(&bank).session().unwrap();
    let mut rng = SystemRng;
    let mut env = Env::new(ebics_kit::Timestamp::from_unix_millis(0), &mut rng);
    let e = download::begin(&session, &download::Order::htd(), &mut env).unwrap_err();
    assert!(e.to_string().contains("NTP"), "{e}");
}

// SR-001: bank keys are not trusted without the hash check; another subscriber's keys
// cannot be accepted.
#[test]
fn accept_requires_the_offered_keys() {
    let bank = TestBank::new();
    let mut k = Keyring::with_keys(bank.subscriber("P", "U").unwrap(), keys("P", "U"));
    let other = common::onboarded(&bank);
    let foreign = other.session().unwrap().bank_keys().clone();
    let e = k.accept(foreign).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::NotReady { .. }), "{e}");
}

// SR-003: an unsigned second header after the signed one is refused; neither return
// code reaches the caller.
#[test]
fn unsigned_second_header_is_refused() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    bank.inject(Fault::Tamper {
        from: "</header>".into(),
        to: "</header><header><static/><mutable><ReturnCode>090005</ReturnCode></mutable></header>".into(),
    });
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Untrusted(_)), "{e}");
    assert!(e.return_code().is_none(), "{e}");
    assert_eq!(bank.pending_downloads(), 1);
}

/// Swaps the `OrderData` text of two responses.
fn swap_order_data(a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (a, b) = (String::from_utf8(a.to_vec()).unwrap(), String::from_utf8(b.to_vec()).unwrap());
    let span = |s: &str| {
        let start = s.find("<OrderData>").unwrap() + "<OrderData>".len();
        (start, s.find("</OrderData>").unwrap())
    };
    let ((a0, a1), (b0, b1)) = (span(&a), span(&b));
    let a2 = format!("{}{}{}", &a[..a0], &b[b0..b1], &a[a1..]);
    let b2 = format!("{}{}{}", &b[..b0], &a[a0..a1], &b[b1..]);
    (a2.into_bytes(), b2.into_bytes())
}

// SR-004: the order data of segments 2 and 3 swapped (each response still validly
// signed, since OrderData is outside the signed set) yields an error, never data.
#[test]
fn swapped_segment_data_is_refused() {
    use ebics_kit::Transport;
    use ebics_kit::core::{Env, download};

    let bank = TestBank::new();
    let session = common::onboarded(&bank).session().unwrap();
    bank.add_download(&btf::de::CAMT_053, common::noise(5000));
    bank.set_segment_chars(2400); // 6.7k base64 characters: three segments
    let mut http = bank.clone();
    let mut rng = SystemRng;
    let order = download::Order::btd(btf::de::CAMT_053.clone(), None);
    let (req, step) =
        download::begin(&session, &order, &mut Env::new(ebics_kit::Timestamp::now(), &mut rng)).unwrap();
    let r1 = http.post(session.url(), req).unwrap().body;
    let download::Next::Send(req, step) = step.on_response(&session, &r1).unwrap() else {
        panic!("three segments expected")
    };
    let r2 = http.post(session.url(), req).unwrap().body;
    let fork = step.clone();
    let download::Next::Send(req, _) = step.on_response(&session, &r2).unwrap() else {
        panic!("three segments expected")
    };
    let r3 = http.post(session.url(), req).unwrap().body;

    let (r2, r3) = swap_order_data(&r2, &r3);
    let download::Next::Send(_, step) = fork.on_response(&session, &r2).unwrap() else {
        panic!("three segments expected")
    };
    match step.on_response(&session, &r3) {
        Err(e) => assert!(matches!(e.kind(), ErrorKind::Integrity(_) | ErrorKind::Untrusted(_)), "{e}"),
        Ok(_) => panic!("swapped segments were accepted"),
    }
    assert_eq!(bank.pending_downloads(), 1, "no receipt");
}

/// Whether `haystack` shows `secret` in any of the forms a formatter or serialiser
/// would use: raw, `Debug` of a byte slice, hex or base64.
fn shows(haystack: &str, secret: &[u8]) -> bool {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    haystack.contains(&format!("{secret:?}")[1..30])
        || haystack.to_lowercase().contains(&hex)
        || haystack.contains(&base64_of(secret)[..20])
        || haystack.as_bytes().windows(secret.len()).any(|w| w == secret)
}

const PLAINTEXT: &[u8] = b"PLAINTEXT-ORDER-DATA-0123456789";

// SR-006: Debug and Display of keys, session, letter and a transaction in progress
// show no private key bytes and no order data.
#[test]
fn formatted_state_shows_no_secrets() {
    use ebics_kit::core::{Env, upload};
    let bank = TestBank::new();
    let k = common::onboarded(&bank);
    let session = k.session().unwrap();
    let mut rng = SystemRng;
    let (_, up) = upload::begin(
        &session,
        &btf::de::SCT,
        PLAINTEXT,
        &mut Env::new(ebics_kit::Timestamp::now(), &mut rng),
    )
    .unwrap();
    let out = format!("{k:?} {:?} {session:?} {up:?} {} {}", k.keys(), k.letter(), k.state());
    let pkcs8 = k.keys().to_pkcs8().unwrap();
    for key in [&pkcs8.signature, &pkcs8.authentication, &pkcs8.encryption] {
        for w in key[40..].chunks(24).take(20) {
            assert!(!shows(&out, w), "private key bytes visible");
        }
    }
    assert!(!shows(&out, PLAINTEXT));
}

// SR-010: serialised upload and download states hold ciphertext only.
#[cfg(feature = "serde")]
#[test]
fn serialised_states_hold_no_plaintext() {
    use ebics_kit::Transport;
    use ebics_kit::core::{Env, download, upload};
    let bank = TestBank::new();
    let k = common::onboarded(&bank);
    let session = k.session().unwrap();
    let mut rng = SystemRng;
    let mut env = Env::new(ebics_kit::Timestamp::now(), &mut rng);
    // Incompressible around the marker, so the download takes several segments.
    let data = [common::noise(3000), PLAINTEXT.to_vec(), common::noise(3000)].concat();

    let (req, up) = upload::begin(&session, &btf::de::SCT, &data, &mut env).unwrap();
    let mut http = bank.clone();
    let resp = http.post(session.url(), req).unwrap().body;
    let upload::Next::Send(_, up) = up.on_response(&session, &resp).unwrap() else {
        panic!("transfer expected")
    };
    let up_json = serde_json::to_string(&up).unwrap();

    bank.add_download(&btf::de::CAMT_053, data);
    bank.set_segment_chars(400);
    let (req, down) =
        download::begin(&session, &download::Order::btd(btf::de::CAMT_053.clone(), None), &mut env).unwrap();
    let resp = http.post(session.url(), req).unwrap().body;
    let download::Next::Send(_, down) = down.on_response(&session, &resp).unwrap() else {
        panic!("transfer expected")
    };
    let down_json = serde_json::to_string(&down).unwrap();

    let pkcs8 = k.keys().to_pkcs8().unwrap();
    for json in [&up_json, &down_json] {
        assert!(!shows(json, PLAINTEXT), "plaintext order data serialised");
        for w in pkcs8.encryption[40..].chunks(24).take(20) {
            assert!(!shows(json, w), "private key bytes serialised");
        }
    }
}

// SR-016: every value in the HTML letter is escaped. A host ID may contain `<` and `>`.
#[test]
fn letter_html_escapes_the_subscriber() {
    let sub = ebics_kit::Subscriber::new("https://bank.example/ebics", "<script>", "P", "U").unwrap();
    let k = Keyring::with_keys(sub.clone(), ebics_kit::Keys::generate(&sub).unwrap());
    let html = k.letter().to_html(ebics_kit::Lang::En);
    assert!(html.contains("&lt;script&gt;"), "{html}");
    assert!(!html.contains("<script>"));
}

// 003-key-management/SR-005: pending keys are kept like current keys.
#[test]
fn pending_keys_stay_secret() {
    let mut k = keyring();
    k.prepare_key_change().unwrap();
    let saved = k.to_bytes(PASS, &mut SystemRng).unwrap();
    let file = String::from_utf8_lossy(&saved).into_owned();
    let out = format!("{k:?} {:?} {}", k.pending_keys().unwrap(), k.state());
    let pkcs8 = k.pending_keys().unwrap().to_pkcs8().unwrap();
    for key in [&pkcs8.signature, &pkcs8.authentication, &pkcs8.encryption] {
        for w in key[40..].chunks(24).take(20) {
            assert!(!shows(&out, w), "pending key bytes in Debug");
            assert!(!shows(&file, w), "pending key bytes in the file");
        }
    }
}
