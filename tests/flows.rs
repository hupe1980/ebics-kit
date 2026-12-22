//! User stories US1–US5 end to end against the test bank.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{PASS, client, keys};
use ebics_kit::hac::Status;
use ebics_kit::testbank::{Fault, TestBank};
use ebics_kit::{
    Client, Date, DateRange, ErrorKind, ExpectedHashes, Keyring, Lang, ReturnCode, State, SystemRng, btf,
};

// ---- US1: onboarding -------------------------------------------------------------

#[test]
fn onboarding_reaches_ready_and_survives_a_restart_at_every_state() {
    let bank = TestBank::new();
    let sub = bank.subscriber("PARTNER1", "USER1").unwrap();
    let mut t = bank.clone();
    let reopen = |k: &Keyring| Keyring::from_bytes(&k.to_bytes(PASS, &mut SystemRng).unwrap(), PASS).unwrap();

    let mut k = Keyring::with_keys(sub, keys("PARTNER1", "USER1"));
    assert_eq!(k.state(), State::KeysCreated);
    assert!(matches!(k.session().unwrap_err().kind(), ErrorKind::NotReady { .. }));

    let ini = k.send_ini(&mut t).unwrap();
    assert!(ini.is_some());
    let mut k = reopen(&k);
    assert_eq!(k.state(), State::IniSent);
    let before = bank.requests();
    assert_eq!(k.send_ini(&mut t).unwrap(), ini, "INI is not sent twice");
    assert_eq!(bank.requests(), before);

    k.send_hia(&mut t).unwrap();
    let mut k = reopen(&k);
    assert_eq!(k.state(), State::LetterPending);

    // Not activated yet.
    let e = k.fetch_bank_keys(&mut t).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::AwaitingActivation { .. }), "{e}");
    assert!(e.to_string().contains("not activated"), "{e}");

    bank.activate("PARTNER1", "USER1");
    let offered = k.fetch_bank_keys(&mut t).unwrap().clone();
    let mut k = reopen(&k);
    assert_eq!(k.state(), State::BankKeysOffered);
    assert!(offered.to_string().contains("not yet verified"));

    k.accept(offered.confirm(&bank.expected_hashes()).unwrap()).unwrap();
    let k = reopen(&k);
    assert_eq!(k.state(), State::Ready);
    let mut client = Client::with_transport(k.session().unwrap(), bank.clone());
    assert!(client.download(&btf::de::CAMT_053).unwrap().is_none());
}

#[test]
fn a_wrong_hash_is_refused_naming_both_values() {
    let bank = TestBank::new();
    let mut k = Keyring::with_keys(bank.subscriber("P", "U").unwrap(), keys("P", "U"));
    let mut t = bank.clone();
    k.send_ini(&mut t).unwrap();
    k.send_hia(&mut t).unwrap();
    bank.activate("P", "U");
    let offered = k.fetch_bank_keys(&mut t).unwrap().clone();
    let real = bank.expected_hashes();
    let wrong = ExpectedHashes::parse(&real.authentication.to_string(), &"AB".repeat(32)).unwrap();
    let e = offered.confirm(&wrong).unwrap_err();
    let msg = e.to_string();
    assert!(matches!(e.kind(), ErrorKind::HashMismatch { key: "encryption", .. }), "{msg}");
    assert!(msg.contains(&"AB".repeat(32)) && msg.contains(&real.encryption.to_string()), "{msg}");
    assert_eq!(k.state(), State::BankKeysOffered);
}

#[test]
fn the_letter_carries_the_three_hashes_in_both_languages() {
    let bank = TestBank::new();
    let k = Keyring::with_keys(bank.subscriber("PARTNER1", "USER1").unwrap(), keys("PARTNER1", "USER1"));
    let letter = k.letter();
    let [a006, x002, e002] = letter.hashes();
    assert_eq!(a006, k.keys().signature_certificate().hash());
    assert_ne!(x002, e002);
    let text = letter.to_string();
    for h in letter.hashes() {
        let [l1, l2] = h.letter_lines();
        assert!(text.contains(&l1) && text.contains(&l2));
    }
    assert!(letter.to_html(Lang::De).contains("Initialisierungsbrief"));
    assert!(letter.to_html(Lang::En).starts_with("<!DOCTYPE html>"));
}

// ---- US2: downloads --------------------------------------------------------------

#[test]
fn download_three_segments_then_acknowledge() {
    let (bank, mut client) = client();
    // Incompressible data: 750 kB → about 1 MB of base64 → three segments of 400 000.
    let data = common::noise(750_000);
    bank.add_download(&btf::de::CAMT_053, data.clone());
    bank.set_segment_chars(400_000);
    let before = bank.requests();
    let d = client.download(&btf::de::CAMT_053).unwrap().unwrap();
    assert_eq!(bank.requests() - before, 3, "initialisation and two transfers");
    assert_eq!(d.data, data);
    d.acknowledge().unwrap();
    assert_eq!(bank.pending_downloads(), 0);
}

#[test]
fn download_without_receipt_or_with_reject_stays_at_the_bank() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_054, b"<x/>".to_vec());
    let d = client.download(&btf::de::CAMT_054).unwrap().unwrap();
    drop(d);
    assert_eq!(bank.pending_downloads(), 1);
    client.download(&btf::de::CAMT_054).unwrap().unwrap().reject().unwrap();
    assert_eq!(bank.pending_downloads(), 1);
    let d = client.download(&btf::de::CAMT_054).unwrap().unwrap();
    assert_eq!(d.data, b"<x/>");
    d.acknowledge().unwrap();
    assert!(client.download(&btf::de::CAMT_054).unwrap().is_none());
}

#[test]
fn download_range_and_hac() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"stmt".to_vec());
    let day = Date::new(2026, 12, 4).unwrap();
    let d = client.download_range(&btf::de::CAMT_053, DateRange::day(day)).unwrap().unwrap();
    d.acknowledge().unwrap();
    client.upload(&btf::de::SCT, b"<pain/>").unwrap();
    let hac = client.download_hac(None).unwrap().unwrap();
    assert!(String::from_utf8_lossy(&hac.data).contains("ORDER_HAC_FINAL_POS"));
    hac.acknowledge().unwrap();
    assert!(client.download_hac(None).unwrap().is_none(), "acknowledged");
}

// ---- The customer protocol and unknown outcomes ------------------------------------

/// 004-settle-and-unpack/SR-002, 004-settle-and-unpack/SR-003 and
/// 004-settle-and-unpack/SR-011
#[test]
fn the_customer_protocol_says_where_each_order_stands() {
    let (bank, mut client) = client();
    let days = DateRange::last_days(1);
    assert!(client.hac(days).unwrap().is_empty());
    for (status, reason) in [
        (Status::Pending, "TS01"),
        (Status::AwaitingSignatures, "DS06"),
        (Status::Accepted, "DS01"),
        (Status::Rejected, "DS0B"),
        (Status::Cancelled, "DS02"),
        (Status::Duplicate, "AM05"),
    ] {
        let file = format!("<pain>{status}</pain>");
        let id = client.upload(&btf::de::SCT, file.as_bytes()).unwrap();
        assert!(bank.set_status(id.as_str(), status));
        let protocol = client.hac(days).unwrap();
        let order = protocol.order(&id).unwrap();
        assert_eq!((order.status(), order.reason().unwrap().code()), (status, reason));
        assert_eq!(order.btf().unwrap().to_string(), btf::de::SCT.to_string());
        assert_eq!(order.steps()[0].user().unwrap().as_str(), "USER1");
        assert_eq!(protocol.find(file.as_bytes()).unwrap().id(), &id);
    }
    assert!(!bank.set_status("ZZZZ", Status::Pending));
    let protocol = client.hac(days).unwrap();
    assert_eq!(protocol.orders().len(), 6);
    assert!(protocol.find(b"never sent").is_none());
    // Reading a period leaves the unread protocol alone.
    assert!(client.download_hac(None).unwrap().is_some());
    let old = DateRange::day(Date::new(2020, 1, 1).unwrap());
    assert!(client.hac(old).unwrap().is_empty());
}

/// 004-settle-and-unpack/SR-001: an upload that breaks off is unknown from the last
/// segment on, and only then; the customer protocol settles it.
#[test]
fn an_upload_that_breaks_off_is_unknown_only_after_the_last_segment() {
    let data = common::noise(1_600_000); // three segments
    for lost in [Fault::AnswerLost, Fault::ConnectionLost, Fault::Http(502)] {
        for at in 0..4 {
            let (bank, mut client) = client();
            bank.inject_after(at, lost.clone());
            let e = client.upload(&btf::de::SCT, &data).unwrap_err();
            assert_eq!(e.outcome_unknown(), at == 3, "{lost:?} at request {at}: {e}");
            assert!(!(e.outcome_unknown() && e.is_retryable()), "{e}");
            let arrived = bank.uploads().len() == 1;
            assert!(!arrived || e.outcome_unknown(), "the bank has it and the caller is not told");
            let protocol = client.hac(DateRange::last_days(1)).unwrap();
            assert_eq!(protocol.find(&data).is_some_and(|o| o.status().is_held()), arrived);
            if arrived {
                assert!(protocol.order(e.order_id().unwrap()).is_some());
            }
        }
    }
}

/// 004-settle-and-unpack/SR-001: which answers to the last segment settle the order.
#[test]
fn a_code_about_the_transaction_does_not_settle_the_order() {
    let send = |at, fault| {
        let (bank, mut client) = client();
        bank.inject_after(at, fault);
        client.upload(&btf::de::SCT, b"<pain/>").unwrap_err()
    };
    for code in [61_099, 61_101, 91_101, 91_102] {
        let code = ReturnCode::technical(code);
        let e = send(1, Fault::Technical(code));
        assert!(e.outcome_unknown() && !e.is_retryable(), "{e}");
        assert_eq!(e.return_code(), Some(code));
        assert!(!send(0, Fault::Technical(code)).outcome_unknown(), "nothing was sent yet");
    }
    let exists = ReturnCode::ORDERID_ALREADY_EXISTS;
    for at in [0, 1] {
        let e = send(at, Fault::Business(exists));
        assert!(e.outcome_unknown() && !e.is_retryable(), "an earlier attempt arrived: {e}");
    }
    let e = send(1, Fault::Business(ReturnCode::AMOUNT_CHECK_FAILED));
    assert!(!e.outcome_unknown(), "{e}");
}

// ---- ZIP containers ----------------------------------------------------------------

#[test]
fn a_container_is_unpacked_and_a_broken_one_stays_available() {
    let (bank, mut client) = client();
    let zip = ebics_kit::testbank::zip(&[("a.xml", b"<a/>"), ("b.xml", b"<b/>")]);
    bank.add_download(&btf::de::CAMT_053, zip.clone());
    bank.add_download(&btf::de::CAMT_053, b"<bare/>".to_vec());
    bank.add_download(&btf::de::CAMT_053, zip[..zip.len() - 1].to_vec());

    let d = client.download(&btf::de::CAMT_053).unwrap().unwrap();
    let files = d.files().unwrap();
    assert_eq!(files.iter().map(|f| &*f.data).collect::<Vec<_>>(), [b"<a/>", b"<b/>"]);
    drop(files);
    d.acknowledge().unwrap();

    let d = client.download(&btf::de::CAMT_053).unwrap().unwrap();
    assert_eq!((d.files().unwrap().len(), &d.files().unwrap()[0].name), (1, &None));
    d.acknowledge().unwrap();

    let d = client.download(&btf::de::CAMT_053).unwrap().unwrap();
    let e = d.files().unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Container { .. }) && !e.is_retryable(), "{e}");
    assert_eq!(d.data, zip[..zip.len() - 1]);
    d.reject().unwrap();
    assert_eq!(bank.pending_downloads(), 1);
}

#[test]
fn bank_refusal_in_a_download_names_the_code_and_phase() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    bank.inject(Fault::Technical(ReturnCode::TX_MESSAGE_REPLAY));
    let e = client.download(&btf::de::CAMT_053).unwrap_err();
    assert_eq!(e.return_code(), Some(ReturnCode::TX_MESSAGE_REPLAY));
    let msg = e.to_string();
    assert!(msg.starts_with("download EOP/DE/-/ZIP/camt.053, initialisation: bank returned 091103"), "{msg}");
    assert!(msg.contains("NTP"), "{msg}");
}

// ---- US3: uploads ----------------------------------------------------------------

#[test]
fn upload_one_byte_and_two_and_a_half_megabytes() {
    let (bank, mut client) = client();
    let id = client.upload(&btf::de::SCT, b"x").unwrap();
    let big = common::noise(2_500_000);
    let before = bank.requests();
    let id2 = client.upload(&btf::de::SDD_CORE, &big).unwrap();
    assert_eq!(bank.requests() - before, 5, "initialisation and four segments of 1 MB");
    let ups = bank.uploads();
    assert_eq!(ups.len(), 2);
    assert_eq!((ups[0].order_id.as_str(), ups[0].data.as_slice()), (id.as_str(), b"x".as_slice()));
    assert_eq!(ups[1].order_id, id2.as_str());
    assert_eq!(ups[1].data, big);
    assert_eq!(ups[1].btf, btf::de::SDD_CORE);
}

#[test]
fn upload_failing_before_the_first_transfer_is_known_not_to_exist() {
    let (bank, mut client) = client();
    bank.inject(Fault::ConnectionLost);
    let e = client.upload(&btf::de::SCT, b"<pain/>").unwrap_err();
    assert!(!e.outcome_unknown());
    assert!(e.is_retryable());
    assert!(bank.uploads().is_empty());
}

#[test]
fn upload_failing_after_the_first_transfer_has_an_unknown_outcome() {
    let (bank, mut client) = client();
    bank.inject_after(1, Fault::AnswerLost);
    let before = bank.requests();
    let e = client.upload(&btf::de::SCT, b"<pain/>").unwrap_err();
    assert_eq!(bank.requests() - before, 2, "one initialisation, one transfer, no resend");
    assert!(e.outcome_unknown(), "{e}");
    assert!(!e.is_retryable());
    assert!(e.order_id().is_some(), "{e}");
    assert!(e.to_string().contains("Client::hac"), "{e}");
    assert_eq!(bank.uploads().len(), 1, "the bank does hold it");
}

#[test]
fn upload_refused_by_the_bank_carries_the_order_id() {
    let (bank, mut client) = client();
    bank.inject_after(1, Fault::Business(ReturnCode::AMOUNT_CHECK_FAILED));
    let e = client.upload(&btf::de::SCT, b"<pain/>").unwrap_err();
    assert_eq!(e.return_code(), Some(ReturnCode::AMOUNT_CHECK_FAILED));
    assert!(!e.outcome_unknown());
    assert!(e.order_id().is_some());
    assert!(bank.uploads().is_empty());
}

#[test]
fn empty_upload_is_refused_before_sending() {
    let (bank, mut client) = client();
    let before = bank.requests();
    let e = client.upload(&btf::de::SCT, b"").unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::Invalid(_)), "{e}");
    assert_eq!(bank.requests(), before);
}

// ---- US4: what the bank offers ---------------------------------------------------

#[test]
fn information_orders() {
    let (bank, mut client) = client();
    bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    let versions = client.hev().unwrap();
    assert!(versions.iter().any(|v| v.protocol == "H005"));
    let rights = client.htd().unwrap();
    assert_eq!(rights.accounts[0].iban.as_deref(), Some("DE02120300000000202051"));
    assert!(rights.permits("BTD", &btf::de::CAMT_053));
    assert!(client.hkd().unwrap().permits("BTU", &btf::de::SCT));
    assert_eq!(client.haa().unwrap(), vec![btf::de::CAMT_053]);
    let params = client.hpd().unwrap();
    assert_eq!(params.host.as_deref(), Some("TESTBANK"));
    assert_eq!(params.protocol_versions, ["H005"]);
    assert!(!params.recovery);
}

#[test]
fn not_offered_is_refused_before_sending() {
    let (bank, mut client) = client();
    bank.permit_upload(&btf::de::SCT);
    client.refresh_rights().unwrap();
    let before = bank.requests();
    let e = client.upload(&btf::de::SDD_B2B, b"x").unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::NotOffered(_)), "{e}");
    let e = client.download(&btf::ch::CAMT_053).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::NotOffered(_)), "{e}");
    assert_eq!(bank.requests(), before);
    client.upload(&btf::de::SCT, b"x").unwrap();
}

// ---- US5: own runtime --------------------------------------------------------------

#[test]
fn step_by_step_with_the_sans_io_core() {
    use ebics_kit::Transport;
    use ebics_kit::core::{Env, download, upload};

    let bank = TestBank::new();
    let keyring = common::onboarded(&bank);
    let session = keyring.session().unwrap();
    let mut http = bank.clone();
    let mut rng = SystemRng;
    let mut env = Env::new(ebics_kit::Timestamp::now(), &mut rng);

    let (mut req, mut step) = upload::begin(&session, &btf::de::SCT, b"<pain/>", &mut env).unwrap();
    let id = loop {
        let resp = http.post(session.url(), req).unwrap().body;
        match step.on_response(&session, &resp).unwrap() {
            upload::Next::Send(r, s) => {
                assert!(s.outcome_unknown());
                (req, step) = (r, s);
            }
            upload::Next::Done(id) => break id,
        }
    };
    assert_eq!(bank.uploads()[0].order_id, id.as_str());

    bank.add_download(&btf::de::CAMT_053, vec![7; 5000]);
    bank.set_segment_chars(1000);
    let (mut req, mut step) =
        download::begin(&session, &download::Order::btd(btf::de::CAMT_053, None), &mut env).unwrap();
    let received = loop {
        let resp = http.post(session.url(), req).unwrap().body;
        match step.on_response(&session, &resp).unwrap() {
            download::Next::Send(r, s) => (req, step) = (r, s),
            download::Next::Done(r) => break r,
            download::Next::NoData => panic!("data expected"),
        }
    };
    assert_eq!(received.data(), &[7; 5000][..]);
    let receipt = received.receipt().request(true, &session).unwrap();
    received.receipt().on_response(&session, &http.post(session.url(), receipt).unwrap().body).unwrap();
    assert_eq!(bank.pending_downloads(), 0);
}

#[test]
fn requests_are_deterministic_for_a_fixed_environment() {
    use ebics_kit::core::{Env, download};
    struct Fixed(u8);
    impl ebics_kit::Rng for Fixed {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), ebics_kit::Error> {
            dest.fill(self.0);
            Ok(())
        }
    }
    let bank = TestBank::new();
    let session = common::onboarded(&bank).session().unwrap();
    let now = ebics_kit::Timestamp::from_unix_millis(1_796_397_600_000);
    let order = download::Order::htd();
    let (a, _) = download::begin(&session, &order, &mut Env::new(now, &mut Fixed(1))).unwrap();
    let (b, _) = download::begin(&session, &order, &mut Env::new(now, &mut Fixed(1))).unwrap();
    let (c, _) = download::begin(&session, &order, &mut Env::new(now, &mut Fixed(2))).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[cfg(feature = "serde")]
#[test]
fn serde_roundtrip_of_states() {
    // Compile-time check that the state types serialise; the format is the caller's.
    fn is_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
    is_serde::<ebics_kit::core::download::Download>();
    is_serde::<ebics_kit::core::download::Receipt>();
    is_serde::<ebics_kit::core::upload::Upload>();
    is_serde::<ebics_kit::Btf>();
    is_serde::<ebics_kit::Date>();
    is_serde::<ebics_kit::Subscriber>();
}

// ---- Key management: HCS and SPR ----------------------------------------------------

fn ready() -> (TestBank, Keyring) {
    let bank = TestBank::new();
    let k = bank.onboard_with("PARTNER1", "USER1", keys("PARTNER1", "USER1")).unwrap();
    (bank, k)
}

fn reopen(k: &Keyring) -> Keyring {
    Keyring::from_bytes(&k.to_bytes(PASS, &mut SystemRng).unwrap(), PASS).unwrap()
}

fn works(bank: &TestBank, k: &Keyring) -> bool {
    Client::with_transport(k.session().unwrap(), bank.clone()).upload(&btf::de::SCT, b"<pain/>").is_ok()
}

#[test]
fn key_change_replaces_all_three_keys_without_a_letter() {
    let (bank, mut k) = ready();
    let old = k.letter().hashes();
    k.prepare_key_change().unwrap();
    let mut k = reopen(&k);
    assert_eq!(k.state(), State::KeyChangePending);
    let pending = k.pending_keys().unwrap().signature_certificate().hash();
    assert!(works(&bank, &k), "orders still run with the current keys before the change is sent");

    let outcome = k.send_key_change(&mut bank.clone()).unwrap();
    assert!(matches!(outcome, ebics_kit::KeyChange::Changed(_)), "{outcome:?}");
    assert_eq!(k.state(), State::Ready);
    assert_eq!(k.keys().signature_certificate().hash(), pending);
    assert!(k.letter().hashes().iter().zip(&old).all(|(a, b)| a != b));
    assert_eq!(bank.key_changes(), 1);
    assert!(works(&bank, &k));
    let mut c = Client::with_transport(k.session().unwrap(), bank.clone());
    bank.add_download(&btf::de::CAMT_053, b"stmt".to_vec());
    c.download(&btf::de::CAMT_053).unwrap().unwrap().acknowledge().unwrap();
}

#[test]
fn refused_key_change_keeps_the_old_keys() {
    let (bank, mut k) = ready();
    let old = k.keys().signature_certificate().hash();
    k.prepare_key_change().unwrap();
    bank.inject_after(1, Fault::Business(ReturnCode::business(91_219)));
    let e = k.send_key_change(&mut bank.clone()).unwrap_err();
    assert!(!e.outcome_unknown(), "{e}");
    assert_eq!(k.state(), State::Ready);
    assert_eq!(k.keys().signature_certificate().hash(), old);
    assert!(works(&bank, &k));
}

#[test]
fn lost_answer_after_the_bank_applied_the_change_is_resolved_without_a_second_hcs() {
    let (bank, mut k) = ready();
    k.prepare_key_change().unwrap();
    bank.inject_after(1, Fault::AnswerLost);
    let e = k.send_key_change(&mut bank.clone()).unwrap_err();
    assert!(e.outcome_unknown(), "{e}");
    let mut k = reopen(&k);
    assert_eq!(k.state(), State::KeyChangePending);
    assert!(matches!(k.session().unwrap_err().kind(), ErrorKind::NotReady { .. }));
    assert_eq!(bank.key_changes(), 1);

    assert_eq!(k.send_key_change(&mut bank.clone()).unwrap(), ebics_kit::KeyChange::AlreadyActive);
    assert_eq!(bank.key_changes(), 1, "no second HCS");
    assert!(works(&bank, &k));
}

#[test]
fn lost_request_before_the_bank_applied_the_change_sends_it_again() {
    let (bank, mut k) = ready();
    k.prepare_key_change().unwrap();
    bank.inject_after(1, Fault::ConnectionLost);
    assert!(k.send_key_change(&mut bank.clone()).unwrap_err().outcome_unknown());
    assert_eq!(bank.key_changes(), 0);
    assert!(matches!(k.send_key_change(&mut bank.clone()).unwrap(), ebics_kit::KeyChange::Changed(_)));
    assert_eq!(bank.key_changes(), 1);
    assert!(works(&bank, &k));
}

#[test]
fn a_crash_before_saving_the_outcome_never_loses_the_keys_the_bank_holds() {
    let (bank, mut k) = ready();
    k.prepare_key_change().unwrap();
    let saved = k.to_bytes(PASS, &mut SystemRng).unwrap();
    bank.inject_after(1, Fault::AnswerLost);
    let _ = k.send_key_change(&mut bank.clone());
    // The process died here: the file still says "pending, not attempted".
    let mut k = Keyring::from_bytes(&saved, PASS).unwrap();
    assert_eq!(k.send_key_change(&mut bank.clone()).unwrap(), ebics_kit::KeyChange::AlreadyActive);
    assert_eq!(bank.key_changes(), 1);
    assert!(works(&bank, &k));
}

#[test]
fn suspension_stops_the_keys_and_restart_onboards_again() {
    let (bank, mut k) = ready();
    k.suspend(&mut bank.clone()).unwrap();
    assert_eq!(k.state(), State::Suspended);
    assert!(!bank.is_active("PARTNER1", "USER1"));
    let k2 = reopen(&k);
    assert!(matches!(k2.session().unwrap_err().kind(), ErrorKind::Suspended));
    assert!(k2.session().unwrap_err().to_string().contains("restart"));

    let mut k = k2;
    k.restart().unwrap();
    assert_eq!(k.state(), State::KeysCreated);
    let mut t = bank.clone();
    k.send_ini(&mut t).unwrap();
    k.send_hia(&mut t).unwrap();
    bank.activate("PARTNER1", "USER1");
    let offered = k.fetch_bank_keys(&mut t).unwrap().clone();
    k.accept(offered.confirm(&bank.expected_hashes()).unwrap()).unwrap();
    assert!(works(&bank, &k));
}

#[test]
fn lost_suspension_answer_is_an_unknown_outcome() {
    let (bank, mut k) = ready();
    bank.inject(Fault::AnswerLost);
    let e = k.suspend(&mut bank.clone()).unwrap_err();
    assert!(e.outcome_unknown(), "{e}");
    assert_eq!(k.state(), State::Ready, "suspended only on a verified answer");
    assert!(!bank.is_active("PARTNER1", "USER1"));
    // Sending it again is harmless: the bank refuses the suspended subscriber.
    assert!(k.suspend(&mut bank.clone()).is_err());

    let (bank, mut k) = ready();
    assert!(k.restart().is_err(), "only a suspended keyring starts over");
    k.prepare_key_change().unwrap();
    bank.inject_after(1, Fault::AnswerLost);
    let _ = k.send_key_change(&mut bank.clone());
    k.suspend(&mut bank.clone()).unwrap();
    assert!(!bank.is_active("PARTNER1", "USER1"), "signed with the keys the bank held");
}
