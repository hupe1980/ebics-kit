//! The `ebics` command against the ebics-kit test bank, in-process, through the same `run`
//! the binary calls.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::{Ctx, exit, run};
use ebics_kit::hac::Status;
use ebics_kit::testbank::{self, Fault, TestBank};
use ebics_kit::{Keyring, ReturnCode, Timestamp, Transport, btf};

const PASS: &str = "correct horse battery staple";

#[derive(Clone, Default)]
struct Buf(Rc<RefCell<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.borrow_mut())).unwrap()
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
    }
    fn error_json(&self) -> serde_json::Value {
        serde_json::from_str(&self.err).unwrap_or_else(|e| panic!("{e}: {}", self.err))
    }
}

/// One operator machine: a configuration directory, an environment, a terminal and a
/// clock, talking to one test bank.
struct Op {
    bank: TestBank,
    dir: PathBuf,
    vars: Vec<(String, String)>,
    answers: Rc<RefCell<VecDeque<String>>>,
    clock: Rc<Cell<i64>>,
    log: Buf,
}

impl Op {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ebics-cmd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in")).unwrap();
        let vars = vec![
            ("EBICS_CONFIG_DIR".to_owned(), dir.join("cfg").display().to_string()),
            ("EBICS_PASSPHRASE".to_owned(), PASS.to_owned()),
        ];
        Self {
            bank: TestBank::new(),
            dir,
            vars,
            answers: Rc::default(),
            clock: Rc::new(Cell::new(1_764_930_905_000)),
            log: Buf::default(),
        }
    }

    fn unset(&mut self, var: &str) {
        self.vars.retain(|(k, _)| k != var);
    }

    /// Lines typed at the next prompts; without any, no terminal is attached.
    fn type_lines(&self, lines: &[&str]) {
        self.answers.borrow_mut().extend(lines.iter().map(|s| (*s).to_owned()));
    }

    fn run(&self, args: &[&str]) -> Run {
        let (out, err) = (Buf::default(), Buf::default());
        let bank = self.bank.clone();
        let vars = self.vars.clone();
        let answers = self.answers.clone();
        let clock = self.clock.clone();
        let mut ctx = Ctx {
            connect: Box::new(move || Ok(Box::new(bank.clone()) as Box<dyn Transport>)),
            env: Box::new(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())),
            prompt: Box::new(move |_, _| answers.borrow_mut().pop_front()),
            now: Box::new(move || Timestamp::from_unix_millis(clock.get())),
            out: Box::new(out.clone()),
            err: Box::new(err.clone()),
        };
        let code = run(std::iter::once("ebics").chain(args.iter().copied()), &mut ctx);
        let r = Run { code, out: out.take(), err: err.take() };
        let mut log = self.log.clone();
        let _ = write!(log, "{}{}", r.out, r.err);
        r
    }

    fn keyring_path(&self) -> PathBuf {
        self.dir.join("cfg/default.ebics")
    }

    fn setup(&self) -> Run {
        self.run(&[
            "setup",
            "--url",
            testbank::URL,
            "--host",
            testbank::HOST,
            "--partner",
            "PARTNER1",
            "--user",
            "USER1",
        ])
    }

    fn hashes(&self) -> (String, String) {
        let h = self.bank.expected_hashes();
        (h.authentication.to_string(), h.encryption.to_string())
    }

    /// setup, activation by the bank, accept with the bank's hashes.
    fn onboard(&self) {
        assert_eq!(self.setup().code, exit::OK);
        self.bank.activate("PARTNER1", "USER1");
        let (a, e) = self.hashes();
        let r = self.run(&["accept", "--authentication-hash", &a, "--encryption-hash", &e]);
        assert_eq!(r.code, exit::OK, "{}", r.err);
    }

    fn files(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn path(&self, rel: &str) -> String {
        self.dir.join(rel).display().to_string()
    }
}

impl Drop for Op {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// --- US1: onboarding ------------------------------------------------------------------

#[test]
fn onboarding_from_nothing_to_ready() {
    let op = Op::new("onboard");
    let r = op.setup();
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.contains("letter_pending") && r.out.contains("ebics accept"), "{}", r.out);
    let letter = op.dir.join("cfg/default-letter.html");
    assert!(std::fs::read_to_string(&letter).unwrap().contains("USER1"));

    let r = op.run(&["status", "--json"]);
    assert_eq!(r.json()["state"], "letter_pending");
    assert_eq!(r.json()["subscriber"]["partner"], "PARTNER1");

    // Not activated yet: waiting.
    let r = op.run(&["accept", "--trust-on-first-use"]);
    assert_eq!(r.code, exit::WAITING, "{}", r.err);
    assert!(r.err.contains("ebics accept"), "{}", r.err);

    op.bank.activate("PARTNER1", "USER1");
    let (a, e) = op.hashes();
    let r = op.run(&["accept", "--authentication-hash", &a, "--encryption-hash", &e, "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["state"], "ready");
    assert_eq!(r.json()["trusted_on_first_use"], false);
    assert_eq!(op.run(&["status", "--json"]).json()["state"], "ready");
}

#[test]
fn accept_refuses_a_wrong_hash_and_takes_typed_ones_in_any_layout() {
    let op = Op::new("hashes");
    op.setup();
    op.bank.activate("PARTNER1", "USER1");
    let (a, e) = op.hashes();
    let mut wrong = e.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == '0' { '1' } else { '0' });
    let r = op.run(&["accept", "--authentication-hash", &a, "--encryption-hash", &wrong]);
    assert_eq!(r.code, exit::FAILURE);
    let flat = |h: &str| h.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_uppercase();
    let shown = flat(&r.err);
    assert!(r.err.contains("encryption"), "{}", r.err);
    assert!(shown.contains(&flat(&wrong)) && shown.contains(&flat(&e)), "both hashes are shown: {}", r.err);
    assert_eq!(op.run(&["status", "--json"]).json()["state"], "letter_pending");

    // Typed at the prompt, lower case with colons.
    let colons = |h: &str| {
        let hex: String = h.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_lowercase();
        hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":")
    };
    op.type_lines(&[&colons(&a), &colons(&e)]);
    let r = op.run(&["accept"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.err.contains("Authentication (X002)"), "the offered hashes are shown before asking: {}", r.err);
    assert_eq!(op.run(&["status", "--json"]).json()["state"], "ready");
}

#[test]
fn accept_without_hashes_or_terminal_is_a_usage_error() {
    let op = Op::new("nohash");
    op.setup();
    op.bank.activate("PARTNER1", "USER1");
    let r = op.run(&["accept"]);
    assert_eq!(r.code, exit::USAGE);
    assert!(r.err.contains("--authentication-hash"), "{}", r.err);
}

#[test]
fn trust_on_first_use_warns_and_says_so() {
    let op = Op::new("tofu");
    op.setup();
    op.bank.activate("PARTNER1", "USER1");
    let r = op.run(&["accept", "--trust-on-first-use", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["trusted_on_first_use"], true);
    assert!(r.err.contains("warning") && r.err.contains("test hosts"), "{}", r.err);
}

#[test]
fn setup_resumes_and_never_replaces_the_keyring() {
    let op = Op::new("resume");
    // HEV and INI go through, HIA's connection fails.
    op.bank.inject_after(2, Fault::ConnectionLost);
    let r = op.setup();
    assert_eq!(r.code, exit::FAILURE, "{}", r.out);
    assert_eq!(op.run(&["status", "--json"]).json()["state"], "ini_sent");
    let before = Keyring::open(op.keyring_path(), PASS).unwrap().letter().hashes();
    let requests = op.bank.requests();

    let r = op.run(&["setup"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(op.bank.requests(), requests + 1, "only HIA is sent");
    assert_eq!(Keyring::open(op.keyring_path(), PASS).unwrap().letter().hashes(), before);

    let file = std::fs::read(op.keyring_path()).unwrap();
    let r = op.run(&["setup", "--user", "OTHER"]);
    assert_eq!(r.code, exit::FAILURE);
    assert!(r.err.contains("--profile"), "{}", r.err);
    assert_eq!(std::fs::read(op.keyring_path()).unwrap(), file);
}

#[test]
fn changed_bank_keys_wait_for_accept() {
    let op = Op::new("changed");
    op.onboard();
    op.bank.add_download(&btf::de::CAMT_053, b"statement".to_vec());
    op.bank.inject(Fault::Technical(ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED));
    let r = op.run(&["download", "camt.053", "--dir", &op.path("in")]);
    assert_eq!(r.code, exit::WAITING, "{}", r.err);
    assert!(r.err.contains("ebics accept"), "{}", r.err);

    let (a, e) = op.hashes();
    let r = op.run(&["accept", "--authentication-hash", &a, "--encryption-hash", &e, "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["renewed"], true);
    assert_eq!(op.run(&["download", "camt.053", "--dir", &op.path("in")]).code, exit::OK);
}

#[test]
fn letter_again_and_as_text() {
    let op = Op::new("letter");
    op.setup();
    let out = op.path("letter-en.html");
    let r = op.run(&["letter", "--lang", "en", "--out", &out, "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["letter"], out.as_str());
    assert_eq!(r.json()["hashes"]["X002"].as_str().unwrap().len(), 64);
    let r = op.run(&["letter", "--text"]);
    assert!(r.out.contains("USER1"), "{}", r.out);
}

// --- US2: download --------------------------------------------------------------------

#[test]
fn download_writes_then_acknowledges_every_file() {
    let op = Op::new("download");
    op.onboard();
    std::fs::write(op.dir.join("in/20251205T103505Z-camt.053.zip"), b"older").unwrap();
    for n in 0..3u8 {
        op.bank.add_download(&btf::de::CAMT_053, vec![b'a' + n; 1000]);
    }
    let r = op.run(&["download", "camt.053", "--dir", &op.path("in"), "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let files = r.json()["files"].as_array().unwrap().clone();
    assert_eq!(files.len(), 3);
    assert!(files.iter().all(|f| f["acknowledged"] == true && f["bytes"] == 1000));
    assert_eq!(op.bank.pending_downloads(), 0);
    assert_eq!(
        op.files("in"),
        [
            "20251205T103505Z-camt.053-2.zip",
            "20251205T103505Z-camt.053-3.zip",
            "20251205T103505Z-camt.053-4.zip",
            "20251205T103505Z-camt.053.zip",
        ]
    );
    assert_eq!(std::fs::read(op.dir.join("in/20251205T103505Z-camt.053.zip")).unwrap(), b"older");
    assert_eq!(std::fs::read(op.dir.join("in/20251205T103505Z-camt.053-2.zip")).unwrap(), vec![b'a'; 1000]);

    let r = op.run(&["download", "C53", "--dir", &op.path("in")]);
    assert_eq!((r.code, r.out.as_str()), (exit::OK, "Nothing new.\n"));
}

#[test]
fn no_receipt_when_the_file_cannot_be_written() {
    let op = Op::new("unwritable");
    op.onboard();
    op.bank.add_download(&btf::de::CAMT_053, b"statement".to_vec());
    let r = op.run(&["download", "camt.053", "--dir", &op.path("missing")]);
    assert_eq!(r.code, exit::FAILURE);
    assert!(r.err.contains("Nothing was acknowledged"), "{}", r.err);
    assert_eq!(op.bank.pending_downloads(), 1, "the bank keeps the file");

    let r = op.run(&["download", "camt.053", "--dir", &op.path("in"), "--no-ack"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.contains("not acknowledged"), "{}", r.out);
    assert_eq!(op.bank.pending_downloads(), 1);
    assert_eq!(op.files("in").len(), 1);
    assert!(op.files("in").iter().all(|n| !n.ends_with(".part")));
}

#[test]
fn hac_and_date_ranges() {
    let op = Op::new("hac");
    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    assert_eq!(op.run(&["upload", "sct", &op.path("in/pain.xml")]).code, exit::OK);
    let r = op.run(&["hac", "--dir", &op.path("in"), "--from", "2025-12-01", "--to", "9999-12-31", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let files = r.json()["files"].as_array().unwrap().clone();
    assert!(!files.is_empty());
    assert!(files[0]["path"].as_str().unwrap().ends_with("-hac.xml"));

    let r = op.run(&["hac", "--from", "2025-13-01", "--to", "2025-12-05"]);
    assert_eq!(r.code, exit::USAGE, "{}", r.err);
    let r = op.run(&["hac", "--from", "2025-12-01"]);
    assert_eq!(r.code, exit::USAGE, "{}", r.err);
}

/// 004-settle-and-unpack/SR-008 and 004-settle-and-unpack/SR-010
#[test]
fn download_unpacks_a_container_and_keeps_what_it_cannot_read() {
    let op = Op::new("unpack");
    op.onboard();
    let evil = "../../evil\u{1b}[2J.txt";
    let zip = testbank::zip(&[("a.XML", b"<a/>"), ("dir/", b""), (evil, b"two")]);
    op.bank.add_download(&btf::de::CAMT_053, zip.clone());
    op.bank.add_download(&btf::de::CAMT_053, b"<bare/>".to_vec());
    let r = op.run(&["download", "camt.053", "--unpack", "--dir", &op.path("in"), "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let stem = "20251205T103505Z-camt.053";
    assert_eq!(op.files("in"), [format!("{stem}-2.xml"), format!("{stem}.txt"), format!("{stem}.xml")]);
    assert_eq!(std::fs::read(op.dir.join(format!("in/{stem}.txt"))).unwrap(), b"two");
    assert_eq!(std::fs::read(op.dir.join(format!("in/{stem}-2.xml"))).unwrap(), b"<bare/>");
    assert_eq!(r.json()["files"][1]["entry"], evil);
    assert!(r.json()["files"][2]["entry"].is_null());
    assert_eq!(op.bank.pending_downloads(), 0);

    op.bank.add_download(&btf::de::CAMT_053, zip.clone());
    let r = op.run(&["download", "camt.053", "--unpack", "--dir", &op.path("in")]);
    assert!(r.out.contains("evil\\u{1b}[2J.txt") && !r.out.contains('\u{1b}'), "{}", r.out);

    // One damaged entry: nothing is stored, nothing acknowledged, and the way out is named.
    let before = op.files("in");
    let mut broken = zip;
    let at = broken.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    broken[at + 16] ^= 1;
    op.bank.add_download(&btf::de::CAMT_053, broken.clone());
    let r = op.run(&["download", "camt.053", "--unpack", "--dir", &op.path("in"), "--json"]);
    assert_eq!(r.code, exit::FAILURE);
    assert_eq!(r.error_json()["error"]["kind"], "container");
    assert!(r.error_json()["error"]["hint"].as_str().unwrap().contains("without --unpack"));
    assert_eq!((op.files("in"), op.bank.pending_downloads()), (before, 1));
    assert_eq!(op.run(&["download", "camt.053", "--dir", &op.path("in")]).code, exit::OK);
    assert_eq!(std::fs::read(op.dir.join(format!("in/{stem}.zip"))).unwrap(), broken);
}

// --- US3: upload ----------------------------------------------------------------------

#[test]
fn upload_prints_the_order_id() {
    let op = Op::new("upload");
    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document>payment</Document>").unwrap();
    let r = op.run(&["upload", "pain.001", &op.path("in/pain.xml"), "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let uploads = op.bank.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(r.json()["order_id"], uploads[0].order_id.as_str());
    assert_eq!(uploads[0].data, b"<Document>payment</Document>");
    assert_eq!(uploads[0].btf, btf::de::SCT);
}

#[test]
fn unknown_outcome_exits_3_and_never_resends() {
    let op = Op::new("unknown");
    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    // Initialisation and the one transfer: the transfer's answer is lost.
    op.bank.inject_after(1, Fault::AnswerLost);
    let r = op.run(&["upload", "sct", &op.path("in/pain.xml"), "--json"]);
    assert_eq!(r.code, exit::OUTCOME_UNKNOWN, "{}", r.err);
    let e = r.error_json();
    assert_eq!(e["error"]["exit"], 3);
    assert!(e["error"]["hint"].as_str().unwrap().contains("ebics orders"));
    assert_eq!(op.bank.uploads().len(), 1, "the bank holds exactly one order");
    assert_eq!(e["error"]["order_id"], op.bank.uploads()[0].order_id.as_str());

    op.bank.inject(Fault::ConnectionLost);
    let r = op.run(&["upload", "sct", &op.path("in/pain.xml")]);
    assert_eq!(r.code, exit::FAILURE, "nothing reached the bank: {}", r.err);
    assert_eq!(op.bank.uploads().len(), 1);
}

/// 004-settle-and-unpack/SR-004: the three answers a script needs, each with its own exit
/// code.
#[test]
fn orders_settles_an_unknown_outcome() {
    let op = Op::new("orders");
    op.onboard();
    let pain = op.path("in/pain.xml");
    std::fs::write(&pain, b"<Document/>").unwrap();
    let r = op.run(&["orders"]);
    assert_eq!((r.code, r.out.starts_with("No orders from")), (exit::OK, true), "{}", r.out);
    let r = op.run(&["orders", &pain]);
    assert_eq!(r.code, exit::OUTCOME_UNKNOWN);
    assert!(r.out.contains("does not list this file"), "{}", r.out);

    op.bank.inject_after(1, Fault::AnswerLost);
    assert_eq!(op.run(&["upload", "sct", &pain]).code, exit::OUTCOME_UNKNOWN);
    let id = op.bank.uploads()[0].order_id.clone();
    for (args, by) in [(vec!["orders", &pain], "content"), (vec!["orders", "--order", &id], "ID")] {
        let r = op.run(&args);
        assert_eq!(r.code, exit::OK, "by {by}: {}", r.err);
        assert!(
            r.out.starts_with(&id) && r.out.contains("accepted") && r.out.contains("do not send"),
            "{}",
            r.out
        );
    }
    for status in [Status::Rejected, Status::Cancelled] {
        op.bank.set_status(&id, status);
        let r = op.run(&["orders", &pain, "--json"]);
        assert_eq!(r.code, exit::REFUSED, "{}", r.err);
        assert_eq!(r.json()["orders"][0]["status"], status.as_str());
        assert_eq!(r.json()["orders"][0]["held"], false);
    }
    // A failure to ask is never mistaken for a refusal.
    op.bank.inject(Fault::ConnectionLost);
    assert_eq!(op.run(&["orders", &pain]).code, exit::FAILURE);

    let r = op.run(&["orders", "--json"]);
    assert_eq!((r.code, r.json()["orders"].as_array().unwrap().len()), (exit::OK, 1));
    let r = op.run(&["orders", "--from", "2020-01-01", "--to", "2020-01-02", "--order", &id]);
    assert_eq!(r.code, exit::OUTCOME_UNKNOWN);
    assert_eq!(op.run(&["orders", &pain, "--order", &id]).code, exit::USAGE);
    assert_eq!(op.run(&["orders", "--order", "not an id"]).code, exit::USAGE);
}

#[test]
fn refused_and_empty_uploads() {
    let op = Op::new("refused");
    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    op.bank.inject_after(1, Fault::Business(ReturnCode::business(90_003)));
    let r = op.run(&["upload", "sct", &op.path("in/pain.xml"), "--json"]);
    assert_eq!(r.code, exit::FAILURE, "{}", r.err);
    assert_eq!(r.error_json()["error"]["kind"], "bank");
    assert_eq!(r.error_json()["error"]["code"], "090003");

    std::fs::write(op.dir.join("in/empty.xml"), b"").unwrap();
    assert_eq!(op.run(&["upload", "sct", &op.path("in/empty.xml")]).code, exit::USAGE);
    assert_eq!(op.run(&["upload", "camt.099", &op.path("in/pain.xml")]).code, exit::USAGE);
}

// --- US4: information -----------------------------------------------------------------

#[test]
fn rights_btfs_and_bank() {
    let op = Op::new("info");
    op.onboard();
    // XML cannot carry most control characters; a direction override it can.
    op.bank.set_account_holder("Evil\u{202E}Corp");
    let r = op.run(&["rights"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.contains("DE02120300000000202051"), "{}", r.out);
    assert!(!r.out.contains('\u{202E}'), "{:?}", r.out);
    assert!(r.out.contains("Evil\\u{202e}Corp"), "{}", r.out);
    assert_eq!(op.run(&["rights", "--json"]).json()["accounts"][0]["holder"], "Evil\u{202E}Corp");

    op.bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    let r = op.run(&["btfs"]);
    assert!(r.out.contains("EOP/DE/-/ZIP/camt.053  (camt.053)"), "{}", r.out);
    let r = op.run(&["btfs", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(!r.json()["btfs"].as_array().unwrap().is_empty());

    let r = op.run(&["bank", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.json()["versions"].as_array().unwrap().iter().any(|v| v["protocol"] == "H005"));
}

#[test]
fn presets_need_no_profile() {
    let op = Op::new("presets");
    let r = op.run(&["btfs", "--presets"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.contains("camt.053           EOP/DE/-/ZIP/camt.053"), "{}", r.out);
    assert_eq!(
        op.run(&["btfs", "--presets", "--json"]).json()["presets"].as_array().unwrap().len(),
        btf::PRESETS.len()
    );
}

// --- US5: scripting and secrets -------------------------------------------------------

#[test]
fn no_passphrase_source_fails_before_any_request() {
    let mut op = Op::new("nopass");
    op.unset("EBICS_PASSPHRASE");
    let r = op.setup();
    assert_eq!(r.code, exit::USAGE);
    assert!(r.err.contains("EBICS_PASSPHRASE") && r.err.contains("--passphrase-file"), "{}", r.err);
    assert_eq!(op.bank.requests(), 0);
    assert!(!op.keyring_path().exists());

    let r = op.run(&["setup", "--passphrase", PASS]);
    assert_eq!(r.code, exit::USAGE, "a passphrase argument does not exist: {}", r.err);
}

#[test]
fn prompted_passphrase_is_asked_twice_for_a_new_keyring() {
    let mut op = Op::new("prompt");
    op.unset("EBICS_PASSPHRASE");
    op.type_lines(&[PASS, "something else entirely"]);
    assert_eq!(op.setup().code, exit::USAGE);
    assert!(!op.keyring_path().exists());
    op.type_lines(&[PASS, PASS]);
    assert_eq!(op.setup().code, exit::OK);
    op.type_lines(&[PASS]);
    assert_eq!(op.run(&["status"]).code, exit::OK);
}

#[test]
fn every_command_speaks_json_and_every_exit_code_occurs() {
    let op = Op::new("json");
    let r = op.run(&["status", "--json"]);
    assert_eq!(r.code, exit::FAILURE);
    assert_eq!(r.error_json()["error"]["exit"], 1);
    let r = op.run(&["download", "nope", "--json"]);
    assert_eq!(r.code, exit::USAGE);
    assert_eq!(r.error_json()["error"]["kind"], "usage");

    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    op.bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    let pain = op.path("in/pain.xml");
    let dir = op.path("in");
    for args in [
        &["setup"][..],
        &["letter"],
        &["status"],
        &["download", "camt.053", "--dir", &dir],
        &["upload", "sct", &pain],
        &["hac", "--dir", &dir],
        &["rights"],
        &["btfs"],
        &["btfs", "--presets"],
        &["bank"],
    ] {
        let mut a = args.to_vec();
        a.push("--json");
        let r = op.run(&a);
        assert_eq!(r.code, exit::OK, "{a:?}: {}", r.err);
        assert!(r.json().is_object(), "{a:?}");
    }
    let r = op.run(&["--help"]);
    assert_eq!(r.code, exit::OK);
    assert!(r.out.contains("Exit codes") && r.out.contains("3  outcome unknown"), "{}", r.out);
}

#[test]
fn no_output_reveals_the_passphrase_or_keys() {
    let op = Op::new("secrets");
    op.onboard();
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    op.bank.add_download(&btf::de::CAMT_053, b"x".to_vec());
    let pain = op.path("in/pain.xml");
    let dir = op.path("in");
    for json in [false, true] {
        for args in [
            &["status"][..],
            &["letter", "--text"],
            &["download", "camt.053", "--dir", &dir],
            &["upload", "sct", &pain],
            &["rights"],
            &["accept", "--authentication-hash", "00", "--encryption-hash", "00"],
            &["upload", "sct", "/nonexistent"],
        ] {
            let mut a = args.to_vec();
            if json {
                a.push("--json");
            }
            op.run(&a);
        }
    }
    let mut wrong = Op::new("secrets-wrong");
    wrong.vars = op.vars.clone();
    wrong.vars.retain(|(k, _)| k != "EBICS_PASSPHRASE");
    wrong.vars.push(("EBICS_PASSPHRASE".to_owned(), format!("{PASS}!")));
    wrong.run(&["status"]);

    let shown = op.log.take() + &wrong.log.take();
    assert!(!shown.contains(PASS), "the passphrase was shown");
    let keys = Keyring::open(op.keyring_path(), PASS).unwrap().keys().to_pkcs8().unwrap();
    for der in [&keys.signature, &keys.authentication, &keys.encryption] {
        for start in [40, 200, 600] {
            let window = &der[start..start + 24];
            let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
            assert!(!shown.to_lowercase().contains(&hex), "key bytes shown as hex");
            assert!(!shown.contains(&base64(window)[..28]), "key bytes shown as base64");
        }
    }
    // The keyring file itself holds no plaintext key either.
    let file = std::fs::read(op.keyring_path()).unwrap();
    assert!(!file.windows(24).any(|w| w == &keys.signature[100..124]));
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

#[test]
fn keyring_path_from_the_environment() {
    let mut op = Op::new("envpath");
    let path = op.path("elsewhere.ebics");
    op.vars.push(("EBICS_KEYRING".to_owned(), path.clone()));
    assert_eq!(op.setup().code, exit::OK);
    assert!(Path::new(&path).exists());
    assert!(op.dir.join("elsewhere-letter.html").exists());
}

// --- Key management -------------------------------------------------------------------

#[test]
fn setup_checks_the_bank_before_creating_keys() {
    let op = Op::new("hevcheck");
    let r =
        op.run(&["setup", "--url", testbank::URL, "--host", "WRONGHOST", "--partner", "P1", "--user", "U1"]);
    assert_eq!(r.code, exit::FAILURE, "{}", r.err);
    assert!(r.err.contains("--host (WRONGHOST)") && r.err.contains("nothing was created"), "{}", r.err);
    assert!(!op.keyring_path().exists());
    assert_eq!(op.bank.requests(), 1, "only HEV was sent");
}

#[test]
fn bank_shows_versions_before_onboarding_finished() {
    let op = Op::new("bankearly");
    op.setup();
    let r = op.run(&["bank", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["params"], serde_json::Value::Null);
    assert_eq!(r.json()["versions"][0]["protocol"], "H005");
}

#[test]
fn change_keys_needs_no_letter_and_orders_keep_working() {
    let op = Op::new("changekeys");
    op.onboard();
    let before = op.run(&["letter", "--json"]).json()["hashes"]["A006"].clone();
    let r = op.run(&["change-keys", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["state"], "ready");
    assert_eq!(r.json()["already_active"], false);
    assert_ne!(r.json()["keys"]["signature"], before);
    assert_eq!(op.bank.key_changes(), 1);
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    assert_eq!(op.run(&["upload", "sct", &op.path("in/pain.xml")]).code, exit::OK);
}

#[test]
fn change_keys_with_a_lost_answer_exits_3_then_resolves() {
    let op = Op::new("changelost");
    op.onboard();
    op.bank.inject_after(1, Fault::AnswerLost);
    let r = op.run(&["change-keys"]);
    assert_eq!(r.code, exit::OUTCOME_UNKNOWN, "{}", r.err);
    assert!(r.err.contains("ebics change-keys"), "{}", r.err);
    assert_eq!(op.run(&["status", "--json"]).json()["state"], "key_change_pending");
    std::fs::write(op.dir.join("in/pain.xml"), b"<Document/>").unwrap();
    assert_eq!(op.run(&["upload", "sct", &op.path("in/pain.xml")]).code, exit::WAITING);

    let r = op.run(&["change-keys", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["already_active"], true);
    assert_eq!(op.bank.key_changes(), 1);
}

#[test]
fn suspend_needs_the_user_id_and_setup_new_keys_starts_over() {
    let op = Op::new("suspend");
    op.onboard();
    let requests = op.bank.requests();
    assert_eq!(op.run(&["suspend"]).code, exit::USAGE, "no terminal, no --confirm");
    assert_eq!(op.run(&["suspend", "--confirm", "SOMEONE"]).code, exit::USAGE);
    op.type_lines(&["USER2"]);
    assert_eq!(op.run(&["suspend"]).code, exit::USAGE);
    assert_eq!(op.bank.requests(), requests, "nothing was sent");

    op.type_lines(&["USER1"]);
    let r = op.run(&["suspend", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["state"], "suspended");
    assert!(!op.bank.is_active("PARTNER1", "USER1"));

    let r = op.run(&["rights"]);
    assert_eq!(r.code, exit::WAITING);
    assert!(r.err.contains("setup --new-keys"), "{}", r.err);
    assert_eq!(op.run(&["setup"]).code, exit::WAITING);

    let r = op.run(&["setup", "--new-keys", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.json()["state"], "letter_pending");
    op.bank.activate("PARTNER1", "USER1");
    let (a, e) = op.hashes();
    assert_eq!(op.run(&["accept", "--authentication-hash", &a, "--encryption-hash", &e]).code, exit::OK);
    assert_eq!(op.run(&["rights"]).code, exit::OK);
}

#[test]
fn new_keys_only_after_a_suspension() {
    let op = Op::new("newkeys");
    op.onboard();
    assert_eq!(op.run(&["setup", "--new-keys"]).code, exit::USAGE);
}

#[test]
fn passphrase_change_locks_out_the_old_one() {
    let mut op = Op::new("passphrase");
    op.onboard();
    let before = Keyring::open(op.keyring_path(), PASS).unwrap().letter().hashes();
    op.vars.push(("EBICS_NEW_PASSPHRASE".to_owned(), "short".to_owned()));
    assert_eq!(op.run(&["passphrase"]).code, exit::USAGE);
    op.unset("EBICS_NEW_PASSPHRASE");
    op.type_lines(&["a brand new passphrase", "a different one entirely"]);
    assert_eq!(op.run(&["passphrase"]).code, exit::USAGE);
    assert!(Keyring::open(op.keyring_path(), PASS).is_ok(), "unchanged so far");

    op.type_lines(&["a brand new passphrase", "a brand new passphrase"]);
    let r = op.run(&["passphrase"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(Keyring::open(op.keyring_path(), PASS).is_err());
    let k = Keyring::open(op.keyring_path(), "a brand new passphrase").unwrap();
    assert_eq!(k.letter().hashes(), before);
    assert_eq!(k.state(), ebics_kit::State::Ready);
}
