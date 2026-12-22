//! An in-process EBICS bank for tests and examples (feature `testbank`).
//!
//! It speaks H005 like a bank server: it checks every request signature, the A006 order
//! signature and the bank key digests, encrypts downloads to the subscriber's key, signs
//! every response, rejects replayed nonces, and needs an explicit receipt before it drops
//! delivered data. Faults can be injected per request.
//!
//! It shares the crate's XML and cryptographic primitives. Independent evidence for those
//! comes from the oracle tests, not from this bank. Never point it at real
//! keys or real payment data.
//!
//! ```
//! use ebics_kit::testbank::TestBank;
//! use ebics_kit::{Client, Keyring, btf};
//!
//! # fn main() -> Result<(), ebics_kit::Error> {
//! let bank = TestBank::new();
//! bank.add_download(&btf::de::CAMT_053, b"<Document/>".to_vec());
//! let mut keyring = bank.onboard("PARTNER1", "USER1")?;     // INI, HIA, activation, HPB, accept
//! let mut client = Client::with_transport(keyring.session()?, bank.clone());
//! let statements = client.download(&btf::de::CAMT_053)?.expect("data");
//! assert_eq!(statements.data, b"<Document/>");
//! statements.acknowledge()?;
//! assert!(client.download(&btf::de::CAMT_053)?.is_none());
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::auth;
use crate::btf::Btf;
use crate::client::{Response, Transport, TransportError};
use crate::crypto::{self, Dek, PublicKey, SystemRng};
use crate::date::{DateRange, Timestamp};
use crate::error::Error;
use crate::hac::Status;
use crate::keyring::Keyring;
use crate::keys::{Certificate, ExpectedHashes, Keys};
use crate::limits::Limits;
use crate::message::{self, keymgmt, text};
use crate::pipeline::{SEGMENT_CHARS, b64, compress, decompress, segments, unb64, unb64_segments};
use crate::return_code::ReturnCode;
use crate::session::Subscriber;
use crate::xml::{self, Element, NS_DS, NS_H000, NS_H005, NS_S002};

/// The URL of every test bank. Nothing is ever sent there.
pub const URL: &str = "https://testbank.invalid/ebicsweb";
/// The host ID of every test bank.
pub const HOST: &str = "TESTBANK";
const PAIN_002: &str = "urn:iso:std:iso:20022:tech:xsd:pain.002.001.03";

/// A fault for the next request ([`TestBank::inject`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// The connection fails before the bank sees the request.
    ConnectionLost,
    /// The bank processes the request, then the connection fails before the answer.
    AnswerLost,
    /// The bank answers with this technical return code.
    Technical(ReturnCode),
    /// The bank answers with this business return code.
    Business(ReturnCode),
    /// The bank answers with an HTTP error page.
    Http(u16),
    /// The answer is changed after signing: the first `from` is replaced by `to`.
    Tamper {
        /// Text to find in the signed answer.
        from: String,
        /// Its replacement.
        to: String,
    },
    /// The answer is signed with a key the client did not accept.
    ForeignSignature,
}

/// An upload the bank received.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Upload {
    /// The order ID the bank assigned.
    pub order_id: String,
    /// The BTF.
    pub btf: Btf,
    /// The data, verified against its A006 signature.
    pub data: Vec<u8>,
    /// The customer.
    pub partner: String,
    /// The user who sent it.
    pub user: String,
    /// When it arrived.
    pub at: Timestamp,
    /// What the customer protocol (HAC) reports: [`Status::Accepted`] unless
    /// [`TestBank::set_status`] says otherwise.
    pub status: Status,
}

#[derive(Default)]
struct Customer {
    signature: Option<Certificate>,
    authentication: Option<Certificate>,
    encryption: Option<Certificate>,
    active: bool,
}

enum Tx {
    Download {
        partner: String,
        user: String,
        segments: Vec<String>,
        key: Option<(Btf, usize)>,
        /// HAC without a date range: the uploads reported up to here, once acknowledged.
        hac: Option<usize>,
    },
    Upload {
        partner: String,
        user: String,
        /// `None` for HCS.
        btf: Option<Btf>,
        order_id: String,
        num_segments: usize,
        segments: Vec<String>,
        dek: Dek,
        signature: Vec<u8>,
        digest: Vec<u8>,
    },
}

struct State {
    keys: Keys,
    foreign: Keys,
    customers: BTreeMap<(String, String), Customer>,
    downloads: Vec<(Btf, Vec<u8>)>,
    uploads: Vec<Upload>,
    permitted_uploads: Vec<Btf>,
    transactions: BTreeMap<String, Tx>,
    nonces: HashSet<String>,
    faults: Vec<Option<Fault>>,
    segment_chars: usize,
    auto_activate: bool,
    account_holder: String,
    hac_acknowledged: usize,
    key_changes: usize,
    counter: u32,
    requests: usize,
}

/// An in-process EBICS bank. Cloning gives another handle to the same bank, so one handle
/// can serve as the client's [`Transport`] while the test inspects and configures it
/// through another.
#[derive(Clone)]
pub struct TestBank {
    state: Arc<Mutex<State>>,
}

impl Default for TestBank {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for TestBank {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TestBank").field("host", &HOST).finish_non_exhaustive()
    }
}

/// Generating RSA keys is slow: every test bank in a process shares its keys.
#[allow(clippy::panic)] // test-only feature; key generation does not fail in practice
fn shared_keys(partner: &'static str) -> Keys {
    use std::sync::OnceLock;
    static BANK: OnceLock<crate::keys::KeysPkcs8> = OnceLock::new();
    static OTHER: OnceLock<crate::keys::KeysPkcs8> = OnceLock::new();
    let cell = if partner == "BANK" { &BANK } else { &OTHER };
    fn fail<T>(e: Error) -> T {
        panic!("test bank keys: {e}")
    }
    let s = Subscriber::new(URL, HOST, partner, partner).unwrap_or_else(fail);
    let p = cell.get_or_init(|| Keys::generate(&s).and_then(|k| k.to_pkcs8()).unwrap_or_else(fail));
    Keys::import(&s, p, crate::Timestamp::now(), &mut SystemRng).unwrap_or_else(fail)
}

impl TestBank {
    /// A bank with fresh keys, no customers and no data.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                keys: shared_keys("BANK"),
                foreign: shared_keys("OTHER"),
                customers: BTreeMap::new(),
                downloads: Vec::new(),
                uploads: Vec::new(),
                permitted_uploads: Vec::new(),
                transactions: BTreeMap::new(),
                nonces: HashSet::new(),
                faults: Vec::new(),
                segment_chars: crate::pipeline::SEGMENT_CHARS,
                auto_activate: false,
                account_holder: "Test Holder".to_owned(),
                hac_acknowledged: 0,
                key_changes: 0,
                counter: 0,
                requests: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A subscriber of this bank.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for invalid IDs.
    pub fn subscriber(&self, partner: &str, user: &str) -> Result<Subscriber, Error> {
        Subscriber::new(URL, HOST, partner, user)
    }

    /// The hashes the bank publishes for its keys (what the letter from the bank says).
    #[must_use]
    pub fn expected_hashes(&self) -> ExpectedHashes {
        let s = self.lock();
        ExpectedHashes {
            authentication: s.keys.authentication_certificate().hash(),
            encryption: s.keys.encryption_certificate().hash(),
        }
    }

    /// Activates a subscriber after INI and HIA, as a bank clerk does after the letter
    /// arrived.
    pub fn activate(&self, partner: &str, user: &str) {
        if let Some(c) = self.lock().customers.get_mut(&(partner.to_owned(), user.to_owned())) {
            c.active = true;
        }
    }

    /// Activates every subscriber as soon as INI and HIA arrived.
    pub fn auto_activate(&self, on: bool) {
        self.lock().auto_activate = on;
    }

    /// Runs the whole onboarding for a new subscriber with fresh keys: INI, HIA,
    /// activation, HPB, hash check, accept.
    ///
    /// # Errors
    /// Whatever onboarding returns.
    pub fn onboard(&self, partner: &str, user: &str) -> Result<Keyring, Error> {
        let keys = Keys::generate(&self.subscriber(partner, user)?)?;
        self.onboard_with(partner, user, keys)
    }

    /// As [`onboard`](Self::onboard), with given keys.
    ///
    /// # Errors
    /// Whatever onboarding returns.
    pub fn onboard_with(&self, partner: &str, user: &str, keys: Keys) -> Result<Keyring, Error> {
        let mut keyring = Keyring::with_keys(self.subscriber(partner, user)?, keys);
        let mut t = self.clone();
        keyring.send_ini(&mut t)?;
        keyring.send_hia(&mut t)?;
        self.activate(partner, user);
        let offered = keyring.fetch_bank_keys(&mut t)?.clone();
        keyring.accept(offered.confirm(&self.expected_hashes())?)?;
        Ok(keyring)
    }

    /// Queues `data` for download as `btf`. It stays until a receipt acknowledges it.
    pub fn add_download(&self, btf: &Btf, data: Vec<u8>) {
        self.lock().downloads.push((btf.clone(), data));
    }

    /// Permits uploads of `btf` in HTD. Without any call every BTF is accepted.
    pub fn permit_upload(&self, btf: &Btf) {
        self.lock().permitted_uploads.push(btf.clone());
    }

    /// Sets the account holder HTD and HKD report, to test how bank text is shown.
    pub fn set_account_holder(&self, holder: &str) {
        holder.clone_into(&mut self.lock().account_holder);
    }

    /// Sets the segment size in base64 characters (default 1 000 000), to test
    /// multi-segment downloads with small data.
    pub fn set_segment_chars(&self, chars: usize) {
        self.lock().segment_chars = chars.max(4) / 4 * 4;
    }

    /// Injects a fault into the next request. Several faults apply to consecutive requests.
    pub fn inject(&self, fault: Fault) {
        self.lock().faults.push(Some(fault));
    }

    /// Injects a fault into the request after the next `skip` requests.
    pub fn inject_after(&self, skip: usize, fault: Fault) {
        let mut s = self.lock();
        while s.faults.len() < skip {
            s.faults.push(None);
        }
        s.faults.insert(skip, Some(fault));
    }

    /// The uploads received so far.
    #[must_use]
    pub fn uploads(&self) -> Vec<Upload> {
        self.lock().uploads.clone()
    }

    /// Sets what the customer protocol (HAC) reports for an upload. Returns whether the bank
    /// has that order.
    pub fn set_status(&self, order_id: &str, status: Status) -> bool {
        let mut s = self.lock();
        let upload = s.uploads.iter_mut().find(|u| u.order_id == order_id);
        upload.map(|u| u.status = status).is_some()
    }

    /// How many downloads wait for a receipt or a first fetch.
    #[must_use]
    pub fn pending_downloads(&self) -> usize {
        self.lock().downloads.len()
    }

    /// Whether the subscriber is active: activated after onboarding and not suspended.
    #[must_use]
    pub fn is_active(&self, partner: &str, user: &str) -> bool {
        self.lock().customers.get(&(partner.to_owned(), user.to_owned())).is_some_and(|c| c.active)
    }

    /// The number of key changes (HCS) the bank applied.
    #[must_use]
    pub fn key_changes(&self) -> usize {
        self.lock().key_changes
    }

    /// The number of requests the bank received.
    #[must_use]
    pub fn requests(&self) -> usize {
        self.lock().requests
    }
}

impl Transport for TestBank {
    fn post(&mut self, url: &str, body: Vec<u8>) -> Result<Response, TransportError> {
        if url != URL {
            return Err(TransportError::new(format!("the test bank serves {URL}, not {url}")));
        }
        let mut s = self.lock();
        s.requests += 1;
        let fault = if s.faults.is_empty() { None } else { s.faults.remove(0) };
        match &fault {
            Some(Fault::ConnectionLost) => return Err(TransportError::new("connection reset (test bank)")),
            Some(Fault::Http(status)) => {
                return Ok(Response {
                    status: *status,
                    content_type: Some("text/html".into()),
                    body: b"<html><body>Service unavailable</body></html>".to_vec(),
                });
            }
            _ => {}
        }
        let answer = s.handle(&body, fault.as_ref()).unwrap_or_else(|e| s.error_page(&e));
        match fault {
            Some(Fault::AnswerLost) => {
                Err(TransportError::new("connection reset after the request was processed (test bank)"))
            }
            Some(Fault::Tamper { from, to }) => {
                Ok(Response::ok(String::from_utf8_lossy(&answer).replacen(&from, &to, 1).into_bytes()))
            }
            _ => Ok(Response::ok(answer)),
        }
    }
}

type Answer = Result<Vec<u8>, Error>;

fn find<'a>(e: &'a Element, path: &[&'static str]) -> Result<&'a Element, Error> {
    let mut cur = e;
    for p in path {
        cur = cur.one(NS_H005, p)?;
    }
    Ok(cur)
}

/// Reads a request's `Service` element with the public `Btf` builder, independently of
/// the client's decoder (FR-044).
fn read_service(e: &Element) -> Result<Btf, Error> {
    let msg = find(e, &["MsgName"])?;
    let mut m = crate::btf::MessageName::new(msg.token())?;
    if let Some(v) = msg.get_attr("version") {
        m = m.version(v)?;
    }
    if let Some(v) = msg.get_attr("variant") {
        m = m.variant(v)?;
    }
    if let Some(v) = msg.get_attr("format") {
        m = m.format(v)?;
    }
    let mut btf = Btf::with_message(tok(e, &["ServiceName"])?, m)?;
    if let Some(s) = e.opt(NS_H005, "Scope")? {
        btf = btf.scope(s.token())?;
    }
    if let Some(o) = e.opt(NS_H005, "ServiceOption")? {
        btf = btf.option(o.token())?;
    }
    if let Some(c) = e.opt(NS_H005, "Container")? {
        btf = btf.container(match c.get_attr("containerType") {
            Some("SVC") => crate::btf::Container::Svc,
            Some("XML") => crate::btf::Container::Xml,
            Some("ZIP") => crate::btf::Container::Zip,
            other => return Err(Error::malformed(format!("containerType {other:?}"))),
        });
    }
    Ok(btf)
}

fn tok(e: &Element, path: &[&'static str]) -> Result<String, Error> {
    find(e, path).map(Element::token)
}

impl State {
    fn error_page(&self, e: &Error) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><error>{}</error>",
            crate::error::escape(&e.to_string(), 200).replace('<', "&lt;").replace('&', "&amp;")
        )
        .into_bytes()
    }

    fn next_id(&mut self, prefix: char) -> String {
        self.counter += 1;
        format!("{prefix}{:03}", self.counter % 1000)
    }

    fn handle(&mut self, body: &[u8], fault: Option<&Fault>) -> Answer {
        let doc = xml::parse(body, &Limits::default())?;
        match (doc.ns.as_str(), doc.name.as_str()) {
            (NS_H000, "ebicsHEVRequest") => Ok(hev(&doc)),
            (NS_H005, "ebicsUnsecuredRequest") => self.unsecured(&doc, fault),
            (NS_H005, "ebicsNoPubKeyDigestsRequest") => self.hpb(&doc, fault),
            (NS_H005, "ebicsRequest") => self.request(&doc, fault),
            _ => Err(Error::malformed("unknown request")),
        }
    }

    fn keymgmt_answer(
        &self,
        order_id: Option<&str>,
        technical: ReturnCode,
        business: ReturnCode,
        data: Option<Element>,
    ) -> Vec<u8> {
        let mut mu = Element::h005("mutable");
        if let Some(id) = order_id {
            mu.push(text("OrderID", id));
        }
        mu.push(text("ReturnCode", format!("{:06}", technical.code())));
        mu.push(text("ReportText", format!("[{}]", technical.name())));
        let doc = message::root("ebicsKeyManagementResponse")
            .child(
                Element::h005("header").attr("authenticate", "true").child(Element::h005("static")).child(mu),
            )
            .child(
                Element::h005("body")
                    .opt_child(data)
                    .child(text("ReturnCode", format!("{:06}", business.code()))),
            );
        xml::write::document(&doc)
    }

    fn codes(fault: Option<&Fault>) -> (ReturnCode, ReturnCode) {
        match fault {
            Some(Fault::Technical(c)) => (*c, ReturnCode::BUSINESS_OK),
            Some(Fault::Business(c)) => (ReturnCode::OK, *c),
            _ => (ReturnCode::OK, ReturnCode::BUSINESS_OK),
        }
    }

    fn unsecured(&mut self, doc: &Element, fault: Option<&Fault>) -> Answer {
        let st = find(doc, &["header", "static"])?;
        let key = (tok(st, &["PartnerID"])?, tok(st, &["UserID"])?);
        let order_type = tok(st, &["OrderDetails", "AdminOrderType"])?;
        let data = decompress(&unb64(&tok(doc, &["body", "DataTransfer", "OrderData"])?)?, 1 << 20)?;
        let od = xml::parse(&data, &Limits::default())?;
        let cert = |info: &Element| -> Result<Certificate, Error> {
            Certificate::from_der(unb64(
                &info.one(NS_DS, "X509Data")?.one(NS_DS, "X509Certificate")?.text_content(),
            )?)
        };
        let (technical, business) = Self::codes(fault);
        if technical.is_ok() && business.is_ok() {
            let auto = self.auto_activate;
            let c = self.customers.entry(key).or_default();
            match order_type.as_str() {
                "INI" => c.signature = Some(cert(od.one(NS_S002, "SignaturePubKeyInfo")?)?),
                "HIA" => {
                    c.authentication = Some(cert(od.one(NS_H005, "AuthenticationPubKeyInfo")?)?);
                    c.encryption = Some(cert(od.one(NS_H005, "EncryptionPubKeyInfo")?)?);
                }
                _ => return Err(Error::malformed("unknown order type")),
            }
            if auto && c.signature.is_some() && c.authentication.is_some() {
                c.active = true;
            }
        }
        let id = self.next_id('K');
        Ok(self.keymgmt_answer(Some(&id), technical, business, None))
    }

    fn customer(&self, partner: &str, user: &str) -> Result<&Customer, Error> {
        self.customers
            .get(&(partner.to_owned(), user.to_owned()))
            .ok_or_else(|| Error::malformed("unknown subscriber"))
    }

    fn check_signature(&self, doc: &Element, partner: &str, user: &str) -> Result<(), Error> {
        let c = self.customer(partner, user)?;
        let auth_cert = c.authentication.as_ref().ok_or_else(|| Error::malformed("no HIA"))?;
        auth::verify(doc, &auth_cert.public_key()?)
    }

    fn hpb(&mut self, doc: &Element, fault: Option<&Fault>) -> Answer {
        let st = find(doc, &["header", "static"])?;
        let (partner, user) = (tok(st, &["PartnerID"])?, tok(st, &["UserID"])?);
        if self.check_signature(doc, &partner, &user).is_err() {
            return Ok(self.keymgmt_answer(
                None,
                ReturnCode::AUTHENTICATION_FAILED,
                ReturnCode::BUSINESS_OK,
                None,
            ));
        }
        let c = self.customer(&partner, &user)?;
        if !c.active {
            return Ok(self.keymgmt_answer(
                None,
                ReturnCode::INVALID_USER_OR_USER_STATE,
                ReturnCode::BUSINESS_OK,
                None,
            ));
        }
        let enc = c.encryption.clone().ok_or_else(|| Error::malformed("no HIA"))?;
        let od = Element::h005("HPBResponseOrderData")
            .declare("", NS_H005)
            .declare("ds", NS_DS)
            .child(
                Element::h005("AuthenticationPubKeyInfo")
                    .child(keymgmt::x509(self.keys.authentication_certificate()))
                    .child(text("AuthenticationVersion", "X002")),
            )
            .child(
                Element::h005("EncryptionPubKeyInfo")
                    .child(keymgmt::x509(self.keys.encryption_certificate()))
                    .child(text("EncryptionVersion", "E002")),
            )
            .child(text("HostID", HOST));
        let dt = self.encrypted(&enc, &xml::write::document(&od), None)?.0;
        let (technical, business) = Self::codes(fault);
        Ok(self.keymgmt_answer(None, technical, business, Some(dt)))
    }

    /// `DataTransfer` with the order data encrypted to `to`; returns it and the segments.
    fn encrypted(
        &self,
        to: &Certificate,
        data: &[u8],
        seg: Option<usize>,
    ) -> Result<(Element, Vec<String>), Error> {
        let dek = Dek::random(&mut SystemRng)?;
        let ct = dek.encrypt(compress(data)?, &mut SystemRng)?;
        let segments: Vec<String> = match seg {
            // Any size, also one that splits a base64 quantum, as a bank may.
            Some(n) => {
                b64(&ct).as_bytes().chunks(n).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
            }
            None => segments(&ct, SEGMENT_CHARS),
        };
        drop(ct);
        let dei = Element::h005("DataEncryptionInfo")
            .attr("authenticate", "true")
            .child(message::digest_el("EncryptionPubKeyDigest", "E002", to))
            .child(text("TransactionKey", b64(&dek.wrap(&to.public_key()?)?)));
        let first = segments.first().cloned().unwrap_or_default();
        Ok((Element::h005("DataTransfer").child(dei).child(text("OrderData", first)), segments))
    }

    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        statics: Vec<Element>,
        phase: &str,
        segment: Option<(usize, bool)>,
        order_id: Option<&str>,
        technical: ReturnCode,
        business: ReturnCode,
        data: Option<Element>,
        fault: Option<&Fault>,
    ) -> Answer {
        let mut st = Element::h005("static");
        for e in statics {
            st.push(e);
        }
        let mut mu = Element::h005("mutable").child(text("TransactionPhase", phase));
        if let Some((n, last)) = segment {
            mu.push(
                Element::h005("SegmentNumber")
                    .attr("lastSegment", if last { "true" } else { "false" })
                    .text(n.to_string()),
            );
        }
        if let Some(id) = order_id {
            mu.push(text("OrderID", id));
        }
        mu.push(text("ReturnCode", format!("{:06}", technical.code())));
        mu.push(text("ReportText", format!("[{}]", technical.name())));
        let mut doc = message::root("ebicsResponse")
            .child(Element::h005("header").attr("authenticate", "true").child(st).child(mu))
            .child(Element::h005("AuthSignature"))
            .child(
                Element::h005("body").opt_child(data).child(
                    Element::h005("ReturnCode")
                        .attr("authenticate", "true")
                        .text(format!("{:06}", business.code())),
                ),
            );
        let key = if fault == Some(&Fault::ForeignSignature) {
            &self.foreign.authentication.key
        } else {
            &self.keys.authentication.key
        };
        auth::sign(&mut doc, key)?;
        Ok(xml::write::document(&doc))
    }

    fn request(&mut self, doc: &Element, fault: Option<&Fault>) -> Answer {
        let st = find(doc, &["header", "static"])?;
        let phase = tok(doc, &["header", "mutable", "TransactionPhase"])?;
        if phase == "Initialisation" {
            return self.init(doc, st, fault);
        }
        let tx_id = tok(st, &["TransactionID"])?;
        let (partner, user) = match self.transactions.get(&tx_id) {
            Some(Tx::Download { partner, user, .. } | Tx::Upload { partner, user, .. }) => {
                (partner.clone(), user.clone())
            }
            None => {
                return self.answer(
                    vec![],
                    &phase,
                    None,
                    None,
                    ReturnCode::TX_UNKNOWN_TXID,
                    ReturnCode::BUSINESS_OK,
                    None,
                    fault,
                );
            }
        };
        if self.check_signature(doc, &partner, &user).is_err() {
            return self.answer(
                vec![],
                &phase,
                None,
                None,
                ReturnCode::AUTHENTICATION_FAILED,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            );
        }
        let (technical, business) = Self::codes(fault);
        if !technical.is_ok() || !business.is_ok() {
            return self.answer(
                vec![text("TransactionID", &tx_id)],
                &phase,
                None,
                None,
                technical,
                business,
                None,
                fault,
            );
        }
        let seg = find(doc, &["header", "mutable", "SegmentNumber"])
            .ok()
            .map(|e| (e.token().parse::<usize>().unwrap_or(0), e.get_attr("lastSegment") == Some("true")));
        match phase.as_str() {
            "Transfer" => self.transfer(doc, &tx_id, seg, fault),
            "Receipt" => {
                let ack = tok(doc, &["body", "TransferReceipt", "ReceiptCode"])? == "0";
                let Some(Tx::Download { key, hac, .. }) = self.transactions.remove(&tx_id) else {
                    return self.answer(
                        vec![],
                        "Receipt",
                        None,
                        None,
                        ReturnCode::TX_UNKNOWN_TXID,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                };
                if ack && let Some((_, i)) = key {
                    self.downloads.remove(i);
                }
                if ack && let Some(n) = hac {
                    self.hac_acknowledged = n;
                }
                let code = if ack {
                    ReturnCode::DOWNLOAD_POSTPROCESS_DONE
                } else {
                    ReturnCode::DOWNLOAD_POSTPROCESS_SKIPPED
                };
                self.answer(
                    vec![text("TransactionID", &tx_id)],
                    "Receipt",
                    None,
                    None,
                    code,
                    ReturnCode::BUSINESS_OK,
                    None,
                    fault,
                )
            }
            _ => Err(Error::malformed("unknown phase")),
        }
    }

    fn transfer(
        &mut self,
        doc: &Element,
        tx_id: &str,
        seg: Option<(usize, bool)>,
        fault: Option<&Fault>,
    ) -> Answer {
        let (n, last) = seg.ok_or_else(|| Error::malformed("no segment number"))?;
        match self.transactions.get_mut(tx_id) {
            Some(Tx::Download { segments, .. }) => {
                let Some(data) = segments.get(n.wrapping_sub(1)).cloned() else {
                    return self.answer(
                        vec![],
                        "Transfer",
                        None,
                        None,
                        ReturnCode::TX_SEGMENT_NUMBER_EXCEEDED,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                };
                let total = segments.len();
                let dt = Element::h005("DataTransfer").child(text("OrderData", data));
                self.answer(
                    vec![text("TransactionID", tx_id)],
                    "Transfer",
                    Some((n, n == total)),
                    None,
                    ReturnCode::OK,
                    ReturnCode::BUSINESS_OK,
                    Some(dt),
                    fault,
                )
            }
            Some(Tx::Upload { segments, num_segments, order_id, .. }) => {
                let order_id = order_id.clone();
                if n != segments.len() + 1 || n > *num_segments || last != (n == *num_segments) {
                    return self.answer(
                        vec![],
                        "Transfer",
                        None,
                        Some(&order_id),
                        ReturnCode::TX_SEGMENT_NUMBER_EXCEEDED,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                }
                segments.push(tok(doc, &["body", "DataTransfer", "OrderData"])?);
                if !last {
                    return self.answer(
                        vec![text("TransactionID", tx_id)],
                        "Transfer",
                        None,
                        Some(&order_id),
                        ReturnCode::OK,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                }
                let Some(Tx::Upload {
                    partner, user, btf, order_id, segments, dek, signature, digest, ..
                }) = self.transactions.remove(tx_id)
                else {
                    return Err(Error::malformed("transaction vanished"));
                };
                let business = self
                    .finish_upload(&partner, &user, btf, &order_id, &segments, &dek, &signature, &digest)?;
                self.answer(
                    vec![text("TransactionID", tx_id)],
                    "Transfer",
                    None,
                    Some(&order_id),
                    ReturnCode::OK,
                    business,
                    None,
                    fault,
                )
            }
            None => self.answer(
                vec![],
                "Transfer",
                None,
                None,
                ReturnCode::TX_UNKNOWN_TXID,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            ),
        }
    }

    /// Whether the encrypted `UserSignatureData` holds a valid A006 signature of `data` by
    /// the subscriber's current signature key.
    fn signed_by(
        &self,
        partner: &str,
        user: &str,
        dek: &Dek,
        signature: &[u8],
        data: &[u8],
    ) -> Result<bool, Error> {
        let usd = xml::parse(&decompress(&dek.decrypt(signature.to_vec())?, 1 << 20)?, &Limits::default())?;
        let osd = usd.one(NS_S002, "OrderSignatureData")?;
        let value = unb64(&osd.one(NS_S002, "SignatureValue")?.text_content())?;
        let sig_cert =
            self.customer(partner, user)?.signature.clone().ok_or_else(|| Error::malformed("no INI"))?;
        let pk: PublicKey = sig_cert.public_key()?;
        Ok(pk.verify_a006(data, &value).is_ok())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_upload(
        &mut self,
        partner: &str,
        user: &str,
        btf: Option<Btf>,
        order_id: &str,
        segments: &[String],
        dek: &Dek,
        signature: &[u8],
        digest: &[u8],
    ) -> Result<ReturnCode, Error> {
        let data = decompress(&dek.decrypt(unb64_segments(segments)?)?, 1 << 30)?;
        if crypto::a006_digest(&data).as_slice() != digest {
            return Ok(ReturnCode::SIGNATURE_VERIFICATION_FAILED);
        }
        if !self.signed_by(partner, user, dek, signature, &data)? {
            return Ok(ReturnCode::SIGNATURE_VERIFICATION_FAILED);
        }
        match btf {
            Some(btf) => self.uploads.push(Upload {
                order_id: order_id.to_owned(),
                btf,
                data,
                partner: partner.to_owned(),
                user: user.to_owned(),
                at: Timestamp::now(),
                status: Status::Accepted,
            }),
            None => {
                // HCS: the three new keys replace the current ones at once.
                let od = xml::parse(&data, &Limits::default())?;
                let cert = |info: &Element| -> Result<Certificate, Error> {
                    Certificate::from_der(unb64(
                        &info.one(NS_DS, "X509Data")?.one(NS_DS, "X509Certificate")?.text_content(),
                    )?)
                };
                let signature = cert(od.one(NS_S002, "SignaturePubKeyInfo")?)?;
                let authentication = cert(od.one(NS_H005, "AuthenticationPubKeyInfo")?)?;
                let encryption = cert(od.one(NS_H005, "EncryptionPubKeyInfo")?)?;
                let c = self
                    .customers
                    .get_mut(&(partner.to_owned(), user.to_owned()))
                    .ok_or_else(|| Error::malformed("unknown subscriber"))?;
                c.signature = Some(signature);
                c.authentication = Some(authentication);
                c.encryption = Some(encryption);
                self.key_changes += 1;
            }
        }
        Ok(ReturnCode::BUSINESS_OK)
    }

    fn init(&mut self, doc: &Element, st: &Element, fault: Option<&Fault>) -> Answer {
        let (partner, user) = (tok(st, &["PartnerID"])?, tok(st, &["UserID"])?);
        if self.check_signature(doc, &partner, &user).is_err() {
            return self.answer(
                vec![],
                "Initialisation",
                None,
                None,
                ReturnCode::AUTHENTICATION_FAILED,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            );
        }
        if !self.customer(&partner, &user)?.active {
            return self.answer(
                vec![],
                "Initialisation",
                None,
                None,
                ReturnCode::INVALID_USER_OR_USER_STATE,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            );
        }
        let nonce = tok(st, &["Nonce"])?;
        if !self.nonces.insert(nonce) {
            return self.answer(
                vec![],
                "Initialisation",
                None,
                None,
                ReturnCode::TX_MESSAGE_REPLAY,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            );
        }
        let digests = find(st, &["BankPubKeyDigests"])?;
        let ours = [self.keys.authentication_certificate().hash(), self.keys.encryption_certificate().hash()];
        let theirs = [unb64(&tok(digests, &["Authentication"])?)?, unb64(&tok(digests, &["Encryption"])?)?];
        if theirs[0] != ours[0].to_bytes() || theirs[1] != ours[1].to_bytes() {
            return self.answer(
                vec![],
                "Initialisation",
                None,
                None,
                ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            );
        }
        let (technical, business) = Self::codes(fault);
        if !technical.is_ok() || !business.is_ok() {
            let id = self.next_id('U');
            return self.answer(vec![], "Initialisation", None, Some(&id), technical, business, None, fault);
        }
        let details = find(st, &["OrderDetails"])?;
        let order_type = tok(details, &["AdminOrderType"])?;
        match order_type.as_str() {
            "SPR" => {
                let dt = find(doc, &["body", "DataTransfer"])?;
                let dei = find(dt, &["DataEncryptionInfo"])?;
                let dek = Dek::unwrap(&self.keys.encryption.key, &unb64(&tok(dei, &["TransactionKey"])?)?)?;
                let signature = unb64(&tok(dt, &["SignatureData"])?)?;
                let business = if self.signed_by(&partner, &user, &dek, &signature, b" ")? {
                    if let Some(c) = self.customers.get_mut(&(partner.clone(), user.clone())) {
                        c.active = false;
                    }
                    ReturnCode::BUSINESS_OK
                } else {
                    ReturnCode::SIGNATURE_VERIFICATION_FAILED
                };
                let id = self.next_id('S');
                self.answer(vec![], "Initialisation", None, Some(&id), ReturnCode::OK, business, None, fault)
            }
            "BTU" | "HCS" => {
                let btf = if order_type == "BTU" {
                    Some(read_service(find(details, &["BTUOrderParams", "Service"])?)?)
                } else {
                    None
                };
                if let Some(btf) = &btf
                    && !self.permitted_uploads.is_empty()
                    && !self.permitted_uploads.iter().any(|b| b.matches(btf))
                {
                    return self.answer(
                        vec![],
                        "Initialisation",
                        None,
                        None,
                        ReturnCode::INVALID_ORDER_IDENTIFIER,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                }
                let dt = find(doc, &["body", "DataTransfer"])?;
                let dei = find(dt, &["DataEncryptionInfo"])?;
                if unb64(&tok(dei, &["EncryptionPubKeyDigest"])?)? != ours[1].to_bytes() {
                    return self.answer(
                        vec![],
                        "Initialisation",
                        None,
                        None,
                        ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED,
                        ReturnCode::BUSINESS_OK,
                        None,
                        fault,
                    );
                }
                let dek = Dek::unwrap(&self.keys.encryption.key, &unb64(&tok(dei, &["TransactionKey"])?)?)?;
                let num_segments: usize =
                    tok(st, &["NumSegments"])?.parse().map_err(|_| Error::malformed("NumSegments"))?;
                let tx_id = crate::ids::TransactionId(crypto::random::<16>(&mut SystemRng)?).to_string();
                let order_id = self.next_id('U');
                self.transactions.insert(
                    tx_id.clone(),
                    Tx::Upload {
                        partner,
                        user,
                        btf,
                        order_id: order_id.clone(),
                        num_segments,
                        segments: Vec::new(),
                        dek,
                        signature: unb64(&tok(dt, &["SignatureData"])?)?,
                        digest: unb64(&tok(dt, &["DataDigest"])?)?,
                    },
                );
                self.answer(
                    vec![text("TransactionID", tx_id)],
                    "Initialisation",
                    None,
                    Some(&order_id),
                    ReturnCode::OK,
                    ReturnCode::BUSINESS_OK,
                    None,
                    fault,
                )
            }
            "BTD" | "HAC" | "HTD" | "HKD" | "HAA" | "HPD" => {
                let mut hac = None;
                let (data, key) = match order_type.as_str() {
                    "BTD" => {
                        let btf = read_service(find(details, &["BTDOrderParams", "Service"])?)?;
                        match self.downloads.iter().position(|(b, _)| b.matches(&btf)) {
                            Some(i) => (Some(self.downloads[i].1.clone()), Some((btf, i))),
                            None => (None, None),
                        }
                    }
                    "HAC" => {
                        // Without a date range, a bank reports what was not acknowledged yet.
                        let range = find(details, &["StandardOrderParams", "DateRange"]).ok();
                        let range = range.map(read_range).transpose()?;
                        let mut listed: Vec<&Upload> = match range {
                            Some(r) => self
                                .uploads
                                .iter()
                                .filter(|u| u.at.date().is_some_and(|d| r.start() <= d && d <= r.end()))
                                .collect(),
                            None => self.uploads.iter().skip(self.hac_acknowledged).collect(),
                        };
                        listed.retain(|u| u.partner == partner);
                        hac = range.is_none().then_some(self.uploads.len());
                        ((!listed.is_empty()).then(|| protocol(&listed)), None)
                    }
                    "HTD" | "HKD" => (Some(self.htd(&partner, &user, &order_type)), None),
                    "HAA" => (Some(self.haa()), None),
                    _ => (Some(hpd()), None),
                };
                let Some(data) = data else {
                    return self.answer(
                        vec![],
                        "Initialisation",
                        None,
                        None,
                        ReturnCode::OK,
                        ReturnCode::NO_DOWNLOAD_DATA_AVAILABLE,
                        None,
                        fault,
                    );
                };
                let enc = self
                    .customer(&partner, &user)?
                    .encryption
                    .clone()
                    .ok_or_else(|| Error::malformed("no HIA"))?;
                let (dt, segments) = self.encrypted(&enc, &data, Some(self.segment_chars))?;
                let tx_id = crate::ids::TransactionId(crypto::random::<16>(&mut SystemRng)?).to_string();
                let n = segments.len();
                self.transactions.insert(tx_id.clone(), Tx::Download { partner, user, segments, key, hac });
                self.answer(
                    vec![text("TransactionID", tx_id), text("NumSegments", n.to_string())],
                    "Initialisation",
                    Some((1, n == 1)),
                    None,
                    ReturnCode::OK,
                    ReturnCode::BUSINESS_OK,
                    Some(dt),
                    fault,
                )
            }
            _ => self.answer(
                vec![],
                "Initialisation",
                None,
                None,
                ReturnCode::UNSUPPORTED_ORDER_IDENTIFIER,
                ReturnCode::BUSINESS_OK,
                None,
                fault,
            ),
        }
    }

    fn htd(&self, partner: &str, user: &str, order_type: &str) -> Vec<u8> {
        let service = |b: &Btf| crate::message::order::service(b);
        let mut ui = Element::h005("UserInfo")
            .child(Element::h005("UserID").attr("Status", "1").text(user))
            .child(text("Name", "Test Subscriber"));
        let mut uploads = self.permitted_uploads.clone();
        if uploads.is_empty() {
            uploads = vec![crate::btf::de::SCT, crate::btf::de::SDD_CORE];
        }
        for b in &uploads {
            ui.push(
                Element::h005("Permission")
                    .attr("AuthorisationLevel", "E")
                    .child(text("AdminOrderType", "BTU"))
                    .child(service(b)),
            );
        }
        for (b, _) in &self.downloads {
            ui.push(Element::h005("Permission").child(text("AdminOrderType", "BTD")).child(service(b)));
        }
        for t in ["HAC", "HTD", "HAA", "HPD", "HKD"] {
            ui.push(Element::h005("Permission").child(text("AdminOrderType", t)));
        }
        let root_name = if order_type == "HKD" { "HKDResponseOrderData" } else { "HTDResponseOrderData" };
        let doc = Element::h005(root_name).declare("", NS_H005).child(
            Element::h005("PartnerInfo")
                .child(Element::h005("AddressInfo").child(text("Name", format!("Partner {partner}"))))
                .child(Element::h005("BankInfo").child(text("HostID", HOST)))
                .child(
                    Element::h005("AccountInfo")
                        .attr("ID", "ACC1")
                        .attr("Currency", "EUR")
                        .child(
                            Element::h005("AccountNumber")
                                .attr("international", "true")
                                .text("DE02120300000000202051"),
                        )
                        .child(Element::h005("BankCode").attr("international", "true").text("BYLADEM1001"))
                        .child(text("AccountHolder", self.account_holder.as_str())),
                )
                .child(
                    Element::h005("OrderInfo")
                        .child(text("AdminOrderType", "BTD"))
                        .child(text("Description", "Download")),
                ),
        );
        let mut doc = doc;
        doc.push(ui);
        xml::write::document(&doc)
    }

    fn haa(&self) -> Vec<u8> {
        let mut doc = Element::h005("HAAResponseOrderData").declare("", NS_H005);
        for (b, _) in &self.downloads {
            doc.push(crate::message::order::service(b));
        }
        xml::write::document(&doc)
    }
}

fn read_range(e: &Element) -> Result<DateRange, Error> {
    let day = |name| tok(e, &[name]).and_then(|s| s.parse());
    DateRange::new(day("Start")?, day("End")?)
}

/// The customer protocol (EBICS 3.0.2 §10): the steps that lead to each upload's status.
fn protocol(uploads: &[&Upload]) -> Vec<u8> {
    const UP: (&str, &str) = ("FILE_UPLOAD", "TS01");
    const SIGNED: (&str, &str) = ("ES_VERIFICATION", "DS01");
    const WAITS: (&str, &str) = ("VEU_FORWARDING", "DS06");
    const POSITIVE: (&str, &str) = ("ORDER_HAC_FINAL_POS", "");
    const NEGATIVE: (&str, &str) = ("ORDER_HAC_FINAL_NEG", "");

    let e = |name| Element::new(PAIN_002, None, name);
    let leaf = |name, value: &str| e(name).text(value);
    let id = |name: &str, value: &str| {
        e("Othr").child(leaf("Id", value)).child(e("SchmeNm").child(leaf("Prtry", name)))
    };
    let mut report = e("CstmrPmtStsRpt")
        .child(
            e("GrpHdr")
                .child(leaf("MsgId", "HAC1"))
                .child(leaf("CreDtTm", &Timestamp::now().to_string()))
                .child(e("InitgPty").child(e("Id").child(e("OrgId").child(id("HostID", HOST))))),
        )
        .child(
            e("OrgnlGrpInfAndSts").child(leaf("OrgnlMsgId", "EBICS")).child(leaf("OrgnlMsgNmId", "EBICS")),
        );
    for u in uploads {
        let steps: &[(&str, &str)] = match u.status {
            Status::Pending => &[UP],
            Status::AwaitingSignatures => &[UP, SIGNED, WAITS],
            Status::Accepted => &[UP, SIGNED, POSITIVE],
            Status::Rejected => &[UP, ("ES_VERIFICATION", "DS0B"), NEGATIVE],
            Status::Cancelled => &[UP, SIGNED, WAITS, ("VEU_CANCEL_ORDER", "DS02"), POSITIVE],
            Status::Duplicate => &[("FILE_UPLOAD", "AM05"), NEGATIVE],
        };
        let btf = &u.btf;
        let digest: String = crypto::sha256(&u.data).iter().map(|b| format!("{b:02X}")).collect();
        for (action, reason) in steps {
            let mut org = e("OrgId")
                .child(id("UserID", &u.user))
                .child(id("PartnerID", &u.partner))
                .child(id("OrderID", &u.order_id))
                .child(id("AdminOrderType", "BTU"))
                .child(id("ServiceName", btf.service_name()))
                .child(id("MsgName", btf.message().name()))
                .child(id("TimeStamp", &u.at.to_string()))
                .child(id("DataDigest", &digest));
            let optional = [
                ("Scope", btf.get_scope()),
                ("ServiceOption", btf.get_option()),
                ("ContainerType", btf.get_container().map(|c| c.as_str())),
            ];
            for (name, value) in optional {
                if let Some(value) = value {
                    org = org.child(id(name, value));
                }
            }
            let mut status =
                e("StsRsnInf").child(e("Orgtr").child(leaf("Nm", &u.partner)).child(e("Id").child(org)));
            if !reason.is_empty() {
                status = status.child(e("Rsn").child(leaf("Cd", reason)));
            }
            report = report.child(e("OrgnlPmtInfAndSts").child(leaf("OrgnlPmtInfId", action)).child(status));
        }
    }
    xml::write::document(&e("Document").declare("", PAIN_002).child(report))
}

/// A ZIP archive of these entries, deflated, as banks send statements.
#[must_use]
pub fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write as _;
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    let u32 = |n: usize| (n as u32).to_le_bytes();
    let u16 = |n: usize| (n as u16).to_le_bytes();
    for (name, data) in entries {
        let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        // Writing to a Vec does not fail.
        let _ = packed.write_all(data);
        let packed = packed.finish().unwrap_or_default();
        let mut crc = flate2::Crc::new();
        crc.update(data);
        // Version, flags (UTF-8 names), method, time, date (1980-01-01), CRC, sizes, lengths.
        let mut header = vec![20, 0, 0, 8, 8, 0, 0, 0, 0x21, 0];
        header.extend(crc.sum().to_le_bytes());
        header.extend(u32(packed.len()));
        header.extend(u32(data.len()));
        header.extend(u16(name.len()));
        header.extend([0, 0]);

        directory.extend(b"PK\x01\x02\x14\x00");
        directory.extend(&header);
        directory.extend([0; 10]);
        directory.extend(u32(out.len()));
        directory.extend(name.as_bytes());

        out.extend(b"PK\x03\x04");
        out.extend(&header);
        out.extend(name.as_bytes());
        out.extend(packed);
    }
    let start = out.len();
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(u16(entries.len()));
    out.extend(u16(entries.len()));
    out.extend(u32(directory.len()));
    out.extend(u32(start));
    out.extend([0, 0]);
    out
}

fn hpd() -> Vec<u8> {
    let doc = Element::h005("HPDResponseOrderData").declare("", NS_H005).child(
        Element::h005("AccessParams")
            .child(text("URL", URL))
            .child(text("Institute", "ebics-kit test bank"))
            .child(text("HostID", HOST)),
    );
    let doc = doc.child(
        Element::h005("ProtocolParams")
            .child(
                Element::h005("Version")
                    .child(text("Protocol", "H005"))
                    .child(text("Authentication", "X002"))
                    .child(text("Encryption", "E002"))
                    .child(text("Signature", "A006")),
            )
            .child(Element::h005("Recovery").attr("supported", "false"))
            .child(Element::h005("ClientDataDownload").attr("supported", "true"))
            .child(Element::h005("DownloadableOrderData").attr("supported", "true")),
    );
    xml::write::document(&doc)
}

fn hev(request: &Element) -> Vec<u8> {
    let h = |n: &str| Element::new(NS_H000, None, n);
    let known = request.elements().any(|e| e.name == "HostID" && e.text_content() == HOST);
    let (code, report) = if known { ("000000", "[EBICS_OK]") } else { ("091011", "[EBICS_INVALID_HOST_ID]") };
    let mut doc = h("ebicsHEVResponse")
        .declare("", NS_H000)
        .child(h("SystemReturnCode").child(h("ReturnCode").text(code)).child(h("ReportText").text(report)));
    if known {
        doc.push(h("VersionNumber").attr("ProtocolVersion", "H005").text("03.00"));
    }
    xml::write::document(&doc)
}
