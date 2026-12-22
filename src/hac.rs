//! The customer protocol (HAC, EBICS 3.0.2 §10): what the bank did with each order.
//!
//! [`Client::hac`](crate::Client::hac) fetches and reads it. [`Protocol::parse`] reads one
//! you stored or fetched yourself.
//!
//! Its main use is to settle an upload whose outcome is unknown
//! ([`Error::outcome_unknown`](crate::Error::outcome_unknown)), by the order ID or, after a
//! crash, by the file itself:
//!
//! ```no_run
//! # fn f(client: &mut ebics_kit::Client<ebics_kit::testbank::TestBank>, file: &[u8]) -> Result<(), ebics_kit::Error> {
//! use ebics_kit::DateRange;
//!
//! let protocol = client.hac(DateRange::last_days(3))?;
//! match protocol.find(file) {
//!     Some(order) if order.status().is_held() => println!("the bank has it: {}", order.id()),
//!     Some(order) => println!("{}: safe to send again", order.status()),
//!     None => println!("not listed (yet): still unknown"),
//! }
//! # Ok(()) }
//! ```
//!
//! Banks keep the protocol for a limited time; the Bundesbank for ten business days.

use core::fmt;

use base64::Engine as _;

use crate::btf::{Btf, Container, MessageName};
use crate::date::Timestamp;
use crate::error::{Error, Verification};
use crate::ids::{OrderId, UserId, hex_val};
use crate::limits::Limits;
use crate::xml::{self, Element};

/// What was done (`OrgnlPmtInfId`, §10.2.3.1). The names of the electronic distributed
/// signature are abbreviated EDS (German VEU).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Action {
    /// `FILE_UPLOAD`: a file was submitted.
    FileUpload,
    /// `FILE_DOWNLOAD`: a file was fetched.
    FileDownload,
    /// `ES_UPLOAD`: a signature for a waiting order was submitted.
    SignatureUpload,
    /// `ES_DOWNLOAD`: reserved by the specification.
    SignatureDownload,
    /// `ES_VERIFICATION`: the order's signature was checked.
    SignatureVerification,
    /// `VEU_FORWARDING`: the order waits in the EDS for more signatures.
    EdsForwarding,
    /// `VEU_VERIFICATION`: a signature was checked in the EDS.
    EdsVerification,
    /// `VEU_VERIFICATION_END`: the last signature needed was verified.
    EdsVerificationEnd,
    /// `VEU_CANCEL_ORDER`: a user cancelled the order, or tried to.
    EdsCancel,
    /// `ADDITIONAL`: information only.
    Additional,
    /// `ORDER_HAC_FINAL_POS`: nothing more follows. The order goes on to processing, **or it
    /// was cancelled**: see [`Order::status`].
    FinalPositive,
    /// `ORDER_HAC_FINAL_NEG`: nothing more follows; the order was not carried out.
    FinalNegative,
    /// An action this crate does not know, as the bank wrote it.
    Other(String),
}

const ACTIONS: [(Action, &str); 12] = [
    (Action::FileUpload, "FILE_UPLOAD"),
    (Action::FileDownload, "FILE_DOWNLOAD"),
    (Action::SignatureUpload, "ES_UPLOAD"),
    (Action::SignatureDownload, "ES_DOWNLOAD"),
    (Action::SignatureVerification, "ES_VERIFICATION"),
    (Action::EdsForwarding, "VEU_FORWARDING"),
    (Action::EdsVerification, "VEU_VERIFICATION"),
    (Action::EdsVerificationEnd, "VEU_VERIFICATION_END"),
    (Action::EdsCancel, "VEU_CANCEL_ORDER"),
    (Action::Additional, "ADDITIONAL"),
    (Action::FinalPositive, "ORDER_HAC_FINAL_POS"),
    (Action::FinalNegative, "ORDER_HAC_FINAL_NEG"),
];

impl Action {
    fn read(code: String) -> Self {
        ACTIONS.iter().find(|(_, c)| *c == code).map_or(Self::Other(code), |(a, _)| a.clone())
    }

    /// The code in the protocol, for example `FILE_UPLOAD`.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Other(code) => code,
            known => ACTIONS.iter().find(|(a, _)| a == known).map_or("", |(_, c)| c),
        }
    }

    /// Whether the action, given a reference, acts on the order it refers to and not on
    /// its own.
    fn acts_on_reference(&self) -> bool {
        matches!(
            self,
            Self::SignatureVerification
                | Self::EdsForwarding
                | Self::EdsVerification
                | Self::EdsVerificationEnd
                | Self::EdsCancel
                | Self::Additional
        )
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// The result of an action: an ISO 20022 status reason code (§10.3), for example `TS01`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Reason(String);

impl Reason {
    /// The code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.0
    }

    /// What the code means in EBICS, or `None` for a code outside §10.3.
    #[must_use]
    pub fn meaning(&self) -> Option<&'static str> {
        Some(match self.0.as_str() {
            "AM05" => "the bank already received a file with the same content",
            "AM21" => "the amount exceeds the agreed limit",
            "DS01" => "the signatures are correct",
            "DS02" => "an authorised user cancelled the order",
            "DS03" => "the order could not be cancelled",
            "DS04" => "the bank rejected the order because of its content",
            "DS05" => "the order is correct and went on to processing",
            "DS06" => "the order waits for more signatures (EDS)",
            "DS07" => "the bank carried out every action for the order",
            "DS08" => "the file could not be decompressed",
            "DS09" => "the file could not be decrypted",
            "DS0A" => "signatures are missing",
            "DS0B" => "the signature is wrong or its format is unknown",
            "DS0C" => "the signer is locked or their certificate is revoked",
            "DS0D" => "the signer's key is not active or their certificate is not valid",
            "DS0E" => "the bank does not have the signer's key",
            "DS0F" => "the bank does not know the authority behind the signer's certificate",
            "DS0G" => "the signer may not sign this kind of order",
            "DS0H" => "the signer may not sign for this account",
            "DS10" => "the first signer's certificate is revoked",
            "DS11" => "the first signer's certificate is not valid",
            "DS12" => "the first signer's certificate is missing",
            "DS13" => "the authority behind the first signer's certificate is unknown",
            "DS14" => "the bank does not know the user",
            "DS15" => "the bank already received the same signature",
            "DS16" => "the version of the signature key is wrong",
            "DS17" => "the file and its signature do not match",
            "DS18" => "the file could not be checked; the whole order has to be sent again",
            "DS19" => "the signer's rights are not sufficient for this order",
            "DS20" => "the second signer's certificate is revoked",
            "DS21" => "the second signer's certificate is not valid",
            "DS22" => "the second signer's certificate is missing",
            "DS23" => "the authority behind the second signer's certificate is unknown",
            "DS24" => "the order was not completed in time",
            "DS25" => "the bank deleted the file",
            "DS26" => "the same user signed more than once",
            "DS27" => "the user is not active yet",
            "ID01" => "a signature arrived for a file the bank does not have",
            "TA01" => "the transmission was aborted",
            "TD01" => "there was nothing to download",
            "TD02" => "the file cannot be read",
            "TD03" => "the file's structure is incomplete or invalid",
            "TS01" => "the transmission succeeded",
            "TS04" => "the order waits for an accompanying note signed by hand",
            _ => return None,
        })
    }

    fn is(&self, code: &str) -> bool {
        self.0 == code
    }

    fn is_good(&self) -> bool {
        matches!(self.0.as_str(), "TS01" | "DS01" | "DS05" | "DS06" | "DS07")
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One line of the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Step {
    action: Action,
    reason: Option<Reason>,
    customer: Option<String>,
    ids: Vec<(String, String)>,
    info: Vec<String>,
}

impl Step {
    /// `OrgnlPmtInfAndSts` (§10.2.3).
    fn read(e: &Element) -> Result<Self, Error> {
        let ns = e.ns.as_str();
        let status = e.one(ns, "StsRsnInf")?;
        let originator = status.opt(ns, "Orgtr")?;
        let mut ids = Vec::new();
        let mut customer = None;
        if let Some(o) = originator {
            customer = o.opt(ns, "Nm")?.map(Element::token);
            if let Some(org) = o.opt(ns, "Id")?.map(|i| i.opt(ns, "OrgId")).transpose()?.flatten() {
                for other in org.children_named(ns, "Othr") {
                    let kind = other.one(ns, "SchmeNm")?.one(ns, "Prtry")?.token();
                    ids.push((kind, other.one(ns, "Id")?.token()));
                }
            }
        }
        let reason = status.opt(ns, "Rsn")?.and_then(|r| r.elements().next()).map(Element::token);
        Ok(Self {
            action: Action::read(e.one(ns, "OrgnlPmtInfId")?.token()),
            reason: reason.map(Reason),
            customer,
            ids,
            info: status.children_named(ns, "AddtlInf").map(Element::text_content).collect(),
        })
    }

    /// What was done.
    #[must_use]
    pub fn action(&self) -> &Action {
        &self.action
    }

    /// With what result. The two end marks have none.
    #[must_use]
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }

    /// When (`TimeStamp`).
    #[must_use]
    pub fn at(&self) -> Option<Timestamp> {
        self.id("TimeStamp").and_then(Timestamp::parse_xml)
    }

    /// The order ID (`OrderID`).
    #[must_use]
    pub fn order_id(&self) -> Option<OrderId> {
        self.id("OrderID").and_then(|s| OrderId::new(s).ok())
    }

    /// The order this step acts on: `OrderIDRef` for a signature or a cancellation sent
    /// for another order, otherwise `OrderID`.
    fn subject(&self) -> Option<OrderId> {
        let reference = self.id("OrderIDRef").filter(|_| self.action.acts_on_reference());
        reference.map_or_else(|| self.order_id(), |s| OrderId::new(s).ok())
    }

    /// The administrative order type (`AdminOrderType`), for example `BTU`.
    #[must_use]
    pub fn order_type(&self) -> Option<&str> {
        self.id("AdminOrderType")
    }

    /// The BTF. The protocol carries no message version.
    #[must_use]
    pub fn btf(&self) -> Option<Btf> {
        let container = match self.id("ContainerType") {
            Some(c) => Some(Container::parse(c)?),
            None => None,
        };
        let message = MessageName::new(self.id("MsgName")?).ok()?;
        Btf::from_parts(
            self.id("ServiceName")?,
            self.id("Scope"),
            self.id("ServiceOption"),
            container,
            message,
        )
        .ok()
    }

    /// The user who acted (`UserID`).
    #[must_use]
    pub fn user(&self) -> Option<UserId> {
        self.id("UserID").and_then(|s| UserId::new(s).ok())
    }

    /// The SHA-256 of the file (`DataDigest`). The specification does not say how it is
    /// written; hexadecimal and base64 are understood.
    #[must_use]
    pub fn digest(&self) -> Option<[u8; 32]> {
        let s: String = self.id("DataDigest")?.split_whitespace().collect();
        if s.len() == 64 {
            let nibbles: Vec<u8> = s.bytes().map(hex_val).collect::<Option<_>>()?;
            return core::array::from_fn(|i| nibbles[2 * i] << 4 | nibbles[2 * i + 1]).into();
        }
        base64::engine::general_purpose::STANDARD.decode(s).ok()?.try_into().ok()
    }

    /// An identifier by its name in the protocol, for example `SystemID`, as the bank wrote
    /// it. The typed accessors read the same values and return `None` for one that does not
    /// follow its rule.
    #[must_use]
    pub fn id(&self, name: &str) -> Option<&str> {
        self.ids.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// Every identifier, name and value.
    pub fn ids(&self) -> impl Iterator<Item = (&str, &str)> {
        self.ids.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// The customer's name as the bank has it.
    #[must_use]
    pub fn customer(&self) -> Option<&str> {
        self.customer.as_deref()
    }

    /// Free text: remarks, or in Germany the display file with totals and accounts.
    #[must_use]
    pub fn info(&self) -> &[String] {
        &self.info
    }
}

/// Where an order stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Status {
    /// The bank has the order and has not finished checking it.
    Pending,
    /// The bank has the order and waits for more signatures.
    AwaitingSignatures,
    /// The bank checked the order and passed it on to processing. Whether each payment is
    /// executed is not said here but in the pain.002 the bank sends for it.
    Accepted,
    /// The bank does not carry the order out: [`Order::reason`].
    Rejected,
    /// An authorised user cancelled the order.
    Cancelled,
    /// The bank refused this attempt because it already has a file with the same content
    /// (`AM05`). An earlier order holds it.
    Duplicate,
}

impl Status {
    /// Whether the bank has the file and may execute it: do not send it again. False only
    /// if the bank said that it will not.
    #[must_use]
    pub const fn is_held(self) -> bool {
        !matches!(self, Self::Rejected | Self::Cancelled)
    }

    /// The name in snake case, for example `awaiting_signatures`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AwaitingSignatures => "awaiting_signatures",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Duplicate => "duplicate",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::AwaitingSignatures => "awaiting signatures",
            s => s.as_str(),
        })
    }
}

/// The steps of one order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order<'p> {
    id: OrderId,
    steps: Vec<&'p Step>,
}

impl<'p> Order<'p> {
    /// The order ID.
    #[must_use]
    pub fn id(&self) -> &OrderId {
        &self.id
    }

    /// The steps, in the bank's order.
    #[must_use]
    pub fn steps(&self) -> &[&'p Step] {
        &self.steps
    }

    /// Where the order stands.
    ///
    /// The end marks alone do not say it: the bank closes a cancelled order with the
    /// positive one (§10.2.3.1). An order with both end marks is [`Status::Pending`].
    #[must_use]
    pub fn status(&self) -> Status {
        let any = |test: &dyn Fn(&Step) -> bool| self.steps.iter().any(|s| test(s));
        let did = |action: Action| any(&|s| s.action == action);
        let result = |code: &str| any(&|s| s.reason.as_ref().is_some_and(|r| r.is(code)));
        let sent = |s: &Step| matches!(s.action, Action::FileUpload | Action::SignatureUpload);
        let arrived = any(&|s| sent(s) && s.reason.as_ref().is_some_and(|r| r.is("TS01")));
        let failed = any(&|s| sent(s) && s.reason.as_ref().is_some_and(|r| !r.is("TS01")));

        if any(&|s| s.action == Action::EdsCancel && s.reason.as_ref().is_some_and(|r| r.is("DS02"))) {
            Status::Cancelled
        } else if did(Action::FinalPositive) && did(Action::FinalNegative) {
            Status::Pending
        } else if !arrived && any(&|s| sent(s) && s.reason.as_ref().is_some_and(|r| r.is("AM05"))) {
            Status::Duplicate
        } else if did(Action::FinalNegative) || (failed && !arrived) {
            Status::Rejected
        } else if did(Action::FinalPositive) {
            Status::Accepted
        } else if did(Action::EdsForwarding) || result("DS0A") || result("TS04") {
            Status::AwaitingSignatures
        } else {
            Status::Pending
        }
    }

    /// The result that explains the status: the last one that is not a success, otherwise
    /// the last one.
    #[must_use]
    pub fn reason(&self) -> Option<&'p Reason> {
        let reasons = || self.steps.iter().rev().filter_map(|s| s.reason.as_ref());
        reasons().find(|r| !r.is_good()).or_else(|| reasons().next())
    }

    /// The BTF, from the first step that names one.
    #[must_use]
    pub fn btf(&self) -> Option<Btf> {
        self.steps.iter().find_map(|s| s.btf())
    }

    /// When the first step happened: for an upload, when the bank received it.
    #[must_use]
    pub fn at(&self) -> Option<Timestamp> {
        self.steps.iter().find_map(|s| s.at())
    }

    /// The SHA-256 of the file, if the bank reports it.
    #[must_use]
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.steps.iter().find_map(|s| s.digest())
    }
}

/// The customer protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Protocol {
    created: Option<Timestamp>,
    steps: Vec<Step>,
}

impl Protocol {
    /// Reads a protocol file (pain.002 as §10.2 allocates it).
    ///
    /// Actions, results and identifiers this crate does not know are kept as text. The file
    /// is read step by step; [`Limits::max_order_data_bytes`] bounds it.
    ///
    /// # Errors
    /// [`ErrorKind::Untrusted`](crate::ErrorKind::Untrusted) if it is not such a file;
    /// [`ErrorKind::Limit`](crate::ErrorKind::Limit).
    pub fn parse(data: &[u8], limits: &Limits) -> Result<Self, Error> {
        let unexpected = |m: &str| Error::untrusted(Verification::Unexpected(m.into()));
        let mut steps = Vec::new();
        let mut namespace: Option<String> = None;
        let mut foreign = false;
        let doc = xml::parse_records(data, limits, (2, "OrgnlPmtInfAndSts"), &mut |e| {
            steps.push(Step::read(&e)?);
            foreign |= namespace.get_or_insert_with(|| e.ns.clone()) != &e.ns;
            Ok(())
        })?;
        // The 2009 edition is pain.002.001.03; later ones keep the elements used here.
        let ns = doc.ns.as_str();
        if doc.name != "Document" || !ns.starts_with("urn:iso:std:iso:20022:tech:xsd:pain.002.001.") {
            return Err(unexpected("expected a customer protocol (pain.002)"));
        }
        if foreign || namespace.is_some_and(|n| n != ns) || doc.elements().count() != 1 {
            return Err(unexpected("the protocol mixes documents"));
        }
        let header = doc.one(ns, "CstmrPmtStsRpt")?.one(ns, "GrpHdr")?;
        Ok(Self { created: Timestamp::parse_xml(&header.one(ns, "CreDtTm")?.token()), steps })
    }

    /// When the bank wrote it.
    #[must_use]
    pub fn created(&self) -> Option<Timestamp> {
        self.created
    }

    /// Every step, in the bank's order, also those without an order.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Whether the bank reported nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The steps grouped by order, in the order the bank first names them. Downloads are
    /// left out.
    #[must_use]
    pub fn orders(&self) -> Vec<Order<'_>> {
        let mut orders: Vec<Order<'_>> = Vec::new();
        let mut index = std::collections::HashMap::new();
        for step in &self.steps {
            let Some(id) = step.subject().filter(|_| step.action != Action::FileDownload) else { continue };
            let at = *index.entry(id.clone()).or_insert_with(|| {
                orders.push(Order { id, steps: Vec::new() });
                orders.len() - 1
            });
            orders[at].steps.push(step);
        }
        // The end mark of a download carries the download's order ID.
        let marks_only = |o: &Order<'_>| {
            o.steps.iter().all(|s| matches!(s.action, Action::FinalPositive | Action::FinalNegative))
        };
        let downloads: std::collections::HashSet<OrderId> = self
            .steps
            .iter()
            .filter(|s| s.action == Action::FileDownload)
            .filter_map(Step::order_id)
            .collect();
        orders.retain(|o| !(marks_only(o) && downloads.contains(&o.id)));
        orders
    }

    /// The order with this ID, for example from [`Error::order_id`].
    ///
    /// `None` means that the protocol does not list it, not that the bank refused it. IDs
    /// are short and may come round again: keep the period close to the upload, or compare
    /// [`Order::digest`].
    #[must_use]
    pub fn order(&self, id: &OrderId) -> Option<Order<'_>> {
        self.orders().into_iter().find(|o| o.id == *id)
    }

    /// The order that carried exactly this file, by its SHA-256. If there are several, one
    /// the bank holds comes before one it refused.
    ///
    /// `None` means that the protocol lists no such order, or that the bank reports no
    /// digests; not that the bank refused the file.
    #[must_use]
    pub fn find(&self, file: &[u8]) -> Option<Order<'_>> {
        self.find_digest(&crate::crypto::sha256(file))
    }

    /// As [`find`](Self::find), for a SHA-256 you kept instead of the file.
    #[must_use]
    pub fn find_digest(&self, sha256: &[u8; 32]) -> Option<Order<'_>> {
        self.orders().into_iter().filter(|o| o.digest().as_ref() == Some(sha256)).max_by_key(|o| {
            match o.status() {
                Status::Rejected | Status::Cancelled => 0,
                Status::Duplicate => 1,
                _ => 2,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "urn:iso:std:iso:20022:tech:xsd:pain.002.001.03";

    fn step(action: &str, reason: &str, ids: &[(&str, &str)]) -> String {
        let ids: String = ids
            .iter()
            .map(|(n, v)| format!("<Othr><Id>{v}</Id><SchmeNm><Prtry>{n}</Prtry></SchmeNm></Othr>"))
            .collect();
        let reason = if reason.is_empty() { String::new() } else { format!("<Rsn><Cd>{reason}</Cd></Rsn>") };
        format!(
            "<OrgnlPmtInfAndSts><OrgnlPmtInfId>{action}</OrgnlPmtInfId><StsRsnInf><Orgtr><Nm>ACME</Nm>\
             <Id><OrgId>{ids}</OrgId></Id></Orgtr>{reason}<AddtlInf>  a note</AddtlInf></StsRsnInf></OrgnlPmtInfAndSts>"
        )
    }

    fn doc(steps: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Document xmlns=\"{NS}\"><CstmrPmtStsRpt><GrpHdr>\
             <MsgId>1</MsgId><CreDtTm>2026-12-22T10:00:00Z</CreDtTm></GrpHdr><OrgnlGrpInfAndSts>\
             <OrgnlMsgId>EBICS</OrgnlMsgId><OrgnlMsgNmId>EBICS</OrgnlMsgNmId></OrgnlGrpInfAndSts>{steps}\
             </CstmrPmtStsRpt></Document>"
        )
    }

    fn parse(steps: &[String]) -> Protocol {
        Protocol::parse(doc(&steps.concat()).as_bytes(), &Limits::default()).unwrap()
    }

    /// The status of order A001 after these actions and results.
    fn status(steps: &[(&str, &str)]) -> Status {
        let steps: Vec<_> = steps.iter().map(|(a, r)| step(a, r, &[("OrderID", "A001")])).collect();
        parse(&steps).order(&OrderId::new("A001").unwrap()).unwrap().status()
    }

    #[test]
    fn a_step_with_every_field() {
        let hex = "ab".repeat(32);
        let p = parse(&[step(
            "FILE_UPLOAD",
            "TS01",
            &[
                ("UserID", "U1"),
                ("OrderID", "A001"),
                ("AdminOrderType", "BTU"),
                ("ServiceName", "SCT"),
                ("Scope", "DE"),
                ("ContainerType", "XML"),
                ("MsgName", "pain.001"),
                ("TimeStamp", "2026-12-22T11:00:00+01:00"),
                ("DataDigest", &hex),
                ("SystemID", "S9"),
            ],
        )]);
        assert_eq!(p.created().unwrap().to_string(), "2026-12-22T10:00:00.000Z");
        let s = &p.steps()[0];
        assert_eq!((s.action(), s.reason().unwrap().code()), (&Action::FileUpload, "TS01"));
        assert_eq!(s.at().unwrap().to_string(), "2026-12-22T10:00:00.000Z");
        assert_eq!(s.btf().unwrap().to_string(), "SCT/DE/-/XML/pain.001");
        assert_eq!((s.order_type(), s.id("SystemID")), (Some("BTU"), Some("S9")));
        assert_eq!((s.user().unwrap().as_str(), s.customer()), ("U1", Some("ACME")));
        assert_eq!((s.digest(), s.info()), (Some([0xAB; 32]), &["  a note".to_owned()][..]));
        assert_eq!(s.ids().count(), 10);
    }

    #[test]
    fn unknown_values_are_kept_and_broken_ones_read_as_absent() {
        let p = parse(&[step("NEW_THING", "ZZ99", &[("OrderID", "bad id"), ("TimeStamp", "soon")])]);
        let s = &p.steps()[0];
        assert_eq!(s.action(), &Action::Other("NEW_THING".into()));
        assert_eq!((s.action().code(), s.reason().unwrap().meaning()), ("NEW_THING", None));
        assert_eq!((s.order_id(), s.at(), s.btf(), s.digest()), (None, None, None, None));
        assert_eq!(s.id("OrderID"), Some("bad id"));
        assert!(p.orders().is_empty());
        for (action, code) in &ACTIONS {
            assert_eq!((&Action::read((*code).to_owned()), action.code()), (action, *code));
        }
    }

    /// 004-settle-and-unpack/SR-002: every row of the decision table.
    #[test]
    fn status_table() {
        const UP: (&str, &str) = ("FILE_UPLOAD", "TS01");
        const POS: (&str, &str) = ("ORDER_HAC_FINAL_POS", "");
        const NEG: (&str, &str) = ("ORDER_HAC_FINAL_NEG", "");
        let ok = ("ES_VERIFICATION", "DS01");
        let eds = ("VEU_FORWARDING", "DS06");
        for (steps, want) in [
            (&[UP, eds, ("VEU_CANCEL_ORDER", "DS02"), POS][..], Status::Cancelled),
            (&[UP, eds, ("VEU_CANCEL_ORDER", "DS03")], Status::AwaitingSignatures),
            (&[UP, POS, NEG], Status::Pending),
            (&[("FILE_UPLOAD", "AM05"), NEG], Status::Duplicate),
            (&[("FILE_UPLOAD", "TA01")], Status::Rejected),
            (&[UP, ("ES_VERIFICATION", "DS0B"), NEG], Status::Rejected),
            (&[("FILE_UPLOAD", "TA01"), UP, ok, POS], Status::Accepted),
            (&[UP, ok, POS], Status::Accepted),
            (
                &[UP, eds, ("VEU_VERIFICATION", "DS01"), ("VEU_VERIFICATION_END", "DS05"), POS],
                Status::Accepted,
            ),
            (&[UP, eds, ("VEU_VERIFICATION", "DS0B")], Status::AwaitingSignatures),
            (&[UP, ("ES_VERIFICATION", "DS0A")], Status::AwaitingSignatures),
            (&[UP, ("ES_VERIFICATION", "TS04")], Status::AwaitingSignatures),
            (&[UP], Status::Pending),
            (&[UP, ("ES_VERIFICATION", "DS0B")], Status::Pending),
            (&[("SOMETHING", "ELSE")], Status::Pending),
        ] {
            assert_eq!(status(steps), want, "{steps:?}");
        }
        assert!(Status::Duplicate.is_held() && Status::Pending.is_held());
        assert!(!Status::Rejected.is_held() && !Status::Cancelled.is_held());
    }

    #[test]
    fn a_signature_or_cancellation_counts_for_the_order_it_names() {
        let (own, both) = ([("OrderID", "A001")], [("OrderID", "V001"), ("OrderIDRef", "A001")]);
        let steps = [
            step("FILE_UPLOAD", "TS01", &own),
            step("VEU_FORWARDING", "DS06", &own),
            step("ES_UPLOAD", "TS01", &both),
            step("ORDER_HAC_FINAL_NEG", "", &both),
        ];
        let id = OrderId::new("A001").unwrap();
        let p = parse(&steps);
        assert_eq!(p.order(&id).unwrap().status(), Status::AwaitingSignatures, "the signature's own end");
        assert_eq!(p.orders().len(), 2);
        let p = parse(&[steps.concat(), step("VEU_CANCEL_ORDER", "DS02", &both)]);
        let o = p.order(&id).unwrap();
        assert_eq!((o.status(), o.reason().unwrap().code()), (Status::Cancelled, "DS02"));
    }

    #[test]
    fn downloads_are_no_orders() {
        let p = parse(&[
            step("FILE_DOWNLOAD", "TS01", &[("OrderID", "D001")]),
            step("ORDER_HAC_FINAL_POS", "", &[("OrderID", "D001")]),
        ]);
        assert_eq!((p.steps().len(), p.orders().len()), (2, 0));
    }

    /// 004-settle-and-unpack/SR-003: exact content only, in hexadecimal or base64.
    #[test]
    fn find_by_content() {
        let hash = crate::crypto::sha256(b"file");
        let hex: String = hash.iter().map(|b| format!("{b:02X} ")).collect();
        let b64 = crate::pipeline::b64(&hash);
        for digest in [hex.as_str(), &b64] {
            let up = |id, r: &str| step("FILE_UPLOAD", r, &[("OrderID", id), ("DataDigest", digest)]);
            let other = step("FILE_UPLOAD", "TS01", &[("OrderID", "B001"), ("DataDigest", &"00".repeat(32))]);
            let p = parse(&[other.clone(), up("A001", "TS01"), up("A002", "AM05"), up("A003", "TA01")]);
            assert_eq!(p.find(b"file").unwrap().id().as_str(), "A001", "the held one wins");
            assert!(p.find(b"file ").is_none());
            let same_id = p.order(&OrderId::new("B001").unwrap()).unwrap();
            assert!(same_id.digest().is_some_and(|d| d != hash), "an ID that came round again shows");
            let p = parse(&[up("A003", "TA01"), up("A002", "AM05"), other]);
            assert_eq!(p.find(b"file").unwrap().status(), Status::Duplicate);
        }
        for wrong in [&"ab".repeat(31), &"ab".repeat(33), &crate::pipeline::b64(&hash[..31]), "é"] {
            let p = parse(&[step("FILE_UPLOAD", "TS01", &[("OrderID", "A001"), ("DataDigest", wrong)])]);
            assert_eq!(p.steps()[0].digest(), None, "{wrong}");
        }
    }

    /// 004-settle-and-unpack/SR-006: the limits hold per step.
    #[test]
    fn many_steps_pass_and_one_huge_step_does_not() {
        let small = Limits { max_xml_elements: 30, ..Limits::default() };
        let one = step("FILE_UPLOAD", "TS01", &[("OrderID", "A001")]);
        let p = Protocol::parse(doc(&one.repeat(200)).as_bytes(), &small).unwrap();
        assert_eq!((p.steps().len(), p.orders().len()), (200, 1));
        let huge = step("FILE_UPLOAD", "TS01", &[("OrderID", "A001"); 10]);
        for bad in [doc(&huge), doc(&format!("{one}<x/>").repeat(30))] {
            let e = Protocol::parse(bad.as_bytes(), &small).unwrap_err();
            assert!(e.to_string().contains("max_xml_elements"), "{e}");
        }
        let tiny = Limits { max_order_data_bytes: 100, ..Limits::default() };
        assert!(Protocol::parse(doc(&one).as_bytes(), &tiny).is_err());
    }

    #[test]
    fn other_documents_are_refused() {
        let ok = step("FILE_UPLOAD", "TS01", &[]);
        let good = doc(&ok);
        for bad in [
            good.replace("pain.002", "pain.001"),
            good.replace("<Document", "<Dokument").replace("</Document", "</Dokument"),
            good.replace("<OrgnlPmtInfAndSts>", "<OrgnlPmtInfAndSts xmlns=\"urn:x\">"),
            good.replace("StsRsnInf", "Other"),
            good.replace("<GrpHdr>", "<Hdr>").replace("</GrpHdr>", "</Hdr>"),
            good.replace("</CstmrPmtStsRpt>", "</CstmrPmtStsRpt><CstmrPmtStsRpt/>"),
        ] {
            assert!(Protocol::parse(bad.as_bytes(), &Limits::default()).is_err(), "{bad}");
        }
    }
}
