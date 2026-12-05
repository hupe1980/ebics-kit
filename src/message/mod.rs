//! EBICS H005 messages: request envelopes and verified response decoding ([S §5],
//! `ebics_request_H005.xsd`, `ebics_response_H005.xsd`).

pub(crate) mod info;
pub(crate) mod keymgmt;
pub(crate) mod order;

use crate::auth;
use crate::core::Env;
use crate::crypto::{self, Dek};
use crate::date::{Date, Timestamp};
use crate::error::{Error, ErrorKind, InvalidInput, Verification};
use crate::ids::{Nonce, OrderId, TransactionId};
use crate::pipeline::b64;
use crate::return_code::{Kind, ReturnCode};
use crate::session::{Session, Subscriber};
use crate::xml::{self, Element, NS_DS, NS_H005};

pub(crate) const PRODUCT: &str = concat!("ebics-kit ", env!("CARGO_PKG_VERSION"));
pub(crate) const SECURITY_MEDIUM: &str = "0000";

/// Requests from a clock before this date are refused: the bank would answer 091103
/// anyway, and a wrong clock is worth a clear message.
const EARLIEST: Timestamp = Timestamp::from_unix_millis(1_767_225_600_000); // 2026-01-01

pub(crate) fn check_clock(now: Timestamp) -> Result<(), Error> {
    if now < EARLIEST {
        let shown = now.date().map_or_else(|| "?".to_owned(), |d: Date| d.to_string());
        return Err(InvalidInput::new(
            "system clock",
            &shown,
            "a date after 2026-01-01; set the clock (NTP)",
        )
        .into());
    }
    Ok(())
}

/// The root of a request: default namespace H005, `ds` declared, version attributes.
pub(crate) fn root(name: &str) -> Element {
    Element::h005(name)
        .declare("", NS_H005)
        .declare("ds", NS_DS)
        .attr("Version", "H005")
        .attr("Revision", "1")
}

pub(crate) fn text(name: &str, value: impl Into<String>) -> Element {
    Element::h005(name).text(value)
}

pub(crate) fn product() -> Element {
    Element::h005("Product").attr("Language", "en").text(PRODUCT)
}

pub(crate) fn nonce(env: &mut Env<'_>) -> Result<Nonce, Error> {
    Ok(Nonce(crypto::random::<16>(env.rng)?))
}

/// `HostID, Nonce, Timestamp, PartnerID, UserID, Product` — the common start of a signed
/// static header.
pub(crate) fn static_start(s: &Subscriber, env: &mut Env<'_>) -> Result<Vec<Element>, Error> {
    check_clock(env.now)?;
    Ok(vec![
        text("HostID", s.host().as_str()),
        text("Nonce", nonce(env)?.to_string()),
        text("Timestamp", env.now.to_string()),
        text("PartnerID", s.partner().as_str()),
        text("UserID", s.user().as_str()),
        product(),
    ])
}

pub(crate) fn digest_el(name: &str, version: &str, cert: &crate::keys::Certificate) -> Element {
    Element::h005(name)
        .attr("Version", version)
        .attr("Algorithm", auth::ALG_SHA256)
        .text(b64(&cert.hash().to_bytes()))
}

/// Builds and signs an `ebicsRequest`.
pub(crate) fn signed_request(
    session: &Session,
    static_children: Vec<Element>,
    mutable: Element,
    body: Element,
) -> Result<Vec<u8>, Error> {
    let mut header_static = Element::h005("static");
    for c in static_children {
        header_static.push(c);
    }
    let mut doc = root("ebicsRequest")
        .child(Element::h005("header").attr("authenticate", "true").child(header_static).child(mutable))
        .child(Element::h005("AuthSignature"))
        .child(body);
    auth::sign(&mut doc, &session.keys.authentication.key)?;
    Ok(xml::write::document(&doc))
}

/// The static header of an initialisation request.
pub(crate) fn init_static(
    session: &Session,
    order_details: Element,
    num_segments: Option<usize>,
    env: &mut Env<'_>,
) -> Result<Vec<Element>, Error> {
    let mut v = static_start(&session.subscriber, env)?;
    v.push(order_details);
    v.push(
        Element::h005("BankPubKeyDigests")
            .child(digest_el("Authentication", "X002", &session.bank.authentication))
            .child(digest_el("Encryption", "E002", &session.bank.encryption)),
    );
    v.push(text("SecurityMedium", SECURITY_MEDIUM));
    if let Some(n) = num_segments {
        v.push(text("NumSegments", n.to_string()));
    }
    Ok(v)
}

pub(crate) fn mutable(phase: &str, segment: Option<(usize, bool)>) -> Element {
    let m = Element::h005("mutable").child(text("TransactionPhase", phase));
    match segment {
        Some((n, last)) => m.child(
            Element::h005("SegmentNumber")
                .attr("lastSegment", if last { "true" } else { "false" })
                .text(n.to_string()),
        ),
        None => m,
    }
}

/// A follow-up request in a transaction (transfer or receipt).
pub(crate) fn transaction_request(
    session: &Session,
    tx: TransactionId,
    mutable: Element,
    body: Element,
) -> Result<Vec<u8>, Error> {
    signed_request(
        session,
        vec![text("HostID", session.subscriber.host().as_str()), text("TransactionID", tx.to_string())],
        mutable,
        body,
    )
}

/// A verified `ebicsResponse`.
#[derive(Debug)]
pub(crate) struct Response {
    pub transaction_id: Option<TransactionId>,
    pub num_segments: Option<u32>,
    pub segment: Option<(u32, bool)>,
    pub order_id: Option<OrderId>,
    pub technical: ReturnCode,
    pub report: String,
    pub business: ReturnCode,
    /// The RSA-encrypted transaction key, from the signed `DataEncryptionInfo` whose
    /// digest names our encryption key.
    pub transaction_key: Option<Vec<u8>>,
    /// The order data segment (base64). Not signed by the bank.
    pub order_data: Option<String>,
}

fn parse_u32(e: &Element, what: &'static str) -> Result<u32, Error> {
    let t = e.token();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) || t.len() > 9 {
        return Err(Error::untrusted(Verification::Unexpected(format!("{what} is not a number"))));
    }
    t.parse().map_err(|_| Error::untrusted(Verification::Unexpected(format!("{what} is not a number"))))
}

pub(crate) fn return_code(e: &Element, kind: Kind) -> Result<ReturnCode, Error> {
    ReturnCode::parse(&e.token(), kind)
        .ok_or_else(|| Error::untrusted(Verification::Unexpected("a return code is not six digits".into())))
}

pub(crate) fn order_id(e: &Element) -> Result<OrderId, Error> {
    OrderId::new(e.token())
        .map_err(|_| Error::untrusted(Verification::Unexpected("the order ID breaks its pattern".into())))
}

/// Checks that `DataEncryptionInfo` names our encryption key and returns the encrypted
/// transaction key.
pub(crate) fn transaction_key(
    dei: &Element,
    session_enc: &crate::keys::Certificate,
) -> Result<Vec<u8>, Error> {
    let digest = dei.one(NS_H005, "EncryptionPubKeyDigest")?;
    let ours = session_enc.hash().to_bytes();
    if crate::pipeline::unb64(&digest.text_content())? != ours {
        return Err(Error::untrusted(Verification::EncryptionKeyDigest));
    }
    crate::pipeline::unb64(&dei.one(NS_H005, "TransactionKey")?.text_content())
}

fn check_version(root: &Element) -> Result<(), Error> {
    if root.get_attr("Version") != Some("H005") {
        return Err(Error::untrusted(Verification::Unexpected("not an H005 response".into())));
    }
    Ok(())
}

/// Parses, verifies the bank's signature, then reads fields from the signed set only.
pub(crate) fn decode(session: &Session, bytes: &[u8]) -> Result<Response, Error> {
    let doc = xml::parse(bytes, &session.limits)?;
    if !doc.is(NS_H005, "ebicsResponse") {
        return Err(Error::untrusted(Verification::Unexpected(format!(
            "root element {}",
            crate::error::escape(&doc.name, 40)
        ))));
    }
    check_version(&doc)?;
    auth::verify(&doc, &session.bank.authentication_key)?;

    let header = auth::signed(doc.one(NS_H005, "header")?, "header")?;
    let st = header.one(NS_H005, "static")?;
    let mu = header.one(NS_H005, "mutable")?;
    let transaction_id = st
        .opt(NS_H005, "TransactionID")?
        .map(|e| {
            e.token()
                .parse::<TransactionId>()
                .map_err(|_| Error::untrusted(Verification::Unexpected("bad transaction ID".into())))
        })
        .transpose()?;
    let num_segments = st.opt(NS_H005, "NumSegments")?.map(|e| parse_u32(e, "NumSegments")).transpose()?;
    let segment = match mu.opt(NS_H005, "SegmentNumber")? {
        Some(e) => {
            let last = match e.get_attr("lastSegment") {
                Some("true" | "1") => true,
                Some("false" | "0") => false,
                _ => {
                    return Err(Error::untrusted(Verification::Unexpected(
                        "SegmentNumber without lastSegment".into(),
                    )));
                }
            };
            Some((parse_u32(e, "SegmentNumber")?, last))
        }
        None => None,
    };
    let order_id = mu.opt(NS_H005, "OrderID")?.map(order_id).transpose()?;
    let technical = return_code(mu.one(NS_H005, "ReturnCode")?, Kind::Technical)?;
    let report = mu.opt(NS_H005, "ReportText")?.map(Element::text_content).unwrap_or_default();

    let body = doc.one(NS_H005, "body")?;
    let business =
        return_code(auth::signed(body.one(NS_H005, "ReturnCode")?, "body ReturnCode")?, Kind::Business)?;
    let (transaction_key, order_data) = match body.opt(NS_H005, "DataTransfer")? {
        Some(dt) => {
            let tk = match dt.opt(NS_H005, "DataEncryptionInfo")? {
                Some(dei) => Some(transaction_key(
                    auth::signed(dei, "DataEncryptionInfo")?,
                    &session.keys.encryption.cert,
                )?),
                None => None,
            };
            (tk, dt.opt(NS_H005, "OrderData")?.map(Element::text_content))
        }
        None => (None, None),
    };
    Ok(Response {
        transaction_id,
        num_segments,
        segment,
        order_id,
        technical,
        report,
        business,
        transaction_key,
        order_data,
    })
}

impl Response {
    /// The technical code as an error, unless it is OK or a warning. `091008` becomes
    /// [`ErrorKind::BankKeysChanged`].
    pub fn check_technical(&self) -> Result<(), Error> {
        if self.technical.is_ok() || self.technical.is_warning() {
            return Ok(());
        }
        if self.technical == ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED {
            return Err(ErrorKind::BankKeysChanged.into());
        }
        Err(Error::new(ErrorKind::Bank { code: self.technical, report: self.report.clone() })
            .with_order_id(self.order_id.clone()))
    }

    /// The business code as an error, unless it is OK or a warning.
    pub fn check_business(&self) -> Result<(), Error> {
        if self.business.is_ok() || self.business.is_warning() {
            return Ok(());
        }
        Err(Error::new(ErrorKind::Bank { code: self.business, report: self.report.clone() })
            .with_order_id(self.order_id.clone()))
    }
}

/// Decrypts and inflates order data with our E002 key.
pub(crate) fn open_order_data(
    session: &Session,
    transaction_key: &[u8],
    segments: Vec<String>,
) -> Result<Vec<u8>, Error> {
    let dek = Dek::unwrap(&session.keys.encryption.key, transaction_key)?;
    let ciphertext = crate::pipeline::unb64_segments(&segments)?;
    drop(segments);
    let compressed = dek.decrypt(ciphertext)?;
    crate::pipeline::decompress(&compressed, session.limits.max_order_data_bytes)
}

/// Checks the HTTP answer before parsing: status 200 and a body that starts like XML.
pub(crate) fn check_http(r: &crate::client::Response) -> Result<(), Error> {
    let body = r.body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&r.body);
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    if r.status == 200 && first == Some(&b'<') {
        return Ok(());
    }
    let excerpt = crate::error::escape(&String::from_utf8_lossy(&body[..body.len().min(200)]), 120);
    Err(ErrorKind::NotEbics { status: r.status, content_type: r.content_type.clone(), excerpt }.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_are_sixteen_random_bytes_and_never_repeat() {
        // SR-011: 1000 nonces from the system random source.
        let mut rng = crate::SystemRng;
        let mut env = Env::new(Timestamp::from_unix_millis(1_796_400_000_000), &mut rng);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let n = nonce(&mut env).unwrap();
            assert_eq!(n.0.len(), 16);
            assert!(seen.insert(n.0), "a nonce repeated");
        }
    }

    #[test]
    fn clock_before_2026_is_refused() {
        assert!(check_clock(Timestamp::from_unix_millis(0)).is_err());
        assert!(check_clock(Timestamp::from_unix_millis(1_796_400_000_000)).is_ok());
        assert_eq!(EARLIEST.to_string(), "2026-01-01T00:00:00.000Z");
    }

    #[test]
    fn non_xml_answers_are_not_ebics() {
        let r = crate::client::Response {
            status: 200,
            content_type: Some("text/html".into()),
            body: b"Login required".to_vec(),
        };
        let e = check_http(&r).unwrap_err();
        assert!(matches!(e.kind(), ErrorKind::NotEbics { status: 200, .. }), "{e}");
        let r = crate::client::Response {
            status: 502,
            content_type: None,
            body: b"<html>bad gateway</html>".to_vec(),
        };
        assert!(check_http(&r).is_err());
        let r =
            crate::client::Response { status: 200, content_type: None, body: b"\xEF\xBB\xBF <?xml".to_vec() };
        assert!(check_http(&r).is_ok());
    }
}
