//! Uploads (EBICS 3.0.2 §5.5): payment files (BTU), the key change (HCS, §4.6.1) and the
//! suspension (SPR, §4.5), each signed with A006.
//!
//! An upload ends in one of three ways: the bank holds the order ([`Next::Done`]), the
//! bank refused it, or nobody knows ([`Upload::outcome_unknown`]). The state holds the
//! encrypted segments only.

use crate::btf::Btf;
use crate::core::Env;
use crate::crypto::{self, Dek};
use crate::error::{Error, InvalidInput, Phase, Verification};
use crate::ids::{OrderId, TransactionId};
use crate::keys::Keys;
use crate::message::{self, keymgmt, mutable, order};
use crate::pipeline::{SEGMENT_CHARS, b64, compress, segments};
use crate::return_code::ReturnCode;
use crate::session::Session;
use crate::xml::Element;

/// An upload in progress.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Upload {
    operation: String,
    segments: Vec<String>,
    transaction_id: Option<TransactionId>,
    order_id: Option<OrderId>,
    sent: usize,
    /// SPR: the bank acts on the initialisation itself and opens no transaction.
    #[cfg_attr(feature = "serde", serde(default))]
    at_init: bool,
}

/// What to do after a response.
#[derive(Debug)]
#[must_use]
pub enum Next {
    /// Send this request, then call `on_response` on the state with the answer.
    Send(Vec<u8>, Upload),
    /// The bank holds the order (for SPR: has processed it).
    Done(OrderId),
}

/// Starts an upload: the initialisation request and the state that reads its answer.
///
/// # Errors
/// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for empty data or a wrong clock;
/// [`ErrorKind::NotOffered`](crate::ErrorKind::NotOffered) if the session's rights rule
/// the BTF out. Nothing was sent.
pub fn begin(
    session: &Session,
    btf: &Btf,
    data: &[u8],
    env: &mut Env<'_>,
) -> Result<(Vec<u8>, Upload), Error> {
    let operation = format!("upload {btf}");
    if data.is_empty() {
        let e: Error = InvalidInput::new("order data", "", "at least one byte").into();
        return Err(e.with_operation(operation).with_phase(Phase::Initialisation));
    }
    session
        .check_offered("BTU", btf)
        .map_err(|e| e.with_operation(operation.clone()).with_phase(Phase::Initialisation))?;
    start(session, operation, order::btu_details(btf), data, Some(data), env)
}

/// Starts HCS: replaces all three of the subscriber's keys by `new` (EBICS 3.0.2 §4.6.1).
/// The order is signed and authenticated with the session's current keys, so the bank
/// needs no letter.
///
/// # Errors
/// As [`begin`].
pub fn hcs(session: &Session, new: &Keys, env: &mut Env<'_>) -> Result<(Vec<u8>, Upload), Error> {
    let data = keymgmt::hcs_order_data(&session.subscriber, new);
    start(
        session,
        "HCS (key change)".to_owned(),
        order::standard_details("HCS", None),
        &data,
        Some(&data),
        env,
    )
}

/// Starts SPR: suspends the subscriber (EBICS 3.0.2 §4.5.2). Only the A006 signature of a
/// single space is sent; the bank acts on the initialisation, so the outcome is unknown
/// as soon as the request leaves.
///
/// # Errors
/// As [`begin`].
pub fn spr(session: &Session, env: &mut Env<'_>) -> Result<(Vec<u8>, Upload), Error> {
    start(session, "SPR (suspension)".to_owned(), order::standard_details("SPR", None), b" ", None, env)
}

/// The initialisation for `signed`, with `order_data` in segments (none for SPR).
fn start(
    session: &Session,
    operation: String,
    details: Element,
    signed: &[u8],
    order_data: Option<&[u8]>,
    env: &mut Env<'_>,
) -> Result<(Vec<u8>, Upload), Error> {
    let ctx = |e: Error| e.with_operation(operation.clone()).with_phase(Phase::Initialisation);
    let signature = order::user_signature_data(&session.subscriber, &session.keys, signed).map_err(ctx)?;
    let dek = Dek::random(env.rng).map_err(ctx)?;
    let signature_data = dek.encrypt(compress(&signature).map_err(ctx)?, env.rng).map_err(ctx)?;
    let segments = match order_data {
        Some(data) => {
            let encrypted = dek.encrypt(compress(data).map_err(ctx)?, env.rng).map_err(ctx)?;
            segments(&encrypted, SEGMENT_CHARS)
        }
        None => Vec::new(),
    };
    let transaction_key = dek.wrap(&session.bank.encryption_key).map_err(ctx)?;

    let body = Element::h005("body").child(
        Element::h005("DataTransfer")
            .child(
                Element::h005("DataEncryptionInfo")
                    .attr("authenticate", "true")
                    .child(message::digest_el("EncryptionPubKeyDigest", "E002", &session.bank.encryption))
                    .child(message::text("TransactionKey", b64(&transaction_key))),
            )
            .child(Element::h005("SignatureData").attr("authenticate", "true").text(b64(&signature_data)))
            .child(
                Element::h005("DataDigest")
                    .attr("SignatureVersion", "A006")
                    .text(b64(&crypto::a006_digest(signed))),
            ),
    );
    let st = message::init_static(session, details, Some(segments.len()), env).map_err(ctx)?;
    let request = message::signed_request(session, st, mutable("Initialisation", None), body).map_err(ctx)?;
    let at_init = order_data.is_none();
    Ok((request, Upload { operation, segments, transaction_id: None, order_id: None, sent: 0, at_init }))
}

impl Upload {
    /// Whether the bank may hold the order if the exchange breaks off now: true once the
    /// last segment was handed out for sending. The bank takes an order only when it is
    /// complete (EBICS 3.0.2 §5.5.1.2.2, V).
    #[must_use]
    pub fn outcome_unknown(&self) -> bool {
        self.at_init || (self.sent > 0 && self.sent == self.segments.len())
    }

    /// The order ID, once the bank assigned one.
    #[must_use]
    pub fn order_id(&self) -> Option<&OrderId> {
        self.order_id.as_ref()
    }

    /// The step this state waits for.
    #[must_use]
    pub fn phase(&self) -> Phase {
        if self.sent == 0 {
            Phase::Initialisation
        } else {
            Phase::Transfer { segment: self.sent as u32, of: self.segments.len() as u32 }
        }
    }

    /// Reads the bank's answer.
    ///
    /// # Errors
    /// The bank's refusal or a verification failure. [`Error::outcome_unknown`] tells whether
    /// the bank may hold the order.
    pub fn on_response(mut self, session: &Session, response: &[u8]) -> Result<Next, Error> {
        let phase = self.phase();
        let unknown = self.outcome_unknown();
        let op = self.operation.clone();
        let known_id = self.order_id.clone();
        let ctx = move |e: Error, unknown: bool| {
            e.with_operation(op.clone())
                .with_phase(phase)
                .with_order_id(known_id.clone())
                .with_outcome_unknown(unknown)
        };

        let r = message::decode(session, response).map_err(|e| ctx(e, unknown))?;
        if r.order_id.is_some() {
            self.order_id.clone_from(&r.order_id);
        }
        // A refusal means the bank does not hold the order, unless the code says nothing
        // about the order, or says that the bank already has its content.
        r.check_technical().and_then(|()| r.check_business()).map_err(|e| {
            let unsettled = e.return_code().is_some_and(|c| {
                c == ReturnCode::ORDERID_ALREADY_EXISTS || (unknown && !c.settles_an_order())
            });
            ctx(e.with_order_id(self.order_id.clone()), unsettled)
        })?;

        if self.at_init {
            // SPR: processed during the initialisation; every upload answer names the order
            // ID (EBICS 3.0.2 Annex 1, "Rule for an upload response").
            let id =
                self.order_id.ok_or_else(|| ctx(Error::untrusted(Verification::Missing("OrderID")), true))?;
            return Ok(Next::Done(id));
        }
        match self.transaction_id {
            None => {
                self.transaction_id =
                    Some(r.transaction_id.ok_or_else(|| {
                        ctx(Error::untrusted(Verification::Missing("TransactionID")), false)
                    })?)
            }
            Some(tx) if r.transaction_id.is_some_and(|t| t != tx) => {
                return Err(ctx(
                    Error::untrusted(Verification::Unexpected("the transaction ID changed".into())),
                    unknown,
                ));
            }
            Some(_) => {}
        }

        let total = self.segments.len();
        if self.sent == total {
            let id = self
                .order_id
                .clone()
                .ok_or_else(|| ctx(Error::untrusted(Verification::Missing("OrderID")), unknown))?;
            return Ok(Next::Done(id));
        }
        let n = self.sent + 1;
        let tx = self
            .transaction_id
            .ok_or_else(|| ctx(Error::untrusted(Verification::Missing("TransactionID")), unknown))?;
        // Moved, not copied: a segment is never sent twice.
        let segment = std::mem::take(&mut self.segments[n - 1]);
        let body = Element::h005("body")
            .child(Element::h005("DataTransfer").child(message::text("OrderData", segment)));
        let request =
            message::transaction_request(session, tx, mutable("Transfer", Some((n, n == total))), body)
                .map_err(|e| ctx(e, unknown))?;
        self.sent = n;
        Ok(Next::Send(request, self))
    }
}
