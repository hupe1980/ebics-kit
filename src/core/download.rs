//! Downloads: BTD and the standard orders HAC, HTD, HKD, HAA, HPD ([S §5.6]).
//!
//! The state holds the encrypted segments and the RSA-encrypted transaction key
//! only. Data is decrypted once every segment arrived in order, and the receipt is a separate, explicit step.

use core::fmt;

use crate::btf::Btf;
use crate::core::Env;
use crate::date::DateRange;
use crate::error::{Error, Phase, Verification};
use crate::ids::TransactionId;
use crate::message::{self, mutable, order};
use crate::return_code::ReturnCode;
use crate::session::Session;
use crate::xml::Element;

/// What to download.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Order {
    kind: Kind,
    range: Option<DateRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
enum Kind {
    Btd(Btf),
    Hac,
    Htd,
    Hkd,
    Haa,
    Hpd,
}

impl Kind {
    const fn order_type(&self) -> &'static str {
        match self {
            Self::Btd(_) => "BTD",
            Self::Hac => "HAC",
            Self::Htd => "HTD",
            Self::Hkd => "HKD",
            Self::Haa => "HAA",
            Self::Hpd => "HPD",
        }
    }
}

impl Order {
    /// A BTD download. Without a range the bank sends what was not fetched yet; with one,
    /// what falls into it.
    #[must_use]
    pub fn btd(btf: Btf, range: Option<DateRange>) -> Self {
        Self { kind: Kind::Btd(btf), range }
    }

    /// The customer protocol (HAC, pain.002).
    #[must_use]
    pub fn hac(range: Option<DateRange>) -> Self {
        Self { kind: Kind::Hac, range }
    }

    /// The subscriber's rights (HTD).
    #[must_use]
    pub fn htd() -> Self {
        Self { kind: Kind::Htd, range: None }
    }

    /// The partner's rights (HKD).
    #[must_use]
    pub fn hkd() -> Self {
        Self { kind: Kind::Hkd, range: None }
    }

    /// The available downloads (HAA).
    #[must_use]
    pub fn haa() -> Self {
        Self { kind: Kind::Haa, range: None }
    }

    /// The bank's parameters (HPD).
    #[must_use]
    pub fn hpd() -> Self {
        Self { kind: Kind::Hpd, range: None }
    }

    fn details(&self) -> Element {
        match &self.kind {
            Kind::Btd(btf) => order::btd_details(btf, self.range.as_ref()),
            k => order::standard_details(k.order_type(), self.range.as_ref()),
        }
    }
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Kind::Btd(btf) => write!(f, "download {btf}")?,
            k => f.write_str(k.order_type())?,
        }
        if let Some(r) = &self.range {
            write!(f, " {r}")?;
        }
        Ok(())
    }
}

/// A download in progress.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Download {
    operation: String,
    transaction_id: Option<TransactionId>,
    num_segments: u32,
    transaction_key: Vec<u8>,
    segments: Vec<String>,
}

/// What to do after a response.
#[derive(Debug)]
#[must_use]
pub enum Next {
    /// Send this request, then call `on_response` on the state with the answer.
    Send(Vec<u8>, Download),
    /// Everything arrived. Store the data, then send the receipt.
    Done(Received),
    /// The bank has nothing to download (`090005`). No receipt is needed.
    NoData,
}

/// Downloaded data with the receipt still to send.
#[derive(Debug)]
#[must_use = "the bank keeps the data until the receipt is sent"]
pub struct Received {
    data: Vec<u8>,
    receipt: Receipt,
}

impl Received {
    /// The data: decrypted and inflated, otherwise exactly as the bank sent it.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The receipt to send once the data is stored.
    #[must_use]
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    /// Data and receipt.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, Receipt) {
        (self.data, self.receipt)
    }
}

/// The receipt of a finished download.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Receipt {
    operation: String,
    transaction_id: TransactionId,
}

impl Receipt {
    /// The transaction.
    #[must_use]
    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// The receipt request: `acknowledge` true tells the bank the data arrived (it will
    /// not send it again); false tells it to keep the data.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if signing fails.
    pub fn request(&self, acknowledge: bool, session: &Session) -> Result<Vec<u8>, Error> {
        let body = Element::h005("body").child(
            Element::h005("TransferReceipt")
                .attr("authenticate", "true")
                .child(message::text("ReceiptCode", if acknowledge { "0" } else { "1" })),
        );
        message::transaction_request(session, self.transaction_id, mutable("Receipt", None), body)
            .map_err(|e| self.ctx(e))
    }

    /// Checks the bank's answer to the receipt.
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn on_response(&self, session: &Session, response: &[u8]) -> Result<(), Error> {
        let r = message::decode(session, response).map_err(|e| self.ctx(e))?;
        // 011000 (done) and 011001 (skipped) are warnings: the receipt arrived.
        r.check_technical().map_err(|e| self.ctx(e))
    }

    fn ctx(&self, e: Error) -> Error {
        e.with_operation(self.operation.clone()).with_phase(Phase::Receipt)
    }
}

/// Starts a download: the initialisation request and the state that reads its answer.
///
/// # Errors
/// [`ErrorKind::NotOffered`](crate::ErrorKind::NotOffered) if the session's rights rule
/// the BTF out; [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for a wrong clock.
pub fn begin(session: &Session, order: &Order, env: &mut Env<'_>) -> Result<(Vec<u8>, Download), Error> {
    let operation = order.to_string();
    let ctx = |e: Error| e.with_operation(operation.clone()).with_phase(Phase::Initialisation);
    if let Kind::Btd(btf) = &order.kind {
        session.check_offered("BTD", btf).map_err(ctx)?;
    }
    let st = message::init_static(session, order.details(), None, env).map_err(ctx)?;
    let request =
        message::signed_request(session, st, mutable("Initialisation", None), Element::h005("body"))
            .map_err(ctx)?;
    Ok((
        request,
        Download {
            operation: operation.clone(),
            transaction_id: None,
            num_segments: 0,
            transaction_key: Vec::new(),
            segments: Vec::new(),
        },
    ))
}

fn unexpected(m: &str) -> Error {
    Error::untrusted(Verification::Unexpected(m.to_owned()))
}

impl Download {
    /// The step this state waits for.
    #[must_use]
    pub fn phase(&self) -> Phase {
        match self.transaction_id {
            None => Phase::Initialisation,
            Some(_) => Phase::Transfer { segment: self.segments.len() as u32 + 1, of: self.num_segments },
        }
    }

    /// Reads the bank's answer.
    ///
    /// # Errors
    /// The bank's refusal, a verification failure ([`ErrorKind::Untrusted`]), a limit or an
    /// integrity failure. Nothing from a failed response is used.
    ///
    /// [`ErrorKind::Untrusted`]: crate::ErrorKind::Untrusted
    pub fn on_response(mut self, session: &Session, response: &[u8]) -> Result<Next, Error> {
        let phase = self.phase();
        let ctx = |e: Error| e.with_operation(self.operation.clone()).with_phase(phase);
        let r = message::decode(session, response).map_err(ctx)?;
        r.check_technical().map_err(ctx)?;
        let first = self.transaction_id.is_none();
        if first && r.business == ReturnCode::NO_DOWNLOAD_DATA_AVAILABLE {
            return Ok(Next::NoData);
        }
        r.check_business().map_err(ctx)?;

        if first {
            let tx = r.transaction_id.ok_or_else(|| ctx(unexpected("no transaction ID")))?;
            let n = r.num_segments.ok_or_else(|| ctx(unexpected("no NumSegments")))?;
            if n == 0 {
                return Err(ctx(unexpected("NumSegments is 0")));
            }
            if n > session.limits.max_segments {
                return Err(ctx(Error::limit(
                    "max_segments",
                    session.limits.max_segments as usize,
                    n as usize,
                )));
            }
            self.transaction_key = r
                .transaction_key
                .clone()
                .ok_or_else(|| ctx(Error::untrusted(Verification::Missing("DataEncryptionInfo"))))?;
            self.transaction_id = Some(tx);
            self.num_segments = n;
        } else if r.transaction_id.is_some_and(|t| Some(t) != self.transaction_id) {
            return Err(ctx(unexpected("the transaction ID changed")));
        }

        let expected = self.segments.len() as u32 + 1;
        let last = expected == self.num_segments;
        match r.segment {
            Some((n, l)) if n == expected && l == last => {}
            None if self.num_segments == 1 => {}
            _ => return Err(ctx(Error::integrity("segment out of order"))),
        }
        let data = r.order_data.ok_or_else(|| ctx(Error::untrusted(Verification::Missing("OrderData"))))?;
        self.segments.push(data);

        let tx = self.transaction_id.ok_or_else(|| ctx(unexpected("no transaction ID")))?;
        if last {
            let data =
                message::open_order_data(session, &self.transaction_key, std::mem::take(&mut self.segments))
                    .map_err(ctx)?;
            return Ok(Next::Done(Received {
                data,
                receipt: Receipt { operation: self.operation, transaction_id: tx },
            }));
        }
        let next = expected + 1;
        let request = message::transaction_request(
            session,
            tx,
            mutable("Transfer", Some((next as usize, next == self.num_segments))),
            Element::h005("body"),
        )
        .map_err(ctx)?;
        Ok(Next::Send(request, self))
    }
}
