//! The blocking client: drives the sans-I/O steps over a [`Transport`].

use core::fmt;

use crate::btf::Btf;
use crate::core::{Env, download, hev, upload};
use crate::crypto::SystemRng;
use crate::date::{DateRange, Timestamp};
use crate::error::{Error, Phase};
use crate::hac;
use crate::ids::{HostId, OrderId};
use crate::message::{self, info};
use crate::session::{Rights, Session};

pub use crate::message::info::BankParams;

/// One HTTP POST. Implement it to use your own HTTP stack, proxy or test double.
///
/// The crate never retries: a transport should not either, because a retried upload
/// request can create a second order.
pub trait Transport {
    /// Posts `body` (an XML document) to `url` and returns the answer.
    ///
    /// # Errors
    /// [`TransportError`] when no complete HTTP answer arrived.
    fn post(&mut self, url: &str, body: Vec<u8>) -> Result<Response, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn post(&mut self, url: &str, body: Vec<u8>) -> Result<Response, TransportError> {
        (**self).post(url, body)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn post(&mut self, url: &str, body: Vec<u8>) -> Result<Response, TransportError> {
        (**self).post(url, body)
    }
}

/// An HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The HTTP status.
    pub status: u16,
    /// The `Content-Type` header, if any.
    pub content_type: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// A `200 OK` with an XML body.
    #[must_use]
    pub fn ok(body: Vec<u8>) -> Self {
        Self { status: 200, content_type: Some("text/xml; charset=UTF-8".into()), body }
    }
}

/// The HTTP exchange failed: connection, TLS, timeout or an oversized body.
#[derive(Debug)]
pub struct TransportError {
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl TransportError {
    /// An error with a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), source: None }
    }

    /// An error caused by `source`.
    pub fn with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self { message: message.into(), source: Some(Box::new(source)) }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(s) = &self.source {
            write!(f, ": {s}")?;
        }
        Ok(())
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|s| s as &(dyn std::error::Error + 'static))
    }
}

/// A bank connection: uploads, downloads and the information orders.
///
/// ```no_run
/// use ebics_kit::{Client, Keyring, btf};
///
/// # fn store(_: &[u8]) -> std::io::Result<()> { Ok(()) }
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let keyring = Keyring::open("acme.ebics", "correct horse battery staple")?;
/// let mut bank = Client::new(keyring.session()?)?;
/// match bank.download(&btf::de::CAMT_053)? {
///     Some(statements) => {
///         store(&statements.data)?;       // persist first …
///         statements.acknowledge()?;      // … then tell the bank
///     }
///     None => println!("nothing new"),
/// }
/// # Ok(()) }
/// ```
pub struct Client<T> {
    session: Session,
    transport: T,
    rng: SystemRng,
}

#[cfg(feature = "ureq")]
impl Client<crate::transport::Ureq> {
    /// A client with the bundled HTTPS transport.
    ///
    /// # Errors
    /// [`ErrorKind::Transport`](crate::ErrorKind::Transport) if TLS cannot be set up.
    pub fn new(session: Session) -> Result<Self, Error> {
        let transport = crate::transport::Ureq::new(session.limits.max_response_bytes)?;
        Ok(Self::with_transport(session, transport))
    }
}

impl<T: Transport> Client<T> {
    /// A client over your own transport.
    pub fn with_transport(session: Session, transport: T) -> Self {
        Self { session, transport, rng: SystemRng }
    }

    /// The session.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Takes the transport back.
    pub fn into_transport(self) -> T {
        self.transport
    }

    fn post(&mut self, body: Vec<u8>, ctx: impl Fn(Error) -> Error) -> Result<Vec<u8>, Error> {
        let r = self.transport.post(self.session.url(), body).map_err(|e| ctx(e.into()))?;
        message::check_http(&r).map_err(&ctx)?;
        Ok(r.body)
    }

    /// Uploads `data` (for example a pain.001 file) as `btf`.
    ///
    /// Three outcomes: `Ok` — the bank holds the order; `Err` with
    /// [`Error::outcome_unknown`] — the bank may hold it, look it up with [`hac`](Self::hac)
    /// before sending it again; any other `Err` — the bank does not hold it.
    ///
    /// # Errors
    /// See above.
    pub fn upload(&mut self, btf: &Btf, data: &[u8]) -> Result<OrderId, Error> {
        let mut env = Env::new(Timestamp::now(), &mut self.rng);
        let start = upload::begin(&self.session, btf, data, &mut env)?;
        self.run_upload(&format!("upload {btf}"), start)
    }

    /// Drives an upload state machine (BTU, HCS, SPR) to the bank's order ID.
    pub(crate) fn run_upload(
        &mut self,
        op: &str,
        (mut request, mut step): (Vec<u8>, upload::Upload),
    ) -> Result<OrderId, Error> {
        loop {
            let unknown = step.outcome_unknown();
            let (phase, id) = (step.phase(), step.order_id().cloned());
            let op = op.to_owned();
            let response = self.post(request, |e| {
                e.with_operation(op.clone())
                    .with_phase(phase)
                    .with_order_id(id.clone())
                    .with_outcome_unknown(unknown)
            })?;
            match step.on_response(&self.session, &response)? {
                upload::Next::Send(next, s) => (request, step) = (next, s),
                upload::Next::Done(id) => return Ok(id),
            }
        }
    }

    fn run_download(&mut self, order: &download::Order) -> Result<Option<download::Received>, Error> {
        let mut env = Env::new(Timestamp::now(), &mut self.rng);
        let (mut request, mut step) = download::begin(&self.session, order, &mut env)?;
        loop {
            let (phase, op) = (step.phase(), order.to_string());
            let response = self.post(request, |e| e.with_operation(op.clone()).with_phase(phase))?;
            match step.on_response(&self.session, &response)? {
                download::Next::Send(next, s) => (request, step) = (next, s),
                download::Next::Done(received) => return Ok(Some(received)),
                download::Next::NoData => return Ok(None),
            }
        }
    }

    fn receipt(&mut self, receipt: &download::Receipt, acknowledge: bool) -> Result<(), Error> {
        let request = receipt.request(acknowledge, &self.session)?;
        let response = self.post(request, |e| e.with_phase(Phase::Receipt))?;
        receipt.on_response(&self.session, &response)
    }

    fn downloaded(&mut self, order: &download::Order) -> Result<Option<Downloaded<'_, T>>, Error> {
        Ok(self.run_download(order)?.map(|r| {
            let (data, receipt) = r.into_parts();
            Downloaded { client: self, data, receipt }
        }))
    }

    /// Downloads what the bank has not delivered yet, for example new statements.
    /// `None` if there is nothing (`090005` is not an error).
    ///
    /// # Errors
    /// [`ErrorKind::NotOffered`](crate::ErrorKind::NotOffered) before sending if the
    /// session's rights rule the BTF out; otherwise the bank's refusal or a verification
    /// failure.
    pub fn download(&mut self, btf: &Btf) -> Result<Option<Downloaded<'_, T>>, Error> {
        self.downloaded(&download::Order::btd(btf.clone(), None))
    }

    /// Downloads what falls into `range`, delivered before or not.
    ///
    /// # Errors
    /// As [`download`](Self::download).
    pub fn download_range(
        &mut self,
        btf: &Btf,
        range: DateRange,
    ) -> Result<Option<Downloaded<'_, T>>, Error> {
        self.downloaded(&download::Order::btd(btf.clone(), Some(range)))
    }

    /// The customer protocol (HAC) of a period: what the bank did with each order. Empty if
    /// it lists nothing.
    ///
    /// Settles an upload whose outcome is unknown: see [`hac`](crate::hac). Asking for a
    /// period leaves the protocol of [`download_hac`](Self::download_hac) untouched.
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn hac(&mut self, range: DateRange) -> Result<hac::Protocol, Error> {
        let order = download::Order::hac(Some(range));
        Ok(self.info_opt(&order, hac::Protocol::parse)?.unwrap_or_default())
    }

    /// The customer protocol as a file (pain.002), to store it. Without a range: what was
    /// not acknowledged yet. [`hac::Protocol::parse`] reads it.
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn download_hac(&mut self, range: Option<DateRange>) -> Result<Option<Downloaded<'_, T>>, Error> {
        self.downloaded(&download::Order::hac(range))
    }

    fn info<R>(
        &mut self,
        order: download::Order,
        parse: fn(&[u8], &crate::Limits) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.info_opt(&order, parse)?.ok_or_else(|| {
            Error::new(crate::ErrorKind::Bank {
                code: crate::ReturnCode::NO_DOWNLOAD_DATA_AVAILABLE,
                report: String::new(),
            })
            .with_operation(order.to_string())
        })
    }

    /// Downloads and reads something that is not consumed, then sends the receipt.
    fn info_opt<R>(
        &mut self,
        order: &download::Order,
        parse: fn(&[u8], &crate::Limits) -> Result<R, Error>,
    ) -> Result<Option<R>, Error> {
        let Some(received) = self.run_download(order)? else { return Ok(None) };
        let (data, receipt) = received.into_parts();
        let parsed = parse(&data, &self.session.limits).map_err(|e| e.with_operation(order.to_string()));
        self.receipt(&receipt, parsed.is_ok())?;
        parsed.map(Some)
    }

    /// The subscriber's rights and accounts (HTD).
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn htd(&mut self) -> Result<Rights, Error> {
        self.info(download::Order::htd(), info::htd)
    }

    /// The rights and accounts of every subscriber of the partner (HKD).
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn hkd(&mut self) -> Result<Rights, Error> {
        self.info(download::Order::hkd(), info::hkd)
    }

    /// The BTFs available for download (HAA).
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn haa(&mut self) -> Result<Vec<Btf>, Error> {
        self.info(download::Order::haa(), info::haa)
    }

    /// The bank's parameters (HPD).
    ///
    /// # Errors
    /// The bank's refusal or a verification failure.
    pub fn hpd(&mut self) -> Result<BankParams, Error> {
        self.info(download::Order::hpd(), info::hpd)
    }

    /// The EBICS versions the bank supports (HEV, unsigned).
    ///
    /// # Errors
    /// The bank's refusal or a malformed response.
    pub fn hev(&mut self) -> Result<Vec<hev::Version>, Error> {
        let session = &self.session;
        hev(&mut self.transport, session.url(), session.subscriber.host())
    }

    /// Fetches HTD and keeps it in the session: from now on an upload or download of a BTF
    /// the bank does not permit fails before anything is sent.
    ///
    /// # Errors
    /// As [`htd`](Self::htd).
    pub fn refresh_rights(&mut self) -> Result<&Rights, Error> {
        let rights = self.htd()?;
        Ok(self.session.rights.insert(rights))
    }
}

/// The EBICS versions a bank offers (HEV), before any key exists: the check that a URL
/// and host ID are right. The answer is unsigned: use it to catch mistakes, not to trust.
///
/// ```no_run
/// # #[cfg(feature = "ureq")] {
/// let mut https = ebics_kit::transport::Ureq::new(1 << 20)?;
/// let host = ebics_kit::HostId::new("BANKHOST")?;
/// let versions = ebics_kit::hev(&mut https, "https://ebics.bank.example/ebicsweb", &host)?;
/// assert!(versions.iter().any(|v| v.protocol == "H005"));
/// # }
/// # Ok::<(), ebics_kit::Error>(())
/// ```
///
/// # Errors
/// A transport failure, a non-EBICS answer, or the bank's refusal (an unknown host ID).
pub fn hev<T: Transport + ?Sized>(
    transport: &mut T,
    url: &str,
    host: &HostId,
) -> Result<Vec<hev::Version>, Error> {
    let ctx = |e: Error| e.with_operation("HEV").with_phase(Phase::Hev);
    let r = transport.post(url, hev::request(host)).map_err(|e| ctx(e.into()))?;
    message::check_http(&r).map_err(ctx)?;
    hev::parse(&r.body, &crate::Limits::default()).map_err(ctx)
}

impl<T> fmt::Debug for Client<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("session", &self.session).finish_non_exhaustive()
    }
}

/// Downloaded data, with the receipt still to send.
///
/// Store [`data`](Self::data) first, then call [`acknowledge`](Self::acknowledge). If you
/// drop it without a decision, nothing is sent and the bank delivers the data again next
/// time.
#[must_use = "the bank delivers the data again unless you acknowledge it"]
pub struct Downloaded<'c, T: Transport> {
    client: &'c mut Client<T>,
    /// The data: decrypted and inflated, otherwise exactly as the bank sent it: a camt.053
    /// file, or a ZIP of them ([`files`](Self::files) unpacks it).
    pub data: Vec<u8>,
    receipt: download::Receipt,
}

impl<T: Transport> Downloaded<'_, T> {
    /// The documents in [`data`](Self::data): the files of a ZIP container, all checked, or
    /// the download itself if it is not one. See [`unpack`](crate::unpack).
    ///
    /// # Errors
    /// [`ErrorKind::Container`](crate::ErrorKind::Container) or
    /// [`ErrorKind::Limit`](crate::ErrorKind::Limit). `data` is untouched: store it as it is,
    /// then acknowledge or reject it.
    pub fn files(&self) -> Result<Vec<crate::File<'_>>, Error> {
        crate::unpack(&self.data, &self.client.session.limits)
    }

    /// Tells the bank the data arrived. It will not deliver it again.
    ///
    /// # Errors
    /// The receipt failed; the bank may deliver the data again.
    pub fn acknowledge(self) -> Result<(), Error> {
        self.client.receipt(&self.receipt, true)
    }

    /// Tells the bank the data was not processed. It keeps it for the next download.
    ///
    /// # Errors
    /// The receipt failed.
    pub fn reject(self) -> Result<(), Error> {
        self.client.receipt(&self.receipt, false)
    }
}

impl<T: Transport> fmt::Debug for Downloaded<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Downloaded")
            .field("bytes", &self.data.len())
            .field("transaction", &self.receipt.transaction_id())
            .finish()
    }
}
