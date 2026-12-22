//! One error type for every failure.

use core::fmt;

use crate::btf::Btf;
use crate::client::TransportError;
use crate::ids::OrderId;
use crate::return_code::ReturnCode;

/// Everything that can go wrong, with the context needed to act on it.
///
/// Branch on [`kind`](Self::kind), or use the questions callers usually ask:
/// [`outcome_unknown`](Self::outcome_unknown) (may the bank hold the order?),
/// [`is_retryable`](Self::is_retryable), [`order_id`](Self::order_id) and
/// [`return_code`](Self::return_code). `Display` prints one actionable line.
pub struct Error {
    inner: Box<Inner>,
}

struct Inner {
    kind: ErrorKind,
    operation: Option<String>,
    phase: Option<Phase>,
    order_id: Option<OrderId>,
    outcome_unknown: bool,
}

/// What went wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The bank refused the request or the order.
    Bank {
        /// The return code, technical or business.
        code: ReturnCode,
        /// The bank's report text.
        report: String,
    },
    /// The bank changed its keys (`091008`): fetch and confirm them again (HPB).
    BankKeysChanged,
    /// The bank has not activated the subscriber yet (HPB refused after INI and HIA).
    AwaitingActivation {
        /// The code the bank returned.
        code: ReturnCode,
    },
    /// The response failed verification: its signature, the bank key digest or its shape.
    /// Nothing in it was used.
    Untrusted(Verification),
    /// The server did not answer with EBICS, for example a login page or a proxy error.
    NotEbics {
        /// The HTTP status.
        status: u16,
        /// The `Content-Type`, if any.
        content_type: Option<String>,
        /// The start of the body, escaped.
        excerpt: String,
    },
    /// The HTTP exchange failed.
    Transport(TransportError),
    /// Caller input breaks the specification. Nothing was sent.
    Invalid(InvalidInput),
    /// A response exceeded a [`Limits`](crate::Limits) bound.
    Limit {
        /// The limit's field name in [`Limits`](crate::Limits).
        name: &'static str,
        /// The configured limit.
        limit: u64,
        /// What the response needed, as far as it was read.
        actual: u64,
    },
    /// Downloaded data failed an integrity check: zlib checksum, padding, segment order.
    Integrity(&'static str),
    /// A ZIP container cannot be unpacked ([`unpack`](crate::unpack)). The download itself is
    /// whole: keep it, then acknowledge or reject it.
    Container {
        /// The entry, counted from 1; `None` for the archive as a whole.
        entry: Option<usize>,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The bank does not offer this BTF to this subscriber (from HTD). Nothing was sent.
    NotOffered(Btf),
    /// The subscriber was suspended (SPR): its keys are dead. Start over with new keys
    /// ([`Keyring::restart`](crate::Keyring::restart)).
    Suspended,
    /// The keyring cannot run orders yet: onboarding is not finished, or a key change
    /// waits for its outcome.
    NotReady {
        /// The next step.
        next_step: &'static str,
    },
    /// A bank key's hash differs from the one the bank gave on paper.
    HashMismatch {
        /// `authentication` or `encryption`.
        key: &'static str,
        /// The hash from the letter.
        expected: String,
        /// The hash of the key the server sent.
        actual: String,
    },
    /// Reading or writing the keyring failed.
    Keyring(KeyringError),
    /// A cryptographic operation failed locally (key generation, random numbers).
    Crypto(&'static str),
}

/// Why a response was not trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verification {
    /// The XML is malformed or uses a refused construct (DOCTYPE, CDATA, PI).
    Malformed(String),
    /// The response carries no `AuthSignature`.
    MissingSignature,
    /// `SignedInfo` differs from the EBICS template in the named part.
    SignedInfo(&'static str),
    /// The digest over the signed elements does not match.
    Digest,
    /// The signature does not verify with the accepted bank key.
    Signature,
    /// A field that must be signed is not.
    Unsigned(&'static str),
    /// An element that must occur once occurs more often.
    Duplicate(&'static str),
    /// A required element is missing.
    Missing(&'static str),
    /// The response names an encryption key that is not ours.
    EncryptionKeyDigest,
    /// A certificate could not be read or is not an RSA key of at least 2048 bits.
    Certificate(String),
    /// The response does not fit the request (transaction ID, segment number, root element).
    Unexpected(String),
}

/// Caller input that breaks a rule. Names the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidInput {
    what: &'static str,
    value: String,
    rule: &'static str,
}

impl InvalidInput {
    pub(crate) fn new(what: &'static str, value: &str, rule: &'static str) -> Self {
        let mut value = escape(value, 64);
        value.shrink_to_fit();
        Self { what, value, rule }
    }

    /// What was invalid, for example `"user ID"`.
    #[must_use]
    pub fn what(&self) -> &'static str {
        self.what
    }

    /// The rule it breaks.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        self.rule
    }
}

impl fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {} \"{}\": expected {}", self.what, self.value, self.rule)
    }
}

/// Why the keyring could not be read or written.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyringError {
    /// The passphrase is wrong or the file was changed. The two cannot be told apart.
    WrongPassphraseOrTampered,
    /// The passphrase is shorter than the minimum.
    WeakPassphrase {
        /// The minimum number of characters.
        min: usize,
    },
    /// The file is not an ebics-kit keyring, or a version this crate cannot read.
    Format(String),
    /// The file system failed.
    Io(std::io::Error),
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassphraseOrTampered => {
                f.write_str("wrong passphrase, or the keyring file was modified")
            }
            Self::WeakPassphrase { min } => write!(f, "the passphrase must have at least {min} characters"),
            Self::Format(m) => write!(f, "not a readable keyring: {m}"),
            Self::Io(e) => write!(f, "keyring file: {e}"),
        }
    }
}

/// Where in an exchange the error happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Phase {
    /// The first request of an upload or download.
    Initialisation,
    /// Sending or receiving a segment (1-based).
    Transfer {
        /// This segment.
        segment: u32,
        /// Of this many.
        of: u32,
    },
    /// Sending the receipt of a download.
    Receipt,
    /// INI, HIA or HPB.
    KeyManagement,
    /// The version query.
    Hev,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initialisation => f.write_str("initialisation"),
            Self::Transfer { segment, of } => write!(f, "transfer segment {segment}/{of}"),
            Self::Receipt => f.write_str("receipt"),
            Self::KeyManagement => f.write_str("key management"),
            Self::Hev => f.write_str("version query"),
        }
    }
}

impl fmt::Display for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed XML: {m}"),
            Self::MissingSignature => f.write_str("the response is not signed"),
            Self::SignedInfo(part) => write!(f, "the signature does not follow the EBICS template ({part})"),
            Self::Digest => f.write_str("the signed elements do not match their digest"),
            Self::Signature => f.write_str("the signature does not verify with the accepted bank key"),
            Self::Unsigned(what) => write!(f, "{what} is not covered by the signature"),
            Self::Duplicate(what) => write!(f, "{what} occurs more than once"),
            Self::Missing(what) => write!(f, "{what} is missing"),
            Self::EncryptionKeyDigest => f.write_str("the data is encrypted for a different key"),
            Self::Certificate(m) => write!(f, "certificate: {m}"),
            Self::Unexpected(m) => write!(f, "unexpected response: {m}"),
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bank { code, report } => {
                write!(f, "bank returned {code}")?;
                if !report.is_empty() {
                    write!(f, " (\"{}\")", escape(report, 200))?;
                }
                Ok(())
            }
            Self::BankKeysChanged => f.write_str(
                "bank returned 091008 EBICS_BANK_PUBKEY_UPDATE_REQUIRED: the bank changed its keys; \
                 call `Keyring::forget_bank_keys`, fetch them again and confirm the hashes from the bank's new letter",
            ),
            Self::AwaitingActivation { code } => {
                write!(
                    f,
                    "the bank has not activated the subscriber yet ({code}); send the signed letter and try again later"
                )
            }
            Self::Untrusted(v) => {
                write!(f, "response not trusted: {v}; nothing in it was used. If it repeats, ask the bank whether its keys changed")
            }
            Self::NotEbics { status, content_type, excerpt } => {
                write!(f, "the server did not answer with EBICS (HTTP {status}")?;
                if let Some(ct) = content_type {
                    write!(f, ", {}", escape(ct, 64))?;
                }
                write!(f, "): \"{excerpt}\"; check the URL")
            }
            Self::Transport(e) => write!(f, "HTTP failed: {e}"),
            Self::Invalid(i) => i.fmt(f),
            Self::Limit { name, limit, actual } => {
                write!(
                    f,
                    "response exceeds Limits::{name} ({actual} > {limit}); raise the limit if the bank is right"
                )
            }
            Self::Integrity(what) => {
                write!(f, "downloaded data failed an integrity check: {what}; nothing was acknowledged, download again")
            }
            Self::Container { entry, problem } => {
                if let Some(n) = entry {
                    write!(f, "entry {n} of ")?;
                }
                write!(f, "the ZIP container: {problem}; the download is still available as the bank sent it")
            }
            Self::NotOffered(btf) => {
                write!(f, "the bank does not offer {btf} to this subscriber (HTD); nothing was sent")
            }
            Self::Suspended => f.write_str(
                "the subscriber is suspended (SPR) and its keys are dead; start over with new keys (`Keyring::restart`) and onboard again",
            ),
            Self::NotReady { next_step } => write!(f, "not ready for orders: {next_step}"),
            Self::HashMismatch { key, expected, actual } => {
                write!(
                    f,
                    "the bank's {key} key hash {actual} differs from the letter's {expected}; do not accept it"
                )
            }
            Self::Keyring(e) => e.fmt(f),
            Self::Crypto(what) => write!(f, "cryptography failed: {what}"),
        }
    }
}

impl Error {
    pub(crate) fn new(kind: ErrorKind) -> Self {
        Self {
            inner: Box::new(Inner {
                kind,
                operation: None,
                phase: None,
                order_id: None,
                outcome_unknown: false,
            }),
        }
    }

    pub(crate) fn untrusted(v: Verification) -> Self {
        Self::new(ErrorKind::Untrusted(v))
    }

    pub(crate) fn malformed(m: impl Into<String>) -> Self {
        Self::untrusted(Verification::Malformed(m.into()))
    }

    pub(crate) fn integrity(what: &'static str) -> Self {
        Self::new(ErrorKind::Integrity(what))
    }

    pub(crate) fn crypto(what: &'static str) -> Self {
        Self::new(ErrorKind::Crypto(what))
    }

    pub(crate) fn limit(name: &'static str, limit: usize, actual: usize) -> Self {
        Self::new(ErrorKind::Limit { name, limit: limit as u64, actual: actual as u64 })
    }

    pub(crate) fn with_operation(mut self, op: impl Into<String>) -> Self {
        if self.inner.operation.is_none() {
            self.inner.operation = Some(op.into());
        }
        self
    }

    pub(crate) fn with_phase(mut self, phase: Phase) -> Self {
        if self.inner.phase.is_none() {
            self.inner.phase = Some(phase);
        }
        self
    }

    pub(crate) fn with_order_id(mut self, id: Option<OrderId>) -> Self {
        if self.inner.order_id.is_none() {
            self.inner.order_id = id;
        }
        self
    }

    pub(crate) fn with_outcome_unknown(mut self, unknown: bool) -> Self {
        self.inner.outcome_unknown |= unknown;
        self
    }

    /// What went wrong.
    #[must_use]
    pub fn kind(&self) -> &ErrorKind {
        &self.inner.kind
    }

    /// The step of the exchange, if the error came from one.
    #[must_use]
    pub fn phase(&self) -> Option<Phase> {
        self.inner.phase
    }

    /// The operation, for example `upload SCT/-/-/pain.001`.
    #[must_use]
    pub fn operation(&self) -> Option<&str> {
        self.inner.operation.as_deref()
    }

    /// The order ID, once the bank assigned one.
    #[must_use]
    pub fn order_id(&self) -> Option<&OrderId> {
        self.inner.order_id.as_ref()
    }

    /// Whether the bank may hold the uploaded order although the upload failed.
    ///
    /// True once the last segment went out and no answer settled the order: the answer was
    /// lost, was not verified, or spoke of the transaction instead of the order (`061099`,
    /// `061101`, `091101`, `091102`). Also true if the bank refused the file because it
    /// already has its content (`091115`). An upload that broke off earlier does not exist at
    /// the bank.
    ///
    /// Look the order up with [`Client::hac`](crate::Client::hac) before sending the file
    /// again. [`order_id`](Self::order_id) usually has its ID.
    #[must_use]
    pub fn outcome_unknown(&self) -> bool {
        self.inner.outcome_unknown
    }

    /// The bank's return code, if the bank refused.
    #[must_use]
    pub fn return_code(&self) -> Option<ReturnCode> {
        match &self.inner.kind {
            ErrorKind::Bank { code, .. } | ErrorKind::AwaitingActivation { code } => Some(*code),
            ErrorKind::BankKeysChanged => Some(ReturnCode::BANK_PUBKEY_UPDATE_REQUIRED),
            _ => None,
        }
    }

    /// Whether sending the same request again later may succeed and cannot cause a double
    /// order. The crate never retries by itself.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        if self.inner.outcome_unknown {
            return false;
        }
        match &self.inner.kind {
            ErrorKind::Transport(_) => true,
            ErrorKind::NotEbics { status, .. } => *status == 429 || *status >= 500,
            ErrorKind::Bank { code, .. } => matches!(code.code(), 61099 | 91102 | 91119),
            _ => false,
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Error");
        d.field("kind", &self.inner.kind);
        if let Some(op) = &self.inner.operation {
            d.field("operation", op);
        }
        if let Some(p) = &self.inner.phase {
            d.field("phase", p);
        }
        if let Some(id) = &self.inner.order_id {
            d.field("order_id", id);
        }
        if self.inner.outcome_unknown {
            d.field("outcome_unknown", &true);
        }
        d.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.inner.operation, &self.inner.phase) {
            (Some(op), Some(p)) => write!(f, "{op}, {p}: ")?,
            (Some(op), None) => write!(f, "{op}: ")?,
            (None, Some(p)) => write!(f, "{p}: ")?,
            (None, None) => {}
        }
        self.inner.kind.fmt(f)?;
        if let ErrorKind::Bank { code, .. } = &self.inner.kind
            && let Some(hint) = code.hint()
        {
            write!(f, " — {hint}")?;
        }
        if let Some(id) = &self.inner.order_id {
            write!(f, ". Order ID {id}")?;
        }
        if self.inner.outcome_unknown {
            f.write_str(match self.inner.operation.as_deref() {
                Some(op) if op.starts_with("HCS") => {
                    ". The bank may hold the new keys: send the key change again (`send_key_change`), which checks first"
                }
                Some(op) if op.starts_with("SPR") => {
                    ". The bank may have suspended the subscriber: sending SPR again is harmless"
                }
                _ => ". The bank may hold the order: look it up in the customer protocol (`Client::hac`) before sending it again",
            })?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.inner.kind {
            ErrorKind::Transport(e) => Some(e),
            ErrorKind::Keyring(KeyringError::Io(e)) => Some(e),
            _ => None,
        }
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

impl From<InvalidInput> for Error {
    fn from(i: InvalidInput) -> Self {
        Self::new(ErrorKind::Invalid(i))
    }
}

impl From<KeyringError> for Error {
    fn from(e: KeyringError) -> Self {
        Self::new(ErrorKind::Keyring(e))
    }
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        Self::new(ErrorKind::Transport(e))
    }
}

/// Escapes text from the bank for display: control characters, bidi overrides
/// and everything outside printable text become `\u{..}`; the result is cut at `max`
/// characters.
pub(crate) fn escape(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == max {
            out.push('…');
            break;
        }
        let bidi = matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}');
        if c.is_control() || bidi || c == '"' || c == '\\' {
            if c == '"' || c == '\\' {
                out.push('\\');
                out.push(c);
            } else {
                out.extend(c.escape_unicode());
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_one_actionable_line() {
        let e = Error::new(ErrorKind::Bank {
            code: ReturnCode::TX_MESSAGE_REPLAY,
            report: "[EBICS_TX_MESSAGE_REPLAY]".into(),
        })
        .with_operation("upload SCT/-/-/pain.001")
        .with_phase(Phase::Transfer { segment: 2, of: 3 })
        .with_order_id(Some(OrderId::new("A0X7").unwrap()));
        let s = e.to_string();
        assert!(
            s.starts_with(
                "upload SCT/-/-/pain.001, transfer segment 2/3: bank returned 091103 EBICS_TX_MESSAGE_REPLAY"
            ),
            "{s}"
        );
        assert!(s.contains("system clock (NTP)"), "{s}");
        assert!(s.ends_with("Order ID A0X7"), "{s}");
        assert!(!s.contains('\n'));
    }

    #[test]
    fn bank_text_is_escaped() {
        let e = Error::new(ErrorKind::Bank {
            code: ReturnCode::INTERNAL_ERROR,
            report: "x\u{1b}[31m\u{202E}\ny".into(),
        });
        let s = e.to_string();
        assert!(!s.contains('\u{1b}') && !s.contains('\u{202E}') && !s.contains('\n'), "{s}");
        assert!(s.contains("\\u{1b}"), "{s}");
    }

    #[test]
    fn outcome_unknown_is_never_retryable() {
        let e = Error::new(ErrorKind::Transport(TransportError::new("timeout")));
        assert!(e.is_retryable());
        assert!(!e.with_outcome_unknown(true).is_retryable());
    }

    /// SC-006: the ten failures users meet most often each say what happened and what to
    /// do, in one line.
    #[test]
    fn the_ten_common_failures_say_what_to_do() {
        let bank = |code| Error::new(ErrorKind::Bank { code, report: String::new() });
        let cases: [(Error, &[&str]); 10] = [
            (bank(ReturnCode::AUTHENTICATION_FAILED), &["061001", "activated", "X002"]),
            (bank(ReturnCode::INVALID_USER_OR_USER_STATE), &["091002", "letter", "activate"]),
            (bank(ReturnCode::INVALID_ORDER_IDENTIFIER), &["091005", "haa()", "htd()"]),
            (ErrorKind::BankKeysChanged.into(), &["091008", "forget_bank_keys", "letter"]),
            (bank(ReturnCode::TX_MESSAGE_REPLAY), &["091103", "NTP"]),
            (bank(ReturnCode::NO_DOWNLOAD_DATA_AVAILABLE), &["090005", "not an error"]),
            (
                ErrorKind::NotEbics {
                    status: 302,
                    content_type: Some("text/html".into()),
                    excerpt: "<html>login".into(),
                }
                .into(),
                &["HTTP 302", "text/html", "check the URL"],
            ),
            (
                Error::untrusted(Verification::Signature),
                &["not trusted", "nothing in it was used", "keys changed"],
            ),
            (Error::limit("max_segments", 32, 40), &["Limits::max_segments", "40 > 32", "raise the limit"]),
            (
                Error::integrity("zlib checksum"),
                &["zlib checksum", "nothing was acknowledged", "download again"],
            ),
        ];
        for (e, needles) in cases {
            let s = e.to_string();
            assert!(!s.contains('\n'), "{s}");
            for n in needles {
                assert!(s.contains(n), "{n:?} missing in: {s}");
            }
        }
    }

    #[test]
    fn error_is_small() {
        assert_eq!(core::mem::size_of::<Error>(), core::mem::size_of::<usize>());
    }
}
