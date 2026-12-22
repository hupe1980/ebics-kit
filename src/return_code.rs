//! EBICS return codes ([S Annex 1]).
#![allow(clippy::zero_prefixed_literal)] // the codes are written with six digits, as in the specification

use core::fmt;

/// Where a return code was found, which decides its meaning.
///
/// The bank reports technical codes in `header/mutable/ReturnCode` and business codes in
/// `body/ReturnCode`. The same digits can mean different things in each: `091002` is
/// `EBICS_INVALID_USER_OR_USER_STATE` as a technical code and
/// `EBICS_DOWNLOAD_UNSIGNED_ONLY` as a business code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Kind {
    /// From the response header: the request itself failed.
    Technical,
    /// From the response body: the order failed.
    Business,
}

/// A six-digit EBICS return code together with where it was found.
///
/// Unknown codes are kept: a code this crate does not know is still a `ReturnCode`, its
/// [`name`](Self::name) is `"unknown"`.
///
/// ```
/// use ebics_kit::ReturnCode;
///
/// let code = ReturnCode::TX_MESSAGE_REPLAY;
/// assert_eq!(code.to_string(), "091103 EBICS_TX_MESSAGE_REPLAY");
/// assert!(code.hint().unwrap().contains("clock"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReturnCode {
    code: u32,
    kind: Kind,
}

struct Entry {
    code: u32,
    kind: Option<Kind>,
    name: &'static str,
    meaning: &'static str,
}

macro_rules! table {
    ($( $konst:ident = $code:literal $kind:ident $name:literal $meaning:literal; )*) => {
        impl ReturnCode {
            $(
                #[doc = concat!("`", stringify!($code), " ", $name, "`: ", $meaning)]
                pub const $konst: ReturnCode = ReturnCode { code: $code, kind: table!(@kind $kind) };
            )*
        }
        const TABLE: &[Entry] = &[
            $( Entry { code: $code, kind: table!(@opt $kind), name: $name, meaning: $meaning }, )*
        ];
    };
    (@kind T) => { Kind::Technical };
    (@kind B) => { Kind::Business };
    (@opt T) => { Some(Kind::Technical) };
    (@opt B) => { Some(Kind::Business) };
}

table! {
    OK = 000000 T "EBICS_OK" "The request was processed successfully.";
    DOWNLOAD_POSTPROCESS_DONE = 011000 T "EBICS_DOWNLOAD_POSTPROCESS_DONE" "The receipt was received and the download post-processing finished.";
    DOWNLOAD_POSTPROCESS_SKIPPED = 011001 T "EBICS_DOWNLOAD_POSTPROCESS_SKIPPED" "The receipt was received but the bank skipped the post-processing.";
    TX_SEGMENT_NUMBER_UNDERRUN = 011101 T "EBICS_TX_SEGMENT_NUMBER_UNDERRUN" "The bank received fewer segments than announced.";
    ORDER_PARAMS_IGNORED = 031001 T "EBICS_ORDER_PARAMS_IGNORED" "The bank ignored order parameters it does not support.";
    AUTHENTICATION_FAILED = 061001 T "EBICS_AUTHENTICATION_FAILED" "The bank could not verify the request's authentication signature.";
    INVALID_REQUEST = 061002 T "EBICS_INVALID_REQUEST" "The request does not conform to the EBICS schema.";
    INTERNAL_ERROR = 061099 T "EBICS_INTERNAL_ERROR" "An internal error occurred at the bank.";
    TX_RECOVERY_SYNC = 061101 T "EBICS_TX_RECOVERY_SYNC" "The bank asks to resynchronise the transaction recovery.";
    INVALID_USER_OR_USER_STATE = 091002 T "EBICS_INVALID_USER_OR_USER_STATE" "The subscriber is unknown or not in a state that allows this request.";
    USER_UNKNOWN = 091003 T "EBICS_USER_UNKNOWN" "The bank does not know the subscriber.";
    INVALID_USER_STATE = 091004 T "EBICS_INVALID_USER_STATE" "The subscriber's state does not allow this request.";
    INVALID_ORDER_IDENTIFIER = 091005 T "EBICS_INVALID_ORDER_IDENTIFIER" "The order type or BTF is not permitted for this subscriber.";
    UNSUPPORTED_ORDER_IDENTIFIER = 091006 T "EBICS_UNSUPPORTED_ORDER_IDENTIFIER" "The bank does not support this order type or BTF.";
    DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED = 091007 T "EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED" "The subscriber may not take part in the distributed signature.";
    BANK_PUBKEY_UPDATE_REQUIRED = 091008 T "EBICS_BANK_PUBKEY_UPDATE_REQUIRED" "The bank's keys changed; the accepted bank keys are out of date.";
    SEGMENT_SIZE_EXCEEDED = 091009 T "EBICS_SEGMENT_SIZE_EXCEEDED" "A segment is larger than the bank allows.";
    INVALID_XML = 091010 T "EBICS_INVALID_XML" "The request is not well-formed or not schema-valid XML.";
    INVALID_HOST_ID = 091011 T "EBICS_INVALID_HOST_ID" "The bank does not know the host ID.";
    TX_UNKNOWN_TXID = 091101 T "EBICS_TX_UNKNOWN_TXID" "The bank does not know the transaction ID.";
    TX_ABORT = 091102 T "EBICS_TX_ABORT" "The bank aborted the transaction.";
    TX_MESSAGE_REPLAY = 091103 T "EBICS_TX_MESSAGE_REPLAY" "The nonce was used before or the timestamp is outside the bank's tolerance.";
    TX_SEGMENT_NUMBER_EXCEEDED = 091104 T "EBICS_TX_SEGMENT_NUMBER_EXCEEDED" "The segment number is larger than the announced number of segments.";
    INVALID_ORDER_PARAMS = 091112 T "EBICS_INVALID_ORDER_PARAMS" "The order parameters are invalid.";
    INVALID_REQUEST_CONTENT = 091113 T "EBICS_INVALID_REQUEST_CONTENT" "The request content is invalid.";
    MAX_ORDER_DATA_SIZE_EXCEEDED = 091117 T "EBICS_MAX_ORDER_DATA_SIZE_EXCEEDED" "The order data is larger than the bank allows.";
    MAX_SEGMENTS_EXCEEDED = 091118 T "EBICS_MAX_SEGMENTS_EXCEEDED" "The order has more segments than the bank allows.";
    MAX_TRANSACTIONS_EXCEEDED = 091119 T "EBICS_MAX_TRANSACTIONS_EXCEEDED" "Too many open transactions for this subscriber.";
    PARTNER_ID_MISMATCH = 091120 T "EBICS_PARTNER_ID_MISMATCH" "The partner ID does not match the signer's partner ID.";
    INCOMPATIBLE_ORDER_ATTRIBUTE = 091121 T "EBICS_INCOMPATIBLE_ORDER_ATTRIBUTE" "The order attributes are incompatible with the order type.";

    BUSINESS_OK = 000000 B "EBICS_OK" "The order was processed successfully.";
    NO_ONLINE_CHECKS = 011301 B "EBICS_NO_ONLINE_CHECKS" "The bank accepted the order but skipped the online checks.";
    DOWNLOAD_SIGNED_ONLY = 091001 B "EBICS_DOWNLOAD_SIGNED_ONLY" "The bank only offers this download with a bank signature.";
    DOWNLOAD_UNSIGNED_ONLY = 091002 B "EBICS_DOWNLOAD_UNSIGNED_ONLY" "The bank only offers this download without a bank signature.";
    AUTHORISATION_ORDER_IDENTIFIER_FAILED = 090003 B "EBICS_AUTHORISATION_ORDER_IDENTIFIER_FAILED" "The subscriber is not authorised for this order type or BTF.";
    INVALID_ORDER_DATA_FORMAT = 090004 B "EBICS_INVALID_ORDER_DATA_FORMAT" "The order data does not have the expected format.";
    NO_DOWNLOAD_DATA_AVAILABLE = 090005 B "EBICS_NO_DOWNLOAD_DATA_AVAILABLE" "There is no data to download.";
    UNSUPPORTED_REQUEST_FOR_ORDER_INSTANCE = 090006 B "EBICS_UNSUPPORTED_REQUEST_FOR_ORDER_INSTANCE" "The request is not supported for this order.";
    RECOVERY_NOT_SUPPORTED = 091105 B "EBICS_RECOVERY_NOT_SUPPORTED" "The bank does not support transaction recovery.";
    INVALID_SIGNATURE_FILE_FORMAT = 091111 B "EBICS_INVALID_SIGNATURE_FILE_FORMAT" "The signature file has an invalid format.";
    ORDERID_UNKNOWN = 091114 B "EBICS_ORDERID_UNKNOWN" "The bank does not know the order ID.";
    ORDERID_ALREADY_EXISTS = 091115 B "EBICS_ORDERID_ALREADY_EXISTS" "The order ID already exists.";
    PROCESSING_ERROR = 091116 B "EBICS_PROCESSING_ERROR" "The bank could not process the order.";
    KEYMGMT_UNSUPPORTED_VERSION_SIGNATURE = 091201 B "EBICS_KEYMGMT_UNSUPPORTED_VERSION_SIGNATURE" "The bank does not support this signature version.";
    KEYMGMT_UNSUPPORTED_VERSION_AUTHENTICATION = 091202 B "EBICS_KEYMGMT_UNSUPPORTED_VERSION_AUTHENTICATION" "The bank does not support this authentication version.";
    KEYMGMT_UNSUPPORTED_VERSION_ENCRYPTION = 091203 B "EBICS_KEYMGMT_UNSUPPORTED_VERSION_ENCRYPTION" "The bank does not support this encryption version.";
    KEYMGMT_KEYLENGTH_ERROR_SIGNATURE = 091204 B "EBICS_KEYMGMT_KEYLENGTH_ERROR_SIGNATURE" "The signature key has an unsupported length.";
    KEYMGMT_KEYLENGTH_ERROR_AUTHENTICATION = 091205 B "EBICS_KEYMGMT_KEYLENGTH_ERROR_AUTHENTICATION" "The authentication key has an unsupported length.";
    KEYMGMT_KEYLENGTH_ERROR_ENCRYPTION = 091206 B "EBICS_KEYMGMT_KEYLENGTH_ERROR_ENCRYPTION" "The encryption key has an unsupported length.";
    KEYMGMT_NO_X509_SUPPORT = 091207 B "EBICS_KEYMGMT_NO_X509_SUPPORT" "The bank does not support X.509 data.";
    X509_CERTIFICATE_EXPIRED = 091208 B "EBICS_X509_CERTIFICATE_EXPIRED" "The certificate has expired.";
    X509_CERTIFICATE_NOT_VALID_YET = 091209 B "EBICS_X509_CERTIFICATE_NOT_VALID_YET" "The certificate is not valid yet.";
    X509_WRONG_KEY_USAGE = 091210 B "EBICS_X509_WRONG_KEY_USAGE" "The certificate's key usage does not fit the key.";
    X509_WRONG_ALGORITHM = 091211 B "EBICS_X509_WRONG_ALGORITHM" "The certificate uses an unsupported algorithm.";
    X509_INVALID_THUMBPRINT = 091212 B "EBICS_X509_INVALID_THUMBPRINT" "The certificate thumbprint is invalid.";
    X509_CTL_INVALID = 091213 B "EBICS_X509_CTL_INVALID" "The certificate trust list is invalid.";
    X509_UNKNOWN_CERTIFICATE_AUTHORITY = 091214 B "EBICS_X509_UNKNOWN_CERTIFICATE_AUTHORITY" "The certificate authority is unknown.";
    X509_INVALID_POLICY = 091215 B "EBICS_X509_INVALID_POLICY" "The certificate policy is invalid.";
    X509_INVALID_BASIC_CONSTRAINTS = 091216 B "EBICS_X509_INVALID_BASIC_CONSTRAINTS" "The certificate's basic constraints are invalid.";
    ONLY_X509_SUPPORT = 091217 B "EBICS_ONLY_X509_SUPPORT" "The bank supports only X.509 certificates.";
    KEYMGMT_DUPLICATE_KEY = 091218 B "EBICS_KEYMGMT_DUPLICATE_KEY" "The same key was sent for more than one purpose.";
    CERTIFICATES_VALIDATION_ERROR = 091219 B "EBICS_CERTIFICATES_VALIDATION_ERROR" "The bank could not validate the certificates.";
    SIGNATURE_VERIFICATION_FAILED = 091301 B "EBICS_SIGNATURE_VERIFICATION_FAILED" "The bank could not verify the order signature (A006).";
    ACCOUNT_AUTHORISATION_FAILED = 091302 B "EBICS_ACCOUNT_AUTHORISATION_FAILED" "The signer is not authorised for the account.";
    AMOUNT_CHECK_FAILED = 091303 B "EBICS_AMOUNT_CHECK_FAILED" "The amount exceeds the signer's limit.";
    SIGNER_UNKNOWN = 091304 B "EBICS_SIGNER_UNKNOWN" "The signer is unknown.";
    INVALID_SIGNER_STATE = 091305 B "EBICS_INVALID_SIGNER_STATE" "The signer's state does not allow signing.";
    DUPLICATE_SIGNATURE = 091306 B "EBICS_DUPLICATE_SIGNATURE" "The signer has already signed this order.";
}

impl ReturnCode {
    /// A technical code (from the response header).
    #[must_use]
    pub const fn technical(code: u32) -> Self {
        Self { code, kind: Kind::Technical }
    }

    /// A business code (from the response body).
    #[must_use]
    pub const fn business(code: u32) -> Self {
        Self { code, kind: Kind::Business }
    }

    /// Parses six ASCII digits.
    pub(crate) fn parse(s: &str, kind: Kind) -> Option<Self> {
        let s = s.trim();
        if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok().map(|code| Self { code, kind })
    }

    /// The numeric code, for example `91103` for `091103`.
    #[must_use]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Technical or business.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Whether the code is `000000`.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.code == 0
    }

    /// Whether the code is a warning (`01xxxx` or `03xxxx`): the request succeeded.
    #[must_use]
    pub const fn is_warning(&self) -> bool {
        matches!(self.code / 10_000, 1 | 3)
    }

    /// Whether the code, as the answer to the last segment, says that the bank did not take
    /// the order. These four are about the transaction or the bank itself, and the bank may
    /// have taken the order before it sent them.
    pub(crate) const fn settles_an_order(&self) -> bool {
        !matches!(self.code, 61_099 | 61_101 | 91_101 | 91_102)
    }

    fn entry(&self) -> Option<&'static Entry> {
        TABLE
            .iter()
            .find(|e| e.code == self.code && e.kind == Some(self.kind))
            .or_else(|| TABLE.iter().find(|e| e.code == self.code))
    }

    /// The specification's name, for example `EBICS_TX_MESSAGE_REPLAY`, or `"unknown"`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.entry().map_or("unknown", |e| e.name)
    }

    /// One English sentence on what the code means.
    #[must_use]
    pub fn meaning(&self) -> &'static str {
        self.entry()
            .map_or("The bank returned a code this version of ebics-kit does not know.", |e| e.meaning)
    }

    /// What to do about the common failures, or `None`.
    #[must_use]
    pub fn hint(&self) -> Option<&'static str> {
        Some(match (self.code, self.kind) {
            (61001, _) => {
                "check that the bank activated the subscriber and that the authentication key (X002) in the keyring is the one sent with HIA"
            }
            (91002, Kind::Technical) | (91003, _) | (91004, _) => {
                "the bank has not activated the subscriber yet, or blocked it; send the signed letter and ask the bank to activate the user"
            }
            (91005, _) | (90003, _) | (91006, _) => {
                "the bank does not permit this BTF for this subscriber; compare it with `Client::haa()` and `Client::htd()`"
            }
            (91008, _) => {
                "the bank changed its keys; fetch them again with HPB and confirm the new hashes from the bank's letter"
            }
            (91103, _) => "the timestamp is outside the bank's tolerance; check the system clock (NTP)",
            (90005, _) => "nothing to download; this is not an error",
            (91301, _) => {
                "the bank could not verify the order signature; check that the signature key (A006) was sent with INI and activated"
            }
            (91115, _) => {
                "the bank already received an order with this ID or this content; an earlier attempt may have arrived"
            }
            (91011, _) => "the host ID is wrong; take it from the bank's EBICS access letter",
            _ => return None,
        })
    }
}

impl fmt::Display for ReturnCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:06} {}", self.code, self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_decides_the_meaning() {
        assert_eq!(ReturnCode::technical(91002).name(), "EBICS_INVALID_USER_OR_USER_STATE");
        assert_eq!(ReturnCode::business(91002).name(), "EBICS_DOWNLOAD_UNSIGNED_ONLY");
    }

    #[test]
    fn unknown_codes_keep_their_digits() {
        let c = ReturnCode::technical(99_999);
        assert_eq!(c.to_string(), "099999 unknown");
        assert_eq!(c.code(), 99_999);
    }

    #[test]
    fn parse_requires_six_digits() {
        assert_eq!(ReturnCode::parse("090005", Kind::Business), Some(ReturnCode::NO_DOWNLOAD_DATA_AVAILABLE));
        assert_eq!(ReturnCode::parse("90005", Kind::Business), None);
        assert_eq!(ReturnCode::parse("09000x", Kind::Business), None);
    }

    #[test]
    fn names_are_unique_per_kind() {
        for (i, a) in TABLE.iter().enumerate() {
            for b in &TABLE[i + 1..] {
                assert!(!(a.code == b.code && a.kind == b.kind), "{}", a.name);
            }
            assert!(a.name.starts_with("EBICS_"));
            assert!(a.meaning.ends_with('.'));
        }
    }

    #[test]
    fn warnings() {
        assert!(ReturnCode::DOWNLOAD_POSTPROCESS_DONE.is_warning());
        assert!(ReturnCode::ORDER_PARAMS_IGNORED.is_warning());
        assert!(!ReturnCode::AUTHENTICATION_FAILED.is_warning());
    }
}
