// The README's quick start needs `Client::new`, which the `ureq` feature brings.
#![cfg_attr(feature = "ureq", doc = include_str!("../README.md"))]
#![cfg_attr(not(feature = "ureq"), doc = "EBICS 3.0 (H005) for Rust. See the README.")]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod auth;
pub mod btf;
mod client;
mod container;
pub mod core;
mod crypto;
mod date;
mod error;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
pub mod hac;
mod ids;
mod keyring;
mod keys;
mod letter;
mod limits;
mod message;
#[cfg(test)]
mod oracle;
mod pipeline;
mod return_code;
mod session;
#[cfg(feature = "testbank")]
pub mod testbank;
#[cfg(feature = "ureq")]
pub mod transport;
mod xml;

pub use btf::Btf;
pub use client::{BankParams, Client, Downloaded, Response, Transport, TransportError, hev};
pub use container::{File, unpack};
pub use crypto::{Rng, SystemRng};
pub use date::{Date, DateRange, Timestamp};
pub use error::{Error, ErrorKind, InvalidInput, KeyringError, Phase, Verification};
pub use ids::{HostId, Nonce, OrderId, PartnerId, TransactionId, UserId};
pub use keyring::{KeyChange, Keyring, MIN_PASSPHRASE, State};
pub use keys::{BankKeys, CertHash, Certificate, ExpectedHashes, Keys, KeysPkcs8, UnverifiedBankKeys};
pub use letter::{Lang, Letter};
pub use limits::Limits;
pub use return_code::{Kind as ReturnCodeKind, ReturnCode};
pub use session::{Account, Permission, Rights, Session, Subscriber};

/// Whether `id` is an EBICS order ID (`OrderIDType` in `ebics_types_H005.xsd`).
///
/// Exactly four characters: an uppercase letter, then three uppercase letters or
/// digits, after the whitespace normalisation of `xs:token`. The bank server
/// assigns it and returns it in every upload response, also when it refuses the
/// order; a customer system uses it to find the order again in the customer
/// protocol (HAC).
///
/// ```
/// use ebics_kit::is_order_id;
///
/// assert!(is_order_id("A0X7"));
/// assert!(!is_order_id("0A12")); // starts with a digit
/// assert!(!is_order_id("a012")); // lowercase
/// assert!(!is_order_id("A01")); // too short
/// ```
#[must_use]
pub const fn is_order_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 4 || !b[0].is_ascii_uppercase() {
        return false;
    }
    let mut i = 1;
    while i < 4 {
        if !(b[i].is_ascii_uppercase() || b[i].is_ascii_digit()) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::is_order_id;

    #[test]
    fn rejects_non_ascii_of_the_right_byte_length() {
        assert!(!is_order_id("AÄB")); // four bytes, three characters
    }

    #[test]
    fn rejects_whitespace_and_symbols() {
        assert!(!is_order_id("A 12"));
        assert!(!is_order_id("A-12"));
        assert!(!is_order_id("A0123"));
    }
}
