//! INI, HIA and HPB as plain functions ([S §4.4]).
//!
//! [`Keyring`](crate::Keyring) drives these with state and persistence; use them directly
//! only when you need your own runtime.

use crate::core::Env;
use crate::error::{Error, Phase};
use crate::ids::OrderId;
use crate::keys::{Keys, UnverifiedBankKeys};
use crate::limits::Limits;
use crate::message::keymgmt;
use crate::session::Subscriber;

fn ctx(op: &'static str) -> impl Fn(Error) -> Error {
    move |e| e.with_operation(op).with_phase(Phase::KeyManagement)
}

/// The INI request: the signature certificate (A006).
///
/// # Errors
/// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if compression fails.
pub fn ini(subscriber: &Subscriber, keys: &Keys) -> Result<Vec<u8>, Error> {
    keymgmt::unsecured(subscriber, "INI", &keymgmt::ini_order_data(subscriber, keys)).map_err(ctx("INI"))
}

/// The HIA request: the authentication (X002) and encryption (E002) certificates.
///
/// # Errors
/// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if compression fails.
pub fn hia(subscriber: &Subscriber, keys: &Keys) -> Result<Vec<u8>, Error> {
    keymgmt::unsecured(subscriber, "HIA", &keymgmt::hia_order_data(subscriber, keys)).map_err(ctx("HIA"))
}

/// Reads the answer to INI or HIA: the order ID, if the bank gives one.
///
/// # Errors
/// The bank's refusal, or a malformed response.
pub fn ini_hia_response(response: &[u8], limits: &Limits) -> Result<Option<OrderId>, Error> {
    keymgmt::upload_response(response, limits).map_err(ctx("INI/HIA"))
}

/// The HPB request, signed with the authentication key.
///
/// # Errors
/// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for a wrong clock.
pub fn hpb(subscriber: &Subscriber, keys: &Keys, env: &mut Env<'_>) -> Result<Vec<u8>, Error> {
    keymgmt::hpb(subscriber, keys, env).map_err(ctx("HPB"))
}

/// Reads the answer to HPB: the bank's keys, not yet trusted.
///
/// # Errors
/// [`ErrorKind::AwaitingActivation`](crate::ErrorKind::AwaitingActivation) until the bank
/// activated the subscriber; otherwise the bank's refusal or a malformed response.
pub fn hpb_response(
    subscriber: &Subscriber,
    keys: &Keys,
    response: &[u8],
    limits: &Limits,
) -> Result<UnverifiedBankKeys, Error> {
    keymgmt::hpb_response(subscriber, keys, response, limits).map_err(ctx("HPB"))
}
