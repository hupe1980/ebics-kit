//! Entry points for the fuzz targets in `fuzz/`.
//!
//! Compiled only under `cfg(fuzzing)`, which `cargo fuzz` sets. Not part of the API.
//! Each function feeds untrusted bytes to one parser and discards the result: the
//! property under test is "no panic, no hang, bounded memory".

#![allow(missing_docs)]

use crate::limits::Limits;
use crate::message::{self, info, keymgmt};
use crate::session::Session;
use crate::xml::{self, Element};

fn limits() -> Limits {
    Limits::default()
}

/// The XML reader and C14N over whatever it accepts.
pub fn xml(data: &[u8]) {
    if let Ok(root) = xml::parse(data, &limits()) {
        let _ = xml::c14n::selected(&root, &Element::is_authenticated);
        let _ = xml::write::document(&root);
    }
}

/// A signed `ebicsResponse`: verification, then return codes.
pub fn envelope(session: &Session, data: &[u8]) {
    if let Ok(r) = message::decode(session, data) {
        let _ = r.check_technical();
        let _ = r.check_business();
    }
}

/// The unsigned `ebicsKeyManagementResponse` (INI, HIA).
pub fn keymgmt(data: &[u8]) {
    let _ = keymgmt::upload_response(data, &limits());
}

/// The HPB response and, separately, its decrypted order data.
pub fn hpb(session: &Session, data: &[u8]) {
    let _ = keymgmt::hpb_response(&session.subscriber, &session.keys, data, &limits());
    let _ = keymgmt::parse_hpb_order_data(session.subscriber.host(), data, &limits());
}

/// The order data of HTD, HKD, HAA and HPD.
pub fn info(data: &[u8]) {
    let l = limits();
    let _ = info::htd(data, &l);
    let _ = info::hkd(data, &l);
    let _ = info::haa(data, &l);
    let _ = info::hpd(data, &l);
}

/// Base64 and the strict zlib reader.
pub fn pipeline(data: &[u8]) {
    let _ = crate::pipeline::decompress(data, 1 << 20);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = crate::pipeline::unb64(s);
    }
}
