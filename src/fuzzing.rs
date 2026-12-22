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

/// Applies the input to a valid file as patches (position, position, value), so that the
/// fuzzer starts behind the format's first checks.
fn patched(mut valid: Vec<u8>, data: &[u8]) -> Vec<u8> {
    for p in data.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([p[0], p[1]])) % valid.len();
        valid[at] = p[2];
    }
    valid
}

/// The customer protocol, then everything derived from its steps.
pub fn hac(data: &[u8]) {
    const IDS: [&str; 9] = [
        "OrderID",
        "OrderIDRef",
        "UserID",
        "TimeStamp",
        "DataDigest",
        "ServiceName",
        "MsgName",
        "Scope",
        "ContainerType",
    ];
    const VALUES: [&str; 8] =
        ["A001", "A002", "U1", "2026-12-22T10:00:00Z", "SCT", "pain.001", "ZIP", "not valid!"];
    const ACTIONS: [&str; 8] = [
        "FILE_UPLOAD",
        "FILE_DOWNLOAD",
        "ES_UPLOAD",
        "ES_VERIFICATION",
        "VEU_FORWARDING",
        "VEU_CANCEL_ORDER",
        "ORDER_HAC_FINAL_POS",
        "ORDER_HAC_FINAL_NEG",
    ];
    const REASONS: [&str; 8] = ["TS01", "TA01", "AM05", "DS01", "DS02", "DS06", "DS0B", "X"];

    protocol(data);
    // Any sequence of steps: two bytes for the action and its reason, two for one more ID.
    let mut doc = String::from(
        "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"><CstmrPmtStsRpt><GrpHdr>\
         <CreDtTm>2026-12-22T10:00:00Z</CreDtTm></GrpHdr>",
    );
    let pick = |list: &'static [&str], b: u8| list[usize::from(b) % list.len()];
    for s in data.chunks_exact(4).take(200) {
        let id = |n: &str, v: &str| format!("<Othr><Id>{v}</Id><SchmeNm><Prtry>{n}</Prtry></SchmeNm></Othr>");
        doc.push_str(&format!(
            "<OrgnlPmtInfAndSts><OrgnlPmtInfId>{}</OrgnlPmtInfId><StsRsnInf><Orgtr><Id><OrgId>{}{}</OrgId></Id>\
             </Orgtr><Rsn><Cd>{}</Cd></Rsn></StsRsnInf></OrgnlPmtInfAndSts>",
            pick(&ACTIONS, s[0]),
            id("OrderID", pick(&VALUES[..2], s[1] >> 4)),
            id(pick(&IDS, s[2]), pick(&VALUES, s[3])),
            pick(&REASONS, s[1]),
        ));
    }
    doc.push_str("</CstmrPmtStsRpt></Document>");
    assert!(protocol(doc.as_bytes()), "a protocol of known parts is read");
    protocol(&patched(doc.into_bytes(), data));
}

fn protocol(data: &[u8]) -> bool {
    let Ok(p) = crate::hac::Protocol::parse(data, &limits()) else { return false };
    for s in p.steps() {
        let _ = (s.at(), s.btf(), s.user(), s.digest());
    }
    for o in p.orders() {
        let _ = (o.status(), o.reason(), o.btf(), o.at());
        assert!(p.order(o.id()).is_some());
        if let Some(d) = o.digest() {
            assert!(p.find_digest(&d).is_some());
        }
    }
    true
}

/// A ZIP container: a valid one comes back unchanged, and whatever comes out of any other
/// stays within the limits.
pub fn container(data: &[u8]) {
    let l = Limits { max_unpacked_bytes: 1 << 20, max_files: 50, ..limits() };
    let check = |archive: &[u8]| {
        let Ok(files) = crate::unpack(archive, &l) else { return };
        if files.iter().all(|f| f.name.is_some()) {
            assert!(files.len() <= l.max_files);
            assert!(files.iter().map(|f| f.data.len()).sum::<usize>() <= l.max_unpacked_bytes);
        }
    };
    check(data);
    let valid = crate::testbank::zip(&[("a.xml", data), ("b.xml", b"<b/>")]);
    assert!(crate::unpack(&valid, &l).is_ok_and(|f| f.len() == 2 && *f[0].data == *data));
    check(&patched(crate::testbank::zip(&[("a.xml", &[b'a'; 60]), ("b.xml", b"<b/>")]), data));
}
