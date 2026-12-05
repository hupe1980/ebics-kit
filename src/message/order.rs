//! Order parameters and signature data for BTU, BTD and the standard orders
//! (`ebics_orders_H005.xsd`).

use super::text;
use crate::btf::Btf;
use crate::date::DateRange;
use crate::keys::Keys;
use crate::pipeline::b64;
use crate::session::Subscriber;
use crate::xml::{self, Element, NS_S002};

pub(crate) fn service(btf: &Btf) -> Element {
    let m = btf.message();
    let mut msg = Element::h005("MsgName");
    if let Some(v) = m.get_variant() {
        msg = msg.attr("variant", v);
    }
    if let Some(v) = m.get_version() {
        msg = msg.attr("version", v);
    }
    if let Some(v) = m.get_format() {
        msg = msg.attr("format", v);
    }
    Element::h005("Service")
        .child(text("ServiceName", btf.service_name()))
        .opt_child(btf.get_scope().map(|s| text("Scope", s)))
        .opt_child(btf.get_option().map(|s| text("ServiceOption", s)))
        .opt_child(btf.get_container().map(|c| Element::h005("Container").attr("containerType", c.as_str())))
        .child(msg.text(m.name()))
}

fn date_range(r: &DateRange) -> Element {
    Element::h005("DateRange")
        .child(text("Start", r.start().to_string()))
        .child(text("End", r.end().to_string()))
}

pub(crate) fn btd_details(btf: &Btf, range: Option<&DateRange>) -> Element {
    Element::h005("OrderDetails")
        .child(text("AdminOrderType", "BTD"))
        .child(Element::h005("BTDOrderParams").child(service(btf)).opt_child(range.map(date_range)))
}

pub(crate) fn standard_details(order_type: &str, range: Option<&DateRange>) -> Element {
    Element::h005("OrderDetails")
        .child(text("AdminOrderType", order_type))
        .child(Element::h005("StandardOrderParams").opt_child(range.map(date_range)))
}

/// BTU order details. The empty `SignatureFlag` says the order carries an A006 signature
/// (epics #191: without it a bank treats the upload as unsigned).
pub(crate) fn btu_details(btf: &Btf) -> Element {
    Element::h005("OrderDetails")
        .child(text("AdminOrderType", "BTU"))
        .child(Element::h005("BTUOrderParams").child(service(btf)).child(Element::h005("SignatureFlag")))
}

/// `UserSignatureData` (S002) with the A006 signature of `data`.
pub(crate) fn user_signature_data(
    sub: &Subscriber,
    keys: &Keys,
    data: &[u8],
) -> Result<Vec<u8>, crate::Error> {
    let sig = keys.signature.key.sign_a006(data)?;
    let s = |n: &str| Element::new(NS_S002, None, n);
    let doc = s("UserSignatureData").declare("", NS_S002).child(
        s("OrderSignatureData")
            .child(s("SignatureVersion").text("A006"))
            .child(s("SignatureValue").text(b64(&sig)))
            .child(s("PartnerID").text(sub.partner().as_str()))
            .child(s("UserID").text(sub.user().as_str())),
    );
    Ok(xml::write::document(&doc))
}
