//! INI, HIA and HPB ([S §4.4], `ebics_keymgmt_request_H005.xsd`,
//! `ebics_keymgmt_response_H005.xsd`, `ebics_signature_S002.xsd`).

use super::{root, static_start, text};
use crate::auth;
use crate::core::Env;
use crate::error::{Error, ErrorKind, Verification};
use crate::ids::{HostId, OrderId};
use crate::keys::{Certificate, Keys, UnverifiedBankKeys};
use crate::limits::Limits;
use crate::pipeline::{b64, compress, unb64};
use crate::return_code::{Kind, ReturnCode};
use crate::session::Subscriber;
use crate::xml::{self, Element, NS_DS, NS_H005, NS_S002};

pub(crate) fn x509(cert: &Certificate) -> Element {
    Element::ds("X509Data").child(Element::ds("X509Certificate").text(b64(cert.der())))
}

fn s002(name: &str) -> Element {
    Element::new(NS_S002, None, name)
}

/// `SignaturePubKeyOrderData` (S002) for INI.
pub(crate) fn ini_order_data(sub: &Subscriber, keys: &Keys) -> Vec<u8> {
    let doc = s002("SignaturePubKeyOrderData")
        .declare("", NS_S002)
        .declare("ds", NS_DS)
        .child(
            s002("SignaturePubKeyInfo")
                .child(x509(&keys.signature.cert))
                .child(s002("SignatureVersion").text("A006")),
        )
        .child(s002("PartnerID").text(sub.partner().as_str()))
        .child(s002("UserID").text(sub.user().as_str()));
    xml::write::document(&doc)
}

/// `HIARequestOrderData` (H005) for HIA.
pub(crate) fn hia_order_data(sub: &Subscriber, keys: &Keys) -> Vec<u8> {
    let doc = Element::h005("HIARequestOrderData")
        .declare("", NS_H005)
        .declare("ds", NS_DS)
        .child(
            Element::h005("AuthenticationPubKeyInfo")
                .child(x509(&keys.authentication.cert))
                .child(text("AuthenticationVersion", "X002")),
        )
        .child(
            Element::h005("EncryptionPubKeyInfo")
                .child(x509(&keys.encryption.cert))
                .child(text("EncryptionVersion", "E002")),
        )
        .child(text("PartnerID", sub.partner().as_str()))
        .child(text("UserID", sub.user().as_str()));
    xml::write::document(&doc)
}

/// `HCSRequestOrderData` (H005) for HCS: all three new public keys (EBICS 3.0.2 §4.6.1.2).
pub(crate) fn hcs_order_data(sub: &Subscriber, new: &Keys) -> Vec<u8> {
    let doc = Element::h005("HCSRequestOrderData")
        .declare("", NS_H005)
        .declare("ds", NS_DS)
        .declare("esig", NS_S002)
        .child(
            Element::h005("AuthenticationPubKeyInfo")
                .child(x509(&new.authentication.cert))
                .child(text("AuthenticationVersion", "X002")),
        )
        .child(
            Element::h005("EncryptionPubKeyInfo")
                .child(x509(&new.encryption.cert))
                .child(text("EncryptionVersion", "E002")),
        )
        .child(
            Element::new(NS_S002, Some("esig"), "SignaturePubKeyInfo")
                .child(x509(&new.signature.cert))
                .child(Element::new(NS_S002, Some("esig"), "SignatureVersion").text("A006")),
        )
        .child(text("PartnerID", sub.partner().as_str()))
        .child(text("UserID", sub.user().as_str()));
    xml::write::document(&doc)
}

/// An `ebicsUnsecuredRequest` (INI, HIA): no nonce, no signature, the order data only
/// compressed.
pub(crate) fn unsecured(sub: &Subscriber, order_type: &str, order_data: &[u8]) -> Result<Vec<u8>, Error> {
    let doc = root("ebicsUnsecuredRequest")
        .child(
            Element::h005("header")
                .attr("authenticate", "true")
                .child(
                    Element::h005("static")
                        .child(text("HostID", sub.host().as_str()))
                        .child(text("PartnerID", sub.partner().as_str()))
                        .child(text("UserID", sub.user().as_str()))
                        .child(super::product())
                        .child(Element::h005("OrderDetails").child(text("AdminOrderType", order_type)))
                        .child(text("SecurityMedium", super::SECURITY_MEDIUM)),
                )
                .child(Element::h005("mutable")),
        )
        .child(
            Element::h005("body")
                .child(Element::h005("DataTransfer").child(text("OrderData", b64(&compress(order_data)?)))),
        );
    Ok(xml::write::document(&doc))
}

/// An `ebicsNoPubKeyDigestsRequest` for HPB, signed with our X002 key.
pub(crate) fn hpb(sub: &Subscriber, keys: &Keys, env: &mut Env<'_>) -> Result<Vec<u8>, Error> {
    let mut st = Element::h005("static");
    for c in static_start(sub, env)? {
        st.push(c);
    }
    st.push(Element::h005("OrderDetails").child(text("AdminOrderType", "HPB")));
    st.push(text("SecurityMedium", super::SECURITY_MEDIUM));
    let mut doc = root("ebicsNoPubKeyDigestsRequest")
        .child(Element::h005("header").attr("authenticate", "true").child(st).child(Element::h005("mutable")))
        .child(Element::h005("AuthSignature"))
        .child(Element::h005("body"));
    auth::sign(&mut doc, &keys.authentication.key)?;
    Ok(xml::write::document(&doc))
}

/// An `ebicsKeyManagementResponse`. It carries no bank signature: before HPB the client
/// has no bank key. Only return codes and the order ID are read from it.
pub(crate) struct KeyMgmtResponse {
    pub order_id: Option<OrderId>,
    pub technical: ReturnCode,
    pub report: String,
    pub business: ReturnCode,
    pub doc: Element,
}

pub(crate) fn decode(bytes: &[u8], limits: &Limits) -> Result<KeyMgmtResponse, Error> {
    let doc = xml::parse(bytes, limits)?;
    if !doc.is(NS_H005, "ebicsKeyManagementResponse") {
        return Err(Error::untrusted(Verification::Unexpected(format!(
            "root element {}",
            crate::error::escape(&doc.name, 40)
        ))));
    }
    if doc.get_attr("Version") != Some("H005") {
        return Err(Error::untrusted(Verification::Unexpected("not an H005 response".into())));
    }
    let mu = doc.one(NS_H005, "header")?.one(NS_H005, "mutable")?;
    let order_id = mu.opt(NS_H005, "OrderID")?.map(super::order_id).transpose()?;
    let technical = super::return_code(mu.one(NS_H005, "ReturnCode")?, Kind::Technical)?;
    let report = mu.opt(NS_H005, "ReportText")?.map(Element::text_content).unwrap_or_default();
    let business = super::return_code(doc.one(NS_H005, "body")?.one(NS_H005, "ReturnCode")?, Kind::Business)?;
    Ok(KeyMgmtResponse { order_id, technical, report, business, doc })
}

impl KeyMgmtResponse {
    pub fn check(&self) -> Result<(), Error> {
        for code in [self.technical, self.business] {
            if !code.is_ok() && !code.is_warning() {
                return Err(Error::new(ErrorKind::Bank { code, report: self.report.clone() })
                    .with_order_id(self.order_id.clone()));
            }
        }
        Ok(())
    }
}

/// INI or HIA response: the order ID.
pub(crate) fn upload_response(bytes: &[u8], limits: &Limits) -> Result<Option<OrderId>, Error> {
    let r = decode(bytes, limits)?;
    r.check()?;
    Ok(r.order_id)
}

fn certificate_in(info: &Element) -> Result<Certificate, Error> {
    let data = info.one(NS_DS, "X509Data")?;
    let mut certs = data.children_named(NS_DS, "X509Certificate");
    let first = certs.next().ok_or_else(|| Error::untrusted(Verification::Missing("X509Certificate")))?;
    Certificate::from_der(unb64(&first.text_content())?)
}

/// HPB response: decrypts the bank's keys with our E002 key. They stay unverified until
/// their hashes are compared with the letter.
pub(crate) fn hpb_response(
    sub: &Subscriber,
    keys: &Keys,
    bytes: &[u8],
    limits: &Limits,
) -> Result<UnverifiedBankKeys, Error> {
    let r = decode(bytes, limits)?;
    if matches!(r.technical.code(), 91002 | 91004) {
        return Err(ErrorKind::AwaitingActivation { code: r.technical }.into());
    }
    r.check()?;
    let dt = r.doc.one(NS_H005, "body")?.one(NS_H005, "DataTransfer")?;
    let tk = super::transaction_key(dt.one(NS_H005, "DataEncryptionInfo")?, &keys.encryption.cert)?;
    let data = dt.one(NS_H005, "OrderData")?.text_content();
    let dek = crate::crypto::Dek::unwrap(&keys.encryption.key, &tk)?;
    let plain = crate::pipeline::decompress(&dek.decrypt(unb64(&data)?)?, limits.max_response_bytes)?;
    parse_hpb_order_data(sub.host(), &plain, limits)
}

pub(crate) fn parse_hpb_order_data(
    host: &HostId,
    plain: &[u8],
    limits: &Limits,
) -> Result<UnverifiedBankKeys, Error> {
    let od = xml::parse(plain, limits)?;
    if !od.is(NS_H005, "HPBResponseOrderData") {
        return Err(Error::untrusted(Verification::Unexpected("HPB order data has the wrong root".into())));
    }
    let a = od.one(NS_H005, "AuthenticationPubKeyInfo")?;
    let e = od.one(NS_H005, "EncryptionPubKeyInfo")?;
    if a.one(NS_H005, "AuthenticationVersion")?.token() != "X002"
        || e.one(NS_H005, "EncryptionVersion")?.token() != "E002"
    {
        return Err(Error::untrusted(Verification::Unexpected(
            "the bank offers key versions other than X002 and E002".into(),
        )));
    }
    let offered_host = od.one(NS_H005, "HostID")?.token();
    if offered_host != host.as_str() {
        return Err(Error::untrusted(Verification::Unexpected(format!(
            "the keys are for host {}",
            crate::error::escape(&offered_host, 40)
        ))));
    }
    Ok(UnverifiedBankKeys {
        host: host.clone(),
        authentication: certificate_in(a)?,
        encryption: certificate_in(e)?,
    })
}
