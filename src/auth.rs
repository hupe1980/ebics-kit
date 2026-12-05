//! `AuthSignature`: X002 over every element with `authenticate="true"` ([S §11.1]).
//!
//! Verification is strict: exactly the template of [S Diagram 35], one reference, one
//! transform. A decoder reads a field only from an element that is itself in the signed
//! set ([`signed`]), so a wrapped or moved element is never used.

use crate::crypto::{self, PublicKey, SigningKey};
use crate::error::{Error, Verification};
use crate::pipeline::{b64, unb64};
use crate::xml::{Element, NS_DS, NS_H005, Node, c14n};

pub(crate) const ALG_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub(crate) const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub(crate) const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub(crate) const REFERENCE_URI: &str = "#xpointer(//*[@authenticate='true'])";

fn digest_of_signed_set(doc: &Element) -> Result<[u8; 32], Error> {
    check_not_nested(doc, false)?;
    let (bytes, n) = c14n::selected(doc, &Element::is_authenticated);
    if n == 0 {
        return Err(Error::untrusted(Verification::Missing("signed elements")));
    }
    Ok(crypto::sha256(&bytes))
}

fn check_not_nested(e: &Element, inside: bool) -> Result<(), Error> {
    let here = e.is_authenticated();
    if here && inside {
        return Err(Error::untrusted(Verification::Unexpected("a signed element inside another".into())));
    }
    for c in e.elements() {
        check_not_nested(c, inside || here)?;
    }
    Ok(())
}

fn auth_signature_mut(doc: &mut Element) -> Result<&mut Element, Error> {
    doc.elements_mut()
        .find(|e| e.is(NS_H005, "AuthSignature"))
        .ok_or_else(|| Error::crypto("the request has no AuthSignature element"))
}

/// Signs `doc` in place. `doc` must contain an empty `AuthSignature` child.
pub(crate) fn sign(doc: &mut Element, key: &SigningKey) -> Result<(), Error> {
    let digest =
        digest_of_signed_set(doc).map_err(|_| Error::crypto("the request has no signed elements"))?;
    let signed_info = Element::ds("SignedInfo")
        .child(Element::ds("CanonicalizationMethod").attr("Algorithm", ALG_C14N))
        .child(Element::ds("SignatureMethod").attr("Algorithm", ALG_RSA_SHA256))
        .child(
            Element::ds("Reference")
                .attr("URI", REFERENCE_URI)
                .child(Element::ds("Transforms").child(Element::ds("Transform").attr("Algorithm", ALG_C14N)))
                .child(Element::ds("DigestMethod").attr("Algorithm", ALG_SHA256))
                .child(Element::ds("DigestValue").text(b64(&digest))),
        );
    auth_signature_mut(doc)?.push(signed_info);
    let canonical = {
        let auth = doc.one(NS_H005, "AuthSignature").map_err(|_| Error::crypto("AuthSignature"))?;
        let si = auth.one(NS_DS, "SignedInfo").map_err(|_| Error::crypto("SignedInfo"))?;
        c14n::selected(doc, &|e| std::ptr::eq(e, si)).0
    };
    let value = key.sign_x002(&canonical)?;
    auth_signature_mut(doc)?.push(Element::ds("SignatureValue").text(b64(&value)));
    Ok(())
}

/// Child elements, refusing non-whitespace text between them.
fn only_elements<'a>(e: &'a Element, what: &'static str) -> Result<Vec<&'a Element>, Error> {
    let mut out = Vec::new();
    for n in &e.children {
        match n {
            Node::Element(c) => out.push(c),
            Node::Text(t) if t.trim().is_empty() => {}
            Node::Text(_) => return Err(Error::untrusted(Verification::SignedInfo(what))),
        }
    }
    Ok(out)
}

fn expect(e: &Element, name: &'static str, algorithm: Option<&str>) -> Result<(), Error> {
    if !e.is(NS_DS, name) {
        return Err(Error::untrusted(Verification::SignedInfo(name)));
    }
    if let Some(alg) = algorithm
        && (e.get_attr("Algorithm") != Some(alg) || !only_elements(e, name)?.is_empty())
    {
        return Err(Error::untrusted(Verification::SignedInfo(name)));
    }
    Ok(())
}

/// Verifies the response's `AuthSignature` with the accepted bank key.
pub(crate) fn verify(doc: &Element, bank: &PublicKey) -> Result<(), Error> {
    let auth =
        doc.opt(NS_H005, "AuthSignature")?.ok_or_else(|| Error::untrusted(Verification::MissingSignature))?;
    let parts = only_elements(auth, "AuthSignature")?;
    let [si, sv] = parts.as_slice() else {
        return Err(Error::untrusted(Verification::SignedInfo("AuthSignature")));
    };
    expect(si, "SignedInfo", None)?;
    expect(sv, "SignatureValue", None)?;
    let si_parts = only_elements(si, "SignedInfo")?;
    let [cm, sm, reference] = si_parts.as_slice() else {
        return Err(Error::untrusted(Verification::SignedInfo("SignedInfo")));
    };
    expect(cm, "CanonicalizationMethod", Some(ALG_C14N))?;
    expect(sm, "SignatureMethod", Some(ALG_RSA_SHA256))?;
    expect(reference, "Reference", None)?;
    if reference.get_attr("URI") != Some(REFERENCE_URI) || reference.attrs.len() != 1 {
        return Err(Error::untrusted(Verification::SignedInfo("Reference URI")));
    }
    let ref_parts = only_elements(reference, "Reference")?;
    let [transforms, dm, dv] = ref_parts.as_slice() else {
        return Err(Error::untrusted(Verification::SignedInfo("Reference")));
    };
    expect(transforms, "Transforms", None)?;
    let tr = only_elements(transforms, "Transforms")?;
    let [t] = tr.as_slice() else {
        return Err(Error::untrusted(Verification::SignedInfo("Transforms")));
    };
    expect(t, "Transform", Some(ALG_C14N))?;
    expect(dm, "DigestMethod", Some(ALG_SHA256))?;
    expect(dv, "DigestValue", None)?;

    // The signed set may not include the signature itself.
    if contains_authenticated(auth) {
        return Err(Error::untrusted(Verification::Unexpected(
            "a signed element inside AuthSignature".into(),
        )));
    }
    let claimed = unb64(&dv.text_content())?;
    let actual = digest_of_signed_set(doc)?;
    if claimed.as_slice() != actual.as_slice() {
        return Err(Error::untrusted(Verification::Digest));
    }
    let canonical = c14n::selected(doc, &|e| std::ptr::eq(e, *si)).0;
    let value = unb64(&sv.text_content())?;
    bank.verify_x002(&canonical, &value)
}

fn contains_authenticated(e: &Element) -> bool {
    e.is_authenticated() || e.elements().any(contains_authenticated)
}

/// `e` if it is in the signed set itself, otherwise [`Verification::Unsigned`].
pub(crate) fn signed<'a>(e: &'a Element, what: &'static str) -> Result<&'a Element, Error> {
    if e.is_authenticated() { Ok(e) } else { Err(Error::untrusted(Verification::Unsigned(what))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;
    use crate::crypto::tests::shared_signing;
    use crate::xml::{parse, write};

    fn doc() -> Element {
        Element::h005("ebicsResponse")
            .declare("", NS_H005)
            .declare("ds", NS_DS)
            .attr("Version", "H005")
            .child(
                Element::h005("header").attr("authenticate", "true").child(Element::h005("static").text("s")),
            )
            .child(Element::h005("AuthSignature"))
            .child(
                Element::h005("body")
                    .child(Element::h005("ReturnCode").attr("authenticate", "true").text("000000")),
            )
    }

    fn keys() -> (SigningKey, PublicKey) {
        let k = SigningKey::from_pkcs8(shared_signing()).unwrap();
        let pk = PublicKey::from_spki(k.public_key_der()).unwrap();
        (k, pk)
    }

    fn signed_bytes() -> (Vec<u8>, PublicKey) {
        let (k, pk) = keys();
        let mut d = doc();
        sign(&mut d, &k).unwrap();
        (write::document(&d), pk)
    }

    #[test]
    fn signed_document_verifies_after_serialisation() {
        let (bytes, pk) = signed_bytes();
        let back = parse(&bytes, &Limits::default()).unwrap();
        verify(&back, &pk).unwrap();
    }

    fn tampered(f: impl Fn(String) -> String) -> Result<(), Error> {
        let (bytes, pk) = signed_bytes();
        let s = f(String::from_utf8(bytes).unwrap());
        let back = parse(s.as_bytes(), &Limits::default())?;
        verify(&back, &pk)
    }

    #[test]
    fn refuses_changes() {
        assert!(tampered(|s| s.replace(">000000<", ">091002<")).is_err(), "signed value");
        assert!(tampered(|s| s.replace("rsa-sha256", "rsa-sha1")).is_err(), "algorithm");
        assert!(tampered(|s| s.replace("authenticate='true'", "authenticate='1'")).is_err(), "reference");
        assert!(
            tampered(|s| s.replace("<ds:SignatureValue>", "<ds:SignatureValue>AAAA")).is_err(),
            "signature"
        );
        // Removing the attribute drops the element from the signed set: digest mismatch.
        assert!(tampered(|s| s.replacen(" authenticate=\"true\"", "", 1)).is_err(), "unsigned header");
        assert!(
            tampered(|s| s.replace("<ds:SignedInfo>", "<ds:SignedInfo><ds:Extra/>")).is_err(),
            "template"
        );
        // SR-002: an element inserted into the signed header.
        assert!(
            tampered(|s| s.replacen("<static>", "<static><Extra/>", 1)).is_err(),
            "element inserted into the signed header"
        );
        // SR-002: the SignatureValue one byte short.
        assert!(
            tampered(|s| {
                let (start, end) = (
                    s.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len(),
                    s.find("</ds:SignatureValue>").unwrap(),
                );
                let mut sig = crate::pipeline::unb64(&s[start..end]).unwrap();
                sig.pop();
                format!("{}{}{}", &s[..start], crate::pipeline::b64(&sig), &s[end..])
            })
            .is_err(),
            "SignatureValue truncated by one byte"
        );
    }

    #[test]
    fn wrapped_header_is_not_signed() {
        // An attacker moves the signed header into a second element and puts an unsigned
        // one where the decoder looks: the signature still verifies, the field access
        // through `signed` refuses.
        let (bytes, pk) = signed_bytes();
        let s = String::from_utf8(bytes).unwrap();
        let s = s.replacen(
            "<header authenticate=\"true\">",
            "<header><static>evil</static></header><wrap><header authenticate=\"true\">",
            1,
        );
        let s = s.replacen("</header>", "</header></wrap>", 2).replacen("</header></wrap>", "</header>", 1);
        let back = parse(s.as_bytes(), &Limits::default()).unwrap();
        if verify(&back, &pk).is_ok() {
            let header = back.opt(NS_H005, "header").unwrap().unwrap();
            assert!(signed(header, "header").is_err());
        }
    }

    #[test]
    fn missing_signature() {
        let bytes = write::document(&doc());
        let back = parse(&bytes, &Limits::default()).unwrap();
        let (_, pk) = keys();
        let e = verify(&back, &pk).unwrap_err();
        assert!(matches!(e.kind(), crate::ErrorKind::Untrusted(_)));
    }
}
