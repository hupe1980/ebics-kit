//! HEV: which EBICS versions the bank supports ([S §4.3], `ebics_hev.xsd`). Unsigned.

use crate::error::{Error, ErrorKind, Phase, Verification};
use crate::ids::HostId;
use crate::limits::Limits;
use crate::return_code::{Kind, ReturnCode};
use crate::xml::{self, Element, NS_H000};

/// A protocol version the bank supports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Version {
    /// The protocol, for example `H005`.
    pub protocol: String,
    /// The specification version, for example `03.00`.
    pub version: String,
}

/// The HEV request.
#[must_use]
pub fn request(host: &HostId) -> Vec<u8> {
    let doc = Element::new(NS_H000, None, "ebicsHEVRequest")
        .declare("", NS_H000)
        .child(Element::new(NS_H000, None, "HostID").text(host.as_str()));
    xml::write::document(&doc)
}

/// Reads the HEV answer.
///
/// # Errors
/// The bank's refusal or a malformed response.
pub fn parse(response: &[u8], limits: &Limits) -> Result<Vec<Version>, Error> {
    let ctx = |e: Error| e.with_operation("HEV").with_phase(Phase::Hev);
    let doc = xml::parse(response, limits).map_err(ctx)?;
    if !doc.is(NS_H000, "ebicsHEVResponse") {
        return Err(ctx(Error::untrusted(Verification::Unexpected("not an HEV response".into()))));
    }
    let sys = doc.one(NS_H000, "SystemReturnCode").map_err(ctx)?;
    let code = ReturnCode::parse(&sys.one(NS_H000, "ReturnCode").map_err(ctx)?.token(), Kind::Technical)
        .ok_or_else(|| ctx(Error::untrusted(Verification::Unexpected("bad return code".into()))))?;
    if !code.is_ok() {
        let report =
            sys.opt(NS_H000, "ReportText").map_err(ctx)?.map(Element::text_content).unwrap_or_default();
        return Err(ctx(ErrorKind::Bank { code, report }.into()));
    }
    Ok(doc
        .children_named(NS_H000, "VersionNumber")
        .map(|v| Version {
            protocol: v.get_attr("ProtocolVersion").unwrap_or("").trim().to_owned(),
            version: v.token(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        let doc = br#"<?xml version="1.0"?><ebicsHEVResponse xmlns="http://www.ebics.org/H000"><SystemReturnCode><ReturnCode>000000</ReturnCode><ReportText>[EBICS_OK]</ReportText></SystemReturnCode><VersionNumber ProtocolVersion="H004">02.50</VersionNumber><VersionNumber ProtocolVersion="H005">03.00</VersionNumber></ebicsHEVResponse>"#;
        let v = parse(doc, &Limits::default()).unwrap();
        assert_eq!(v[1], Version { protocol: "H005".into(), version: "03.00".into() });
        let req = String::from_utf8(request(&HostId::new("EBIXQUAL").unwrap())).unwrap();
        assert!(req.contains("<HostID>EBIXQUAL</HostID>"));
    }
}
