//! Order data of HTD, HKD, HAA and HPD (`ebics_orders_H005.xsd`).
//!
//! The order data is not signed by the bank; it is read only after the
//! response envelope verified, and with the same XML limits.

use crate::btf::{Btf, Container, MessageName};
use crate::date::Timestamp;
use crate::error::{Error, Verification};
use crate::limits::Limits;
use crate::session::{Account, Permission, Rights};
use crate::xml::{self, Element, NS_H005};

fn root(bytes: &[u8], limits: &Limits, name: &'static str) -> Result<Element, Error> {
    let doc = xml::parse(bytes, limits)?;
    if !doc.is(NS_H005, name) {
        return Err(Error::untrusted(Verification::Unexpected(format!("expected {name}"))));
    }
    Ok(doc)
}

fn opt_token(e: &Element, name: &'static str) -> Result<Option<String>, Error> {
    Ok(e.opt(NS_H005, name)?.map(Element::token))
}

/// A `Service` element as a [`Btf`].
pub(crate) fn service(e: &Element) -> Result<Btf, Error> {
    let bad = |what: &str| {
        Error::untrusted(Verification::Unexpected(format!("the bank's service has an invalid {what}")))
    };
    let msg = e.one(NS_H005, "MsgName")?;
    let mut m = MessageName::new(msg.token()).map_err(|_| bad("MsgName"))?;
    if let Some(v) = msg.get_attr("version") {
        m = m.version(v.trim()).map_err(|_| bad("version"))?;
    }
    if let Some(v) = msg.get_attr("variant") {
        m = m.variant(v.trim()).map_err(|_| bad("variant"))?;
    }
    if let Some(v) = msg.get_attr("format") {
        m = m.format(v.trim()).map_err(|_| bad("format"))?;
    }
    let container = match e.opt(NS_H005, "Container")? {
        Some(c) => Some(
            Container::parse(c.get_attr("containerType").unwrap_or("").trim())
                .ok_or_else(|| bad("Container"))?,
        ),
        None => None,
    };
    let name = e.one(NS_H005, "ServiceName")?.token();
    Btf::from_parts(
        &name,
        opt_token(e, "Scope")?.as_deref(),
        opt_token(e, "ServiceOption")?.as_deref(),
        container,
        m,
    )
    .map_err(|_| bad("part"))
}

fn account(e: &Element) -> Result<Account, Error> {
    let id =
        e.get_attr("ID").ok_or_else(|| Error::untrusted(Verification::Missing("AccountInfo ID")))?.to_owned();
    let international = |x: &Element| matches!(x.get_attr("international"), Some("true" | "1"));
    let iban = e.children_named(NS_H005, "AccountNumber").find(|x| international(x)).map(Element::token);
    let bic = e.children_named(NS_H005, "BankCode").find(|x| international(x)).map(Element::token);
    Ok(Account {
        id,
        iban,
        bic,
        currency: e.get_attr("Currency").unwrap_or("EUR").to_owned(),
        holder: opt_token(e, "AccountHolder")?,
        description: e.get_attr("Description").map(str::to_owned),
    })
}

fn rights(doc: &Element) -> Result<Rights, Error> {
    let partner = doc.one(NS_H005, "PartnerInfo")?;
    let accounts = partner.children_named(NS_H005, "AccountInfo").map(account).collect::<Result<_, _>>()?;
    let mut permissions = Vec::new();
    let mut user_name = None;
    for user in doc.children_named(NS_H005, "UserInfo") {
        if user_name.is_none() {
            user_name = opt_token(user, "Name")?;
        }
        for p in user.children_named(NS_H005, "Permission") {
            permissions.push(Permission {
                order_type: p.one(NS_H005, "AdminOrderType")?.token(),
                btf: p.opt(NS_H005, "Service")?.map(service).transpose()?,
                account: opt_token(p, "AccountID")?,
                authorisation_level: p.get_attr("AuthorisationLevel").map(str::to_owned),
            });
        }
    }
    Ok(Rights { accounts, permissions, user_name })
}

/// HTD: the subscriber's own rights.
pub(crate) fn htd(bytes: &[u8], limits: &Limits) -> Result<Rights, Error> {
    rights(&root(bytes, limits, "HTDResponseOrderData")?)
}

/// HKD: the rights of every subscriber of the partner.
pub(crate) fn hkd(bytes: &[u8], limits: &Limits) -> Result<Rights, Error> {
    rights(&root(bytes, limits, "HKDResponseOrderData")?)
}

/// HAA: the BTFs available for download.
pub(crate) fn haa(bytes: &[u8], limits: &Limits) -> Result<Vec<Btf>, Error> {
    root(bytes, limits, "HAAResponseOrderData")?.children_named(NS_H005, "Service").map(service).collect()
}

/// The bank's parameters (HPD).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct BankParams {
    /// EBICS URLs, each with the time from which it is valid.
    pub urls: Vec<(String, Option<Timestamp>)>,
    /// The institute's name.
    pub institute: String,
    /// The host ID, if given.
    pub host: Option<String>,
    /// Supported protocol versions, for example `H005`.
    pub protocol_versions: Vec<String>,
    /// Supported signature versions, for example `A006`.
    pub signature_versions: Vec<String>,
    /// Whether the bank supports transaction recovery.
    pub recovery: bool,
    /// Whether the bank supports pre-validation.
    pub pre_validation: bool,
    /// Whether the bank supports downloading client data (HKD, HTD).
    pub client_data_download: bool,
    /// Whether the bank supports HAA.
    pub downloadable_order_data: bool,
}

fn supported(e: Option<&Element>) -> bool {
    e.is_some_and(|e| !matches!(e.get_attr("supported").map(str::trim), Some("false" | "0")))
}

/// HPD: the bank's parameters.
pub(crate) fn hpd(bytes: &[u8], limits: &Limits) -> Result<BankParams, Error> {
    let doc = root(bytes, limits, "HPDResponseOrderData")?;
    let access = doc.one(NS_H005, "AccessParams")?;
    let protocol = doc.one(NS_H005, "ProtocolParams")?;
    let version = protocol.one(NS_H005, "Version")?;
    let list = |name: &'static str| -> Result<Vec<String>, Error> {
        Ok(version
            .opt(NS_H005, name)?
            .map(|e| e.token().split(' ').filter(|s| !s.is_empty()).map(str::to_owned).collect())
            .unwrap_or_default())
    };
    Ok(BankParams {
        urls: access
            .children_named(NS_H005, "URL")
            .map(|u| (u.token(), u.get_attr("valid_from").and_then(Timestamp::parse_xml)))
            .collect(),
        institute: access.one(NS_H005, "Institute")?.token(),
        host: opt_token(access, "HostID")?,
        protocol_versions: list("Protocol")?,
        signature_versions: list("Signature")?,
        recovery: supported(protocol.opt(NS_H005, "Recovery")?),
        pre_validation: supported(protocol.opt(NS_H005, "PreValidation")?),
        client_data_download: supported(protocol.opt(NS_H005, "ClientDataDownload")?),
        downloadable_order_data: supported(protocol.opt(NS_H005, "DownloadableOrderData")?),
    })
}
