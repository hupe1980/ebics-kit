//! Business transaction formats (BTF, [S §3.13]) and presets by country.
//!
//! EBICS 3.0 names an order by a service instead of a three-letter order type:
//! `ServiceName / Scope / ServiceOption / Container / MsgName`. The presets in [`de`] and
//! [`ch`] carry the old order type in their documentation, so searching for `C53` finds
//! [`de::CAMT_053`].
//!
//! Banks differ in the details. Compare a preset with what the bank offers
//! ([`Client::haa`](crate::Client::haa)) before relying on it, and build your own with
//! [`Btf::new`] when the bank names something else.

use core::fmt;
use std::borrow::Cow;

use crate::error::{Error, InvalidInput};

/// The container a download or upload is wrapped in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Container {
    /// `SVC`.
    Svc,
    /// `XML`.
    Xml,
    /// `ZIP`: several files in a ZIP archive.
    Zip,
}

impl Container {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Svc => "SVC",
            Self::Xml => "XML",
            Self::Zip => "ZIP",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "SVC" => Some(Self::Svc),
            "XML" => Some(Self::Xml),
            "ZIP" => Some(Self::Zip),
            _ => None,
        }
    }
}

type Str = Cow<'static, str>;

/// A message name with optional version, variant and format (`MsgName`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MessageName {
    name: Str,
    version: Option<Str>,
    variant: Option<Str>,
    format: Option<Str>,
}

impl MessageName {
    /// A message name such as `pain.001` (`[a-z.0-9]{1,10}`).
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the name breaks the rule.
    pub fn new(name: impl Into<String>) -> Result<Self, Error> {
        let name = name.into();
        check(&name, "message name", "[a-z.0-9]{1,10}", 1..=10, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.'
        })?;
        Ok(Self { name: Cow::Owned(name), version: None, variant: None, format: None })
    }

    /// Sets the version (`version`, two or three digits).
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the version breaks the rule.
    pub fn version(mut self, version: impl Into<String>) -> Result<Self, Error> {
        let v = version.into();
        check(&v, "message version", "2 or 3 digits", 2..=3, |b| b.is_ascii_digit())?;
        self.version = Some(Cow::Owned(v));
        Ok(self)
    }

    /// Sets the variant (`variant`, two or three digits).
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the variant breaks the rule.
    pub fn variant(mut self, variant: impl Into<String>) -> Result<Self, Error> {
        let v = variant.into();
        check(&v, "message variant", "2 or 3 digits", 2..=3, |b| b.is_ascii_digit())?;
        self.variant = Some(Cow::Owned(v));
        Ok(self)
    }

    /// Sets the format (`format`, at most four characters).
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the format breaks the rule.
    pub fn format(mut self, format: impl Into<String>) -> Result<Self, Error> {
        let v = format.into();
        check(&v, "message format", "1 to 4 letters or digits", 1..=4, |b| b.is_ascii_alphanumeric())?;
        self.format = Some(Cow::Owned(v));
        Ok(self)
    }

    /// The name, for example `camt.053`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The version, if set.
    #[must_use]
    pub fn get_version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The variant, if set.
    #[must_use]
    pub fn get_variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// The format, if set.
    #[must_use]
    pub fn get_format(&self) -> Option<&str> {
        self.format.as_deref()
    }
}

/// A business transaction format: what an upload or download is.
///
/// ```
/// use ebics_kit::btf::{self, Btf, Container};
///
/// assert_eq!(btf::de::CAMT_053.to_string(), "EOP/DE/-/ZIP/camt.053");
///
/// let own = Btf::new("EOP", "camt.053")?.scope("DE")?.container(Container::Zip);
/// assert_eq!(own, btf::de::CAMT_053);
/// # Ok::<(), ebics_kit::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Btf {
    service: Str,
    scope: Option<Str>,
    option: Option<Str>,
    container: Option<Container>,
    message: MessageName,
}

fn check(
    v: &str,
    what: &'static str,
    rule: &'static str,
    len: core::ops::RangeInclusive<usize>,
    ok: fn(u8) -> bool,
) -> Result<(), Error> {
    if len.contains(&v.len()) && v.bytes().all(ok) {
        Ok(())
    } else {
        Err(InvalidInput::new(what, v, rule).into())
    }
}

fn upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

impl Btf {
    /// A BTF from its service name (three characters `[A-Z0-9]`) and message name.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if a part breaks its rule.
    pub fn new(service: impl Into<String>, message: impl Into<String>) -> Result<Self, Error> {
        Self::with_message(service, MessageName::new(message)?)
    }

    /// A BTF from its service name and a [`MessageName`] with version or variant.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the service name breaks its rule.
    pub fn with_message(service: impl Into<String>, message: MessageName) -> Result<Self, Error> {
        let service = service.into();
        check(&service, "service name", "3 characters [A-Z0-9]", 3..=3, upper_alnum)?;
        Ok(Self { service: Cow::Owned(service), scope: None, option: None, container: None, message })
    }

    /// Sets the scope: a country code such as `DE` or an issuer such as `BIL`.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) unless 2 or 3 characters `[A-Z0-9]`.
    pub fn scope(mut self, scope: impl Into<String>) -> Result<Self, Error> {
        let s = scope.into();
        check(&s, "scope", "2 or 3 characters [A-Z0-9]", 2..=3, upper_alnum)?;
        self.scope = Some(Cow::Owned(s));
        Ok(self)
    }

    /// Sets the service option, for example `COR` or `B2B`.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) unless 3 to 10 characters `[A-Z0-9]`.
    pub fn option(mut self, option: impl Into<String>) -> Result<Self, Error> {
        let s = option.into();
        check(&s, "service option", "3 to 10 characters [A-Z0-9]", 3..=10, upper_alnum)?;
        self.option = Some(Cow::Owned(s));
        Ok(self)
    }

    /// Sets the container.
    #[must_use]
    pub fn container(mut self, container: Container) -> Self {
        self.container = Some(container);
        self
    }

    /// The service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service
    }

    /// The scope, if set.
    #[must_use]
    pub fn get_scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// The service option, if set.
    #[must_use]
    pub fn get_option(&self) -> Option<&str> {
        self.option.as_deref()
    }

    /// The container, if set.
    #[must_use]
    pub fn get_container(&self) -> Option<Container> {
        self.container
    }

    /// The message name.
    #[must_use]
    pub fn message(&self) -> &MessageName {
        &self.message
    }

    /// Whether `other` names the same service, ignoring a version, variant or format that
    /// only one of the two sets. Use it to look a preset up in what the bank offers.
    #[must_use]
    pub fn matches(&self, other: &Btf) -> bool {
        fn loose(a: Option<&str>, b: Option<&str>) -> bool {
            a.is_none() || b.is_none() || a == b
        }
        self.service == other.service
            && self.scope == other.scope
            && self.option == other.option
            && self.container == other.container
            && self.message.name == other.message.name
            && loose(self.message.get_version(), other.message.get_version())
            && loose(self.message.get_variant(), other.message.get_variant())
            && loose(self.message.get_format(), other.message.get_format())
    }

    const fn preset(
        service: &'static str,
        scope: Option<&'static str>,
        option: Option<&'static str>,
        container: Option<Container>,
        message: &'static str,
    ) -> Self {
        Self {
            service: Cow::Borrowed(service),
            scope: match scope {
                Some(s) => Some(Cow::Borrowed(s)),
                None => None,
            },
            option: match option {
                Some(s) => Some(Cow::Borrowed(s)),
                None => None,
            },
            container,
            message: MessageName { name: Cow::Borrowed(message), version: None, variant: None, format: None },
        }
    }

    /// Builds from parts read from a bank document, without the builder's per-part errors.
    pub(crate) fn from_parts(
        service: &str,
        scope: Option<&str>,
        option: Option<&str>,
        container: Option<Container>,
        message: MessageName,
    ) -> Result<Self, Error> {
        let mut btf = Self::with_message(service, message)?;
        if let Some(s) = scope {
            btf = btf.scope(s)?;
        }
        if let Some(o) = option {
            btf = btf.option(o)?;
        }
        btf.container = container;
        Ok(btf)
    }
}

impl fmt::Display for Btf {
    /// `Service/Scope/Option/Container/Message[ version]`, with `-` for a missing part.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dash = |o: &Option<Str>| o.as_deref().unwrap_or("-").to_owned();
        write!(f, "{}/{}/{}/", self.service, dash(&self.scope), dash(&self.option))?;
        if let Some(c) = self.container {
            write!(f, "{}/", c.as_str())?;
        }
        f.write_str(&self.message.name)?;
        if let Some(v) = &self.message.version {
            write!(f, " v{v}")?;
        }
        Ok(())
    }
}

impl core::str::FromStr for Btf {
    type Err = Error;

    /// The inverse of [`Display`](fmt::Display): `Service/Scope/Option[/Container]/Message[ vVersion]`,
    /// `-` for a missing part. Variant and format are not part of the text form.
    ///
    /// ```
    /// use ebics_kit::btf::{self, Btf};
    ///
    /// let btf: Btf = "EOP/DE/-/ZIP/camt.053".parse()?;
    /// assert_eq!(btf, btf::de::CAMT_053);
    /// # Ok::<(), ebics_kit::Error>(())
    /// ```
    fn from_str(s: &str) -> Result<Self, Error> {
        const RULE: &str = "Service/Scope/Option[/Container]/Message, `-` for a missing part";
        let parts: Vec<&str> = s.split('/').collect();
        let (head, container, last) = match parts.as_slice() {
            [a, b, c, msg] => ([*a, *b, *c], None, *msg),
            [a, b, c, k, msg] => {
                let k = Container::parse(k)
                    .ok_or_else(|| InvalidInput::new("container", k, "SVC, XML or ZIP"))?;
                ([*a, *b, *c], Some(k), *msg)
            }
            _ => return Err(InvalidInput::new("BTF", s, RULE).into()),
        };
        let (name, version) = match last.split_once(" v") {
            Some((name, v)) => (name, Some(v)),
            None => (last, None),
        };
        let mut message = MessageName::new(name)?;
        if let Some(v) = version {
            message = message.version(v)?;
        }
        let opt = |p: &str| if p == "-" { None } else { Some(p.to_owned()) };
        Self::from_parts(head[0], opt(head[1]).as_deref(), opt(head[2]).as_deref(), container, message)
    }
}

/// The presets by name, for command lines and configuration files: `sct`, `sct-inst`,
/// `sdd-core`, `sdd-b2b`, `camt.052`, `camt.053`, `camt.054`, `pain.002-sct`,
/// `pain.002-sdd`, `pain.002-sct-inst`, and `ch:sct`, `ch:camt.052`, `ch:camt.053`,
/// `ch:camt.054`.
pub const PRESETS: &[(&str, Btf)] = &[
    ("sct", de::SCT),
    ("sct-inst", de::SCT_INST),
    ("sdd-core", de::SDD_CORE),
    ("sdd-b2b", de::SDD_B2B),
    ("camt.052", de::CAMT_052),
    ("camt.053", de::CAMT_053),
    ("camt.054", de::CAMT_054),
    ("pain.002-sct", de::PAIN_002_SCT),
    ("pain.002-sdd", de::PAIN_002_SDD),
    ("pain.002-sct-inst", de::PAIN_002_SCT_INST),
    ("ch:sct", ch::SCT),
    ("ch:camt.052", ch::CAMT_052),
    ("ch:camt.053", ch::CAMT_053),
    ("ch:camt.054", ch::CAMT_054),
];

/// A preset by its name in [`PRESETS`], case ignored. Also takes `pain.001` (`sct`),
/// `pain.008` (`sdd-core`) and the EBICS 2.5 order types the presets replace (`C53`,
/// `CCT`, `XE2`, `Z53`, …).
///
/// ```
/// use ebics_kit::btf;
///
/// assert_eq!(btf::preset("camt.053"), Some(btf::de::CAMT_053));
/// assert_eq!(btf::preset("C53"), Some(btf::de::CAMT_053));
/// assert_eq!(btf::preset("ch:camt.053"), Some(btf::ch::CAMT_053));
/// assert_eq!(btf::preset("camt.099"), None);
/// ```
#[must_use]
pub fn preset(name: &str) -> Option<Btf> {
    let name = name.to_ascii_lowercase();
    let canonical = match name.as_str() {
        "pain.001" | "cct" => "sct",
        "cip" => "sct-inst",
        "pain.008" | "cdd" => "sdd-core",
        "cdb" => "sdd-b2b",
        "c52" => "camt.052",
        "c53" => "camt.053",
        "c54" => "camt.054",
        "crz" => "pain.002-sct",
        "cdz" => "pain.002-sdd",
        "ciz" => "pain.002-sct-inst",
        "xe2" | "ch:pain.001" => "ch:sct",
        "z52" => "ch:camt.052",
        "z53" => "ch:camt.053",
        "z54" => "ch:camt.054",
        other => other,
    };
    PRESETS.iter().find(|(n, _)| *n == canonical).map(|(_, b)| b.clone())
}

/// German presets (DK, Anlage 3). Check them against [`Client::haa`](crate::Client::haa).
pub mod de {
    use super::{Btf, Container};

    /// SEPA credit transfer, pain.001 (old order type `CCT`).
    pub const SCT: Btf = Btf::preset("SCT", None, None, None, "pain.001");
    /// SEPA instant credit transfer, pain.001 (old order type `CIP`).
    pub const SCT_INST: Btf = Btf::preset("SCI", None, None, None, "pain.001");
    /// SEPA core direct debit, pain.008 (old order type `CDD`).
    pub const SDD_CORE: Btf = Btf::preset("SDD", None, Some("COR"), None, "pain.008");
    /// SEPA B2B direct debit, pain.008 (old order type `CDB`).
    pub const SDD_B2B: Btf = Btf::preset("SDD", None, Some("B2B"), None, "pain.008");
    /// Intraday account report, camt.052 (old order type `C52`).
    pub const CAMT_052: Btf = Btf::preset("STM", Some("DE"), None, Some(Container::Zip), "camt.052");
    /// End-of-day statement, camt.053 (old order type `C53`).
    pub const CAMT_053: Btf = Btf::preset("EOP", Some("DE"), None, Some(Container::Zip), "camt.053");
    /// Debit and credit notifications, camt.054 (old order type `C54`).
    pub const CAMT_054: Btf = Btf::preset("STM", Some("DE"), None, Some(Container::Zip), "camt.054");
    /// Payment status report for credit transfers, pain.002 (old order type `CRZ`).
    pub const PAIN_002_SCT: Btf =
        Btf::preset("REP", Some("DE"), Some("SCT"), Some(Container::Zip), "pain.002");
    /// Payment status report for direct debits, pain.002 (old order type `CDZ`).
    pub const PAIN_002_SDD: Btf =
        Btf::preset("REP", Some("DE"), Some("SDD"), Some(Container::Zip), "pain.002");
    /// Payment status report for instant credit transfers, pain.002 (old order type `CIZ`).
    pub const PAIN_002_SCT_INST: Btf =
        Btf::preset("REP", Some("DE"), Some("SCI"), Some(Container::Zip), "pain.002");
}

/// Swiss presets (Swiss Payment Standards). Check them against
/// [`Client::haa`](crate::Client::haa).
pub mod ch {
    use super::{Btf, Container};

    /// Credit transfer, pain.001 (old order type `XE2`).
    pub const SCT: Btf = Btf::preset("MCT", Some("CH"), None, None, "pain.001");
    /// Intraday account report, camt.052 (old order type `Z52`).
    pub const CAMT_052: Btf = Btf::preset("STM", Some("CH"), None, Some(Container::Zip), "camt.052");
    /// End-of-day statement, camt.053 (old order type `Z53`).
    pub const CAMT_053: Btf = Btf::preset("EOP", Some("CH"), None, Some(Container::Zip), "camt.053");
    /// Debit and credit notifications, camt.054 (old order type `Z54`).
    pub const CAMT_054: Btf = Btf::preset("REP", Some("CH"), None, Some(Container::Zip), "camt.054");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_form_round_trips() {
        for (_, p) in PRESETS {
            assert_eq!(p.to_string().parse::<Btf>().unwrap(), *p, "{p}");
        }
        let versioned: Btf = "EOP/DE/-/ZIP/camt.053 v08".parse().unwrap();
        assert_eq!(versioned.message().get_version(), Some("08"));
        assert_eq!(versioned.to_string(), "EOP/DE/-/ZIP/camt.053 v08");
        for bad in [
            "",
            "EOP",
            "EOP/DE/ZIP/camt.053/x/y",
            "EOP/DE/-/TAR/camt.053",
            "eop/DE/-/camt.053",
            "EOP/DE/-/camt.053 v8",
        ] {
            assert!(bad.parse::<Btf>().is_err(), "{bad}");
        }
    }

    #[test]
    fn presets_by_name_and_old_order_type() {
        for (name, p) in PRESETS {
            assert_eq!(preset(name).as_ref(), Some(p));
            assert_eq!(preset(&name.to_ascii_uppercase()).as_ref(), Some(p));
        }
        assert_eq!(preset("pain.001"), Some(de::SCT));
        assert_eq!(preset("CDD"), Some(de::SDD_CORE));
        assert_eq!(preset("XE2"), Some(ch::SCT));
        assert_eq!(preset("Z54"), Some(ch::CAMT_054));
        assert_eq!(preset("C99"), None);
    }

    #[test]
    fn presets_follow_the_rules() {
        for p in [
            de::SCT,
            de::SCT_INST,
            de::SDD_CORE,
            de::SDD_B2B,
            de::CAMT_052,
            de::CAMT_053,
            de::CAMT_054,
            de::PAIN_002_SCT,
            de::PAIN_002_SDD,
            de::PAIN_002_SCT_INST,
            ch::SCT,
            ch::CAMT_052,
            ch::CAMT_053,
            ch::CAMT_054,
        ] {
            let rebuilt = Btf::from_parts(
                p.service_name(),
                p.get_scope(),
                p.get_option(),
                p.get_container(),
                MessageName::new(p.message().name()).unwrap(),
            )
            .unwrap();
            assert_eq!(rebuilt, p);
        }
    }

    #[test]
    fn rejects_bad_parts() {
        assert!(Btf::new("sct", "pain.001").is_err());
        assert!(Btf::new("SCTX", "pain.001").is_err());
        assert!(Btf::new("SCT", "PAIN.001").is_err());
        assert!(Btf::new("SCT", "pain.001.001.09").is_err());
        assert!(Btf::new("SCT", "pain.001").unwrap().scope("D").is_err());
        assert!(MessageName::new("pain.001").unwrap().version("9").is_err());
    }

    #[test]
    fn matches_ignores_one_sided_version() {
        let offered = Btf::with_message("EOP", MessageName::new("camt.053").unwrap().version("08").unwrap())
            .unwrap()
            .scope("DE")
            .unwrap()
            .container(Container::Zip);
        assert!(de::CAMT_053.matches(&offered));
        assert_ne!(de::CAMT_053, offered);
        assert!(!de::CAMT_054.matches(&offered));
    }
}
