//! Who talks to which bank, with which keys.

use core::fmt;
use std::sync::Arc;

use crate::btf::Btf;
use crate::error::{Error, InvalidInput};
use crate::ids::{HostId, PartnerId, UserId};
use crate::keys::{BankKeys, Keys};
use crate::limits::Limits;

/// A subscriber at a bank: the EBICS URL and the three identifiers from the bank's access
/// letter.
///
/// ```
/// use ebics_kit::Subscriber;
///
/// let s = Subscriber::new("https://ebics.bank.example/ebicsweb", "BANKHOST", "PARTNER1", "USER1")?;
/// assert_eq!(s.host().as_str(), "BANKHOST");
/// assert!(Subscriber::new("http://ebics.bank.example", "BANKHOST", "PARTNER1", "USER1").is_err());
/// # Ok::<(), ebics_kit::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Subscriber {
    url: String,
    host: HostId,
    partner: PartnerId,
    user: UserId,
}

/// Checks that `url` is an absolute `https` URL.
fn check_url(url: &str) -> Result<(), Error> {
    let rest = url.get(..8).filter(|p| p.eq_ignore_ascii_case("https://")).map(|_| &url[8..]);
    let ok = rest.is_some_and(|r| {
        let host = r.split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty() && !host.contains('@')
    }) && url.chars().all(|c| c.is_ascii_graphic());
    if ok {
        Ok(())
    } else {
        Err(InvalidInput::new("bank URL", url, "an https:// URL without credentials or spaces").into())
    }
}

impl Subscriber {
    /// Validates every part. The URL must use `https`.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) naming the part and its rule.
    pub fn new(url: &str, host: &str, partner: &str, user: &str) -> Result<Self, Error> {
        check_url(url)?;
        Ok(Self {
            url: url.to_owned(),
            host: HostId::new(host)?,
            partner: PartnerId::new(partner)?,
            user: UserId::new(user)?,
        })
    }

    /// The bank's EBICS URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The host ID.
    #[must_use]
    pub fn host(&self) -> &HostId {
        &self.host
    }

    /// The partner ID.
    #[must_use]
    pub fn partner(&self) -> &PartnerId {
        &self.partner
    }

    /// The user ID.
    #[must_use]
    pub fn user(&self) -> &UserId {
        &self.user
    }
}

impl fmt::Display for Subscriber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{} at {}", self.host, self.partner, self.user, self.url)
    }
}

/// An account from HTD or HKD.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Account {
    /// The bank's ID for the account, used in permissions.
    pub id: String,
    /// The IBAN (an `AccountNumber` marked international), if given.
    pub iban: Option<String>,
    /// The BIC (a `BankCode` marked international), if given.
    pub bic: Option<String>,
    /// The currency, `EUR` by default.
    pub currency: String,
    /// The holder, if given.
    pub holder: Option<String>,
    /// The bank's description, if given.
    pub description: Option<String>,
}

/// One permission from HTD or HKD: an order type, optionally restricted to a BTF and an
/// account.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Permission {
    /// `BTU`, `BTD`, `HAC` and so on.
    pub order_type: String,
    /// The BTF, for BTU and BTD.
    pub btf: Option<Btf>,
    /// The account ID, if the permission is restricted to one.
    pub account: Option<String>,
    /// The signature class (`E`, `A`, `B` or `T`), if given.
    pub authorisation_level: Option<String>,
}

/// What the bank allows this subscriber (HTD).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Rights {
    /// The partner's accounts.
    pub accounts: Vec<Account>,
    /// The subscriber's permissions.
    pub permissions: Vec<Permission>,
    /// The subscriber's name, if the bank gives it.
    pub user_name: Option<String>,
}

impl Rights {
    /// Whether the subscriber may run `order_type` (`BTU` or `BTD`) with `btf`.
    #[must_use]
    pub fn permits(&self, order_type: &str, btf: &Btf) -> bool {
        self.permissions
            .iter()
            .any(|p| p.order_type == order_type && p.btf.as_ref().is_none_or(|b| b.matches(btf)))
    }
}

/// Everything a request needs: the subscriber, its keys, the accepted bank keys and the
/// limits. Built by [`Keyring::session`](crate::Keyring::session) or [`Session::new`].
#[derive(Clone)]
pub struct Session {
    pub(crate) subscriber: Subscriber,
    pub(crate) keys: Arc<Keys>,
    pub(crate) bank: BankKeys,
    pub(crate) limits: Limits,
    pub(crate) rights: Option<Rights>,
}

impl Session {
    /// A session from its parts.
    #[must_use]
    pub fn new(subscriber: Subscriber, keys: Arc<Keys>, bank: BankKeys) -> Self {
        Self { subscriber, keys, bank, limits: Limits::default(), rights: None }
    }

    /// Replaces the limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the rights against which uploads and downloads are checked before sending
    /// ([`ErrorKind::NotOffered`](crate::ErrorKind::NotOffered)).
    #[must_use]
    pub fn with_rights(mut self, rights: Rights) -> Self {
        self.rights = Some(rights);
        self
    }

    /// The subscriber.
    #[must_use]
    pub fn subscriber(&self) -> &Subscriber {
        &self.subscriber
    }

    /// The bank's URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.subscriber.url
    }

    /// The limits.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The rights, once known.
    #[must_use]
    pub fn rights(&self) -> Option<&Rights> {
        self.rights.as_ref()
    }

    /// The subscriber's keys.
    #[must_use]
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// The accepted bank keys.
    #[must_use]
    pub fn bank_keys(&self) -> &BankKeys {
        &self.bank
    }

    pub(crate) fn check_offered(&self, order_type: &str, btf: &Btf) -> Result<(), Error> {
        match &self.rights {
            Some(r) if !r.permits(order_type, btf) => Err(crate::ErrorKind::NotOffered(btf.clone()).into()),
            _ => Ok(()),
        }
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("subscriber", &self.subscriber)
            .field("keys", &self.keys)
            .field("bank", &self.bank)
            .field("limits", &self.limits)
            .field("rights", &self.rights.as_ref().map(|r| r.permissions.len()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_must_be_https() {
        assert!(check_url("https://bank.example/ebics").is_ok());
        assert!(check_url("HTTPS://bank.example").is_ok());
        for bad in [
            "http://bank.example",
            "https://",
            "https:///x",
            "https://user:pw@bank.example",
            "https://bank.example/a b",
            "ftp://x",
            "",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
