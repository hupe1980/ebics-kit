//! Identifiers ([S §12.4], `ebics_types_H005.xsd`).

use core::fmt;
use core::str::FromStr;

use crate::error::{Error, InvalidInput};

macro_rules! string_id {
    ($(#[$m:meta])* $name:ident, $what:literal, $rule:literal, $check:expr) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
        pub struct $name(String);

        impl $name {
            /// The rule a value must follow, as the schema states it.
            pub const RULE: &'static str = $rule;

            /// Validates `value`.
            ///
            /// # Errors
            /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) naming the rule.
            pub fn new(value: impl Into<String>) -> Result<Self, Error> {
                let value = value.into();
                let check: fn(&str) -> bool = $check;
                if check(&value) {
                    Ok(Self(value))
                } else {
                    Err(InvalidInput::new($what, &value, $rule).into())
                }
            }

            /// The identifier as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl FromStr for $name {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self, Error> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<Self, Error> {
                Self::new(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;
            fn try_from(s: &str) -> Result<Self, Error> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

fn partner_or_user(s: &str) -> bool {
    (1..=35).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b',' || b == b'=')
}

string_id!(
    /// The bank's EBICS host (`HostIDType`: a token of at most 35 characters).
    ///
    /// The schema sets no pattern. This crate accepts 1 to 35 printable ASCII characters
    /// without whitespace, which covers every host ID seen in practice.
    HostId,
    "host ID",
    "1 to 35 printable ASCII characters without whitespace",
    |s| (1..=35).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
);
string_id!(
    /// The customer (`PartnerIDType`: `[a-zA-Z0-9,=]{1,35}`).
    PartnerId,
    "partner ID",
    "[a-zA-Z0-9,=]{1,35}",
    partner_or_user
);
string_id!(
    /// The subscriber (`UserIDType`: `[a-zA-Z0-9,=]{1,35}`).
    UserId,
    "user ID",
    "[a-zA-Z0-9,=]{1,35}",
    partner_or_user
);
string_id!(
    /// The bank's order identifier (`OrderIDType`: `[A-Z][A-Z0-9]{3}`).
    ///
    /// The bank assigns it and returns it in every upload response, also when it refuses
    /// the order. Use it to find the order in the customer protocol (HAC).
    OrderId,
    "order ID",
    "[A-Z][A-Z0-9]{3}",
    crate::is_order_id
);

macro_rules! hex_id {
    ($(#[$m:meta])* $name:ident, $what:literal) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
        pub struct $name(pub(crate) [u8; 16]);

        impl $name {
            /// The 16 bytes.
            #[must_use]
            pub const fn to_bytes(self) -> [u8; 16] {
                self.0
            }

            /// From 16 bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for b in self.0 {
                    write!(f, "{b:02X}")?;
                }
                Ok(())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl FromStr for $name {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self, Error> {
                parse_hex16(s.trim())
                    .map(Self)
                    .ok_or_else(|| InvalidInput::new($what, s, "32 hexadecimal digits").into())
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<Self, Error> {
                s.parse()
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.to_string()
            }
        }
    };
}

hex_id!(
    /// The bank's transaction identifier (`TransactionIDType`, 16 bytes in hex).
    TransactionId,
    "transaction ID"
);
hex_id!(
    /// A request nonce (`NonceType`, 16 bytes in hex).
    Nonce,
    "nonce"
);

pub(crate) fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (hex_val(pair[0])? << 4) | hex_val(pair[1])?;
    }
    Some(out)
}

pub(crate) fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partner_and_user_follow_the_schema_pattern() {
        assert!(PartnerId::new("PARTNER1").is_ok());
        assert!(UserId::new("a,b=c").is_ok());
        assert!(UserId::new("").is_err());
        assert!(UserId::new("a".repeat(36)).is_err());
        assert!(UserId::new("USER 1").is_err());
        assert!(UserId::new("USÄR").is_err());
        assert!(PartnerId::new("P-1").is_err());
    }

    #[test]
    fn host_ids() {
        assert!(HostId::new("EBIXQUAL").is_ok());
        assert!(HostId::new("PF_EBICS-1").is_ok());
        assert!(HostId::new("A B").is_err());
        assert!(HostId::new("").is_err());
    }

    #[test]
    fn error_names_the_rule() {
        let e = UserId::new("x y").unwrap_err();
        assert!(e.to_string().contains("[a-zA-Z0-9,=]{1,35}"), "{e}");
    }

    #[test]
    fn hex_ids_roundtrip_in_upper_case() {
        let t: TransactionId = "00112233445566778899aabbccddeeff".parse().unwrap();
        assert_eq!(t.to_string(), "00112233445566778899AABBCCDDEEFF");
        assert!("0011".parse::<Nonce>().is_err());
        assert!("zz112233445566778899aabbccddeeff".parse::<Nonce>().is_err());
    }

    /// The patterns above are copied from the schema; this pins them to it when
    /// `EBICS_XSD_DIR` names a directory with the H005 schema (licensed by EBICS SCRL,
    /// so it is not in this repository).
    #[test]
    fn patterns_match_the_schema() {
        let Some(dir) = std::env::var_os("EBICS_XSD_DIR") else { return };
        let xsd = std::fs::read_to_string(std::path::Path::new(&dir).join("types.xsd")).expect("types.xsd");
        for (ty, pattern) in
            [("PartnerIDType", PartnerId::RULE), ("UserIDType", UserId::RULE), ("OrderIDType", OrderId::RULE)]
        {
            let start = xsd.find(&format!("name=\"{ty}\"")).unwrap();
            let window = &xsd[start..start + 2000];
            assert!(window.contains(&format!("<pattern value=\"{pattern}\"/>")), "{ty}");
        }
    }
}
