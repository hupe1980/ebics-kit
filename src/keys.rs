//! The subscriber's keys, certificates and the bank's keys ([S §11]).

use core::fmt;
use core::str::FromStr;

use zeroize::Zeroizing;

use crate::crypto::{DecryptionKey, PublicKey, SigningKey};
use crate::date::Timestamp;
use crate::error::{Error, ErrorKind, InvalidInput, Verification};
use crate::ids::{HostId, PartnerId, UserId};

/// An X.509 certificate in DER.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
}

impl Certificate {
    /// Reads a DER certificate and checks that it holds an RSA key of at least 2048 bits.
    ///
    /// # Errors
    /// [`ErrorKind::Untrusted`] with [`Verification::Certificate`] if it cannot be read.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let cert = Self { der: der.into() };
        cert.public_key()?;
        Ok(cert)
    }

    /// The DER bytes.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// SHA-256 of the DER: the hash on the letter and in `BankPubKeyDigests`.
    #[must_use]
    pub fn hash(&self) -> CertHash {
        CertHash(crate::crypto::sha256(&self.der))
    }

    pub(crate) fn public_key(&self) -> Result<PublicKey, Error> {
        let spki = spki_of(&self.der).ok_or_else(|| {
            Error::untrusted(Verification::Certificate("not a DER X.509 certificate".into()))
        })?;
        PublicKey::from_spki(spki)
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate({})", self.hash())
    }
}

/// One DER TLV: (tag, content, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The SubjectPublicKeyInfo (with its header) of a certificate.
fn spki_of(der: &[u8]) -> Option<&[u8]> {
    const SEQ: u8 = 0x30;
    let (tag, cert, rest) = tlv(der)?;
    if tag != SEQ || !rest.is_empty() {
        return None;
    }
    let (tag, mut tbs, _) = tlv(cert)?;
    if tag != SEQ {
        return None;
    }
    // [0] version (optional), serialNumber, signature, issuer, validity, subject, spki
    let (tag, _, after) = tlv(tbs)?;
    if tag == 0xa0 {
        tbs = after;
    }
    for _ in 0..5 {
        tbs = tlv(tbs)?.2;
    }
    let (tag, content, rest) = tlv(tbs)?;
    if tag != SEQ {
        return None;
    }
    let header = tbs.len() - rest.len() - content.len();
    Some(&tbs[..header + content.len()])
}

/// A certificate hash: SHA-256 of the DER, shown as 64 uppercase hex digits.
///
/// ```
/// use ebics_kit::CertHash;
///
/// let h: CertHash = "a1b2c3d4 e5f60718 293a4b5c 6d7e8f90\n0a1b2c3d 4e5f6071 8293a4b5 c6d7e8f9".parse()?;
/// assert_eq!(h.to_string(), "A1B2C3D4E5F60718293A4B5C6D7E8F900A1B2C3D4E5F60718293A4B5C6D7E8F9");
/// # Ok::<(), ebics_kit::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertHash(pub(crate) [u8; 32]);

impl CertHash {
    /// The 32 bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Eight groups of eight hex digits on two lines, as on bank letters.
    #[must_use]
    pub fn letter_lines(&self) -> [String; 2] {
        let hex = self.to_string();
        let group = |i: usize| &hex[i * 8..i * 8 + 8];
        [(0..4).map(group).collect::<Vec<_>>().join(" "), (4..8).map(group).collect::<Vec<_>>().join(" ")]
    }
}

impl fmt::Display for CertHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for CertHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertHash({self})")
    }
}

impl FromStr for CertHash {
    type Err = Error;
    /// 64 hex digits; spaces, colons and line breaks are ignored.
    fn from_str(s: &str) -> Result<Self, Error> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b':').collect();
        let bad = || Error::from(InvalidInput::new("certificate hash", s, "64 hexadecimal digits"));
        if digits.len() != 64 {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (i, pair) in digits.as_chunks::<2>().0.iter().enumerate() {
            let hi = crate::ids::hex_val(pair[0]).ok_or_else(bad)?;
            let lo = crate::ids::hex_val(pair[1]).ok_or_else(bad)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

/// A private key with its self-signed certificate.
pub(crate) struct Pair<K> {
    pub key: K,
    pub cert: Certificate,
}

/// The subscriber's three keys: signature (A006), authentication (X002) and encryption
/// (E002), each RSA 3072 with a self-signed certificate.
///
/// `Debug` shows only the certificate hashes.
pub struct Keys {
    pub(crate) signature: Pair<SigningKey>,
    pub(crate) authentication: Pair<SigningKey>,
    pub(crate) encryption: Pair<DecryptionKey>,
}

/// The three private keys in PKCS#8 DER, wiped from memory when dropped.
#[derive(Clone)]
pub struct KeysPkcs8 {
    /// A006.
    pub signature: Zeroizing<Vec<u8>>,
    /// X002.
    pub authentication: Zeroizing<Vec<u8>>,
    /// E002.
    pub encryption: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeysPkcs8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeysPkcs8 { .. }")
    }
}

#[derive(Clone, Copy)]
enum Usage {
    Signature,
    Authentication,
    Encryption,
}

fn certify(
    pkcs8: &[u8],
    usage: Usage,
    host: &HostId,
    partner: &PartnerId,
    user: &UserId,
    now: Timestamp,
    serial: [u8; 16],
) -> Result<Certificate, Error> {
    use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyUsagePurpose};

    let fail = |_| Error::crypto("certificate generation failed");
    let kp = rcgen::KeyPair::try_from(pkcs8).map_err(fail)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, user.as_str());
    dn.push(DnType::OrganizationalUnitName, partner.as_str());
    dn.push(DnType::OrganizationName, host.as_str());
    params.distinguished_name = dn;
    let today = now.date().ok_or_else(|| Error::crypto("the clock is outside the years 1 to 9999"))?;
    params.not_before = rcgen::date_time_ymd(i32::from(today.year()), today.month(), today.day());
    // Research R-12: unlimited validity, like the Swiss MPG and epics. A certificate that
    // expires before key changes exist would strand the subscriber.
    params.not_after = rcgen::date_time_ymd(9999, 12, 31);
    let mut serial = serial;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    params.serial_number = Some(rcgen::SerialNumber::from(serial.to_vec()));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = match usage {
        Usage::Signature => vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::ContentCommitment],
        Usage::Authentication => vec![KeyUsagePurpose::DigitalSignature],
        Usage::Encryption => vec![KeyUsagePurpose::KeyEncipherment],
    };
    let cert = params.self_signed(&kp).map_err(fail)?;
    Certificate::from_der(cert.der().to_vec())
}

impl Keys {
    /// Generates three RSA 3072 keys with self-signed certificates for `subscriber`
    /// (subject `CN=user, OU=partner, O=host`, valid from today until 9999-12-31).
    ///
    /// Takes about a second.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`] if key generation fails.
    pub fn generate(subscriber: &crate::Subscriber) -> Result<Self, Error> {
        let s = SigningKey::generate()?.to_pkcs8()?;
        let a = SigningKey::generate()?.to_pkcs8()?;
        let e = crate::crypto::DecryptionKey::generate()?.to_pkcs8()?;
        Self::import(
            subscriber,
            &KeysPkcs8 { signature: s, authentication: a, encryption: e },
            Timestamp::now(),
            &mut crate::SystemRng,
        )
    }

    /// Uses existing private keys (for example from another EBICS client) and certifies
    /// them for `subscriber`.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`] if a key is not RSA PKCS#8 of at least 2048 bits.
    pub fn import(
        subscriber: &crate::Subscriber,
        keys: &KeysPkcs8,
        now: Timestamp,
        rng: &mut dyn crate::Rng,
    ) -> Result<Self, Error> {
        let (h, p, u) = (subscriber.host(), subscriber.partner(), subscriber.user());
        let mut serial = || crate::crypto::random::<16>(rng);
        Ok(Self {
            signature: Pair {
                key: SigningKey::from_pkcs8(&keys.signature)?,
                cert: certify(&keys.signature, Usage::Signature, h, p, u, now, serial()?)?,
            },
            authentication: Pair {
                key: SigningKey::from_pkcs8(&keys.authentication)?,
                cert: certify(&keys.authentication, Usage::Authentication, h, p, u, now, serial()?)?,
            },
            encryption: Pair {
                key: DecryptionKey::from_pkcs8(&keys.encryption)?,
                cert: certify(&keys.encryption, Usage::Encryption, h, p, u, now, serial()?)?,
            },
        })
    }

    /// Restores keys and their certificates as stored.
    pub(crate) fn restore(keys: &KeysPkcs8, certs: [Certificate; 3]) -> Result<Self, Error> {
        let [s, a, e] = certs;
        Ok(Self {
            signature: Pair { key: SigningKey::from_pkcs8(&keys.signature)?, cert: s },
            authentication: Pair { key: SigningKey::from_pkcs8(&keys.authentication)?, cert: a },
            encryption: Pair { key: DecryptionKey::from_pkcs8(&keys.encryption)?, cert: e },
        })
    }

    /// The private keys in PKCS#8, for backup or migration. Handle with care.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`] if export fails.
    pub fn to_pkcs8(&self) -> Result<KeysPkcs8, Error> {
        Ok(KeysPkcs8 {
            signature: self.signature.key.to_pkcs8()?,
            authentication: self.authentication.key.to_pkcs8()?,
            encryption: self.encryption.key.to_pkcs8()?,
        })
    }

    /// The A006 certificate.
    #[must_use]
    pub fn signature_certificate(&self) -> &Certificate {
        &self.signature.cert
    }

    /// The X002 certificate.
    #[must_use]
    pub fn authentication_certificate(&self) -> &Certificate {
        &self.authentication.cert
    }

    /// The E002 certificate.
    #[must_use]
    pub fn encryption_certificate(&self) -> &Certificate {
        &self.encryption.cert
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("signature", &self.signature.cert.hash())
            .field("authentication", &self.authentication.cert.hash())
            .field("encryption", &self.encryption.cert.hash())
            .finish_non_exhaustive()
    }
}

/// The bank's keys as HPB delivered them: not trusted until their hashes are compared with
/// the bank's letter.
#[derive(Clone, PartialEq, Eq)]
pub struct UnverifiedBankKeys {
    pub(crate) host: HostId,
    pub(crate) authentication: Certificate,
    pub(crate) encryption: Certificate,
}

/// The hashes the bank published on paper or on its website.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedHashes {
    /// Of the bank's authentication key (X002).
    pub authentication: CertHash,
    /// Of the bank's encryption key (E002).
    pub encryption: CertHash,
}

impl ExpectedHashes {
    /// Parses both hashes; spaces and line breaks are ignored.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`] unless each is 64 hex digits.
    pub fn parse(authentication: &str, encryption: &str) -> Result<Self, Error> {
        Ok(Self { authentication: authentication.parse()?, encryption: encryption.parse()? })
    }
}

impl UnverifiedBankKeys {
    /// The host the keys belong to.
    #[must_use]
    pub fn host(&self) -> &HostId {
        &self.host
    }

    /// The hash of the authentication certificate.
    #[must_use]
    pub fn authentication_hash(&self) -> CertHash {
        self.authentication.hash()
    }

    /// The hash of the encryption certificate.
    #[must_use]
    pub fn encryption_hash(&self) -> CertHash {
        self.encryption.hash()
    }

    /// Compares both hashes with the ones the bank published. Only a full match yields
    /// [`BankKeys`].
    ///
    /// # Errors
    /// [`ErrorKind::HashMismatch`] naming both values.
    pub fn confirm(&self, expected: &ExpectedHashes) -> Result<BankKeys, Error> {
        for (key, cert, want) in [
            ("authentication", &self.authentication, expected.authentication),
            ("encryption", &self.encryption, expected.encryption),
        ] {
            let got = cert.hash();
            if got != want {
                return Err(ErrorKind::HashMismatch {
                    key,
                    expected: want.to_string(),
                    actual: got.to_string(),
                }
                .into());
            }
        }
        BankKeys::new(self.authentication.clone(), self.encryption.clone())
    }
}

impl fmt::Display for UnverifiedBankKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Keys offered by {} (not yet verified):", self.host)?;
        for (name, h) in [
            ("Authentication (X002)", self.authentication.hash()),
            ("Encryption (E002)", self.encryption.hash()),
        ] {
            let [a, b] = h.letter_lines();
            writeln!(f, "  {name}:\n    {a}\n    {b}")?;
        }
        write!(f, "Compare them with the hashes the bank published before accepting them.")
    }
}

impl fmt::Debug for UnverifiedBankKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnverifiedBankKeys")
            .field("host", &self.host)
            .field("authentication", &self.authentication.hash())
            .field("encryption", &self.encryption.hash())
            .finish()
    }
}

/// The bank's accepted keys.
#[derive(Clone)]
pub struct BankKeys {
    pub(crate) authentication: Certificate,
    pub(crate) encryption: Certificate,
    pub(crate) authentication_key: PublicKey,
    pub(crate) encryption_key: PublicKey,
}

impl BankKeys {
    pub(crate) fn new(authentication: Certificate, encryption: Certificate) -> Result<Self, Error> {
        Ok(Self {
            authentication_key: authentication.public_key()?,
            encryption_key: encryption.public_key()?,
            authentication,
            encryption,
        })
    }

    /// The authentication certificate (X002).
    #[must_use]
    pub fn authentication(&self) -> &Certificate {
        &self.authentication
    }

    /// The encryption certificate (E002).
    #[must_use]
    pub fn encryption(&self) -> &Certificate {
        &self.encryption
    }
}

impl fmt::Debug for BankKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankKeys")
            .field("authentication", &self.authentication.hash())
            .field("encryption", &self.encryption.hash())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_parsing_ignores_layout() {
        let h: CertHash = "00".repeat(32).parse().unwrap();
        assert_eq!(h.0, [0; 32]);
        assert!("00".repeat(31).parse::<CertHash>().is_err());
        assert!(format!("{}zz", "00".repeat(31)).parse::<CertHash>().is_err());
        let lines = CertHash([0xab; 32]).letter_lines();
        assert_eq!(lines[0], "ABABABAB ABABABAB ABABABAB ABABABAB");
    }

    #[test]
    fn der_walker_refuses_garbage() {
        assert!(spki_of(b"").is_none());
        assert!(spki_of(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(spki_of(&[0x30, 0x00]).is_none());
        assert!(Certificate::from_der(vec![0x30, 0x03, 0x30, 0x01, 0x00]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn der_walker_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
            let _ = spki_of(&data);
        }
    }
}
