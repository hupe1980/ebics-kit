//! The keyring: the subscriber's identity, keys and onboarding progress in one encrypted
//! file.
//!
//! ```text
//! ebics-kit keyring 1
//! kdf pbkdf2-hmac-sha256 600000 <salt base64>
//! aead aes-256-gcm <nonce base64>
//! <ciphertext and tag, base64, 76 per line>
//! ```
//!
//! The three header lines are the AEAD's associated data, so every byte of the file is
//! authenticated. The plaintext is an XML document.

use core::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use zeroize::{Zeroize, Zeroizing};

use crate::client::Transport;
use crate::core::{Env, onboarding};
use crate::crypto::{Rng, SystemRng};
use crate::date::Timestamp;
use crate::error::{Error, ErrorKind, KeyringError};
use crate::ids::OrderId;
use crate::keys::{BankKeys, Certificate, Keys, KeysPkcs8, UnverifiedBankKeys};
use crate::letter::Letter;
use crate::limits::Limits;
use crate::pipeline::{b64, unb64};
use crate::session::{Session, Subscriber};
use crate::xml::{self, Element, Node};

/// The shortest passphrase [`Keyring::save`] accepts, in characters.
pub const MIN_PASSPHRASE: usize = 12;
const ITERATIONS: u32 = 600_000;
const MAGIC: &str = "ebics-kit keyring 1";

/// Where onboarding stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum State {
    /// Keys exist; INI and HIA are still to send.
    KeysCreated,
    /// INI was sent; HIA is still to send.
    IniSent,
    /// HIA was sent; INI is still to send.
    HiaSent,
    /// INI and HIA were sent. Send the letter, wait for the bank, then fetch its keys.
    LetterPending,
    /// The bank's keys arrived; compare their hashes with the bank's and accept them.
    BankKeysOffered,
    /// Ready for uploads and downloads.
    Ready,
    /// New keys wait for the bank to confirm the key change (HCS).
    KeyChangePending,
    /// The subscriber was suspended (SPR); its keys are dead.
    Suspended,
}

impl State {
    /// What to do next, in one sentence.
    #[must_use]
    pub fn next_step(self) -> &'static str {
        match self {
            Self::KeysCreated => "send INI and HIA (`send_ini`, `send_hia`)",
            Self::IniSent => "send HIA (`send_hia`)",
            Self::HiaSent => "send INI (`send_ini`)",
            Self::LetterPending => {
                "print the letter (`letter`), sign it, send it to the bank; once the bank activated the subscriber, fetch its keys (`fetch_bank_keys`)"
            }
            Self::BankKeysOffered => {
                "compare the bank's key hashes with the ones it published, then `confirm` and `accept` them"
            }
            Self::Ready => "open a session (`session`) for uploads and downloads",
            Self::KeyChangePending => "finish the key change (`send_key_change`)",
            Self::Suspended => "start over with new keys (`restart`), then onboard again",
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::KeysCreated => "keys created",
            Self::IniSent => "INI sent",
            Self::HiaSent => "HIA sent",
            Self::LetterPending => "INI and HIA sent, waiting for activation",
            Self::BankKeysOffered => "bank keys offered",
            Self::Ready => "ready",
            Self::KeyChangePending => "key change pending",
            Self::Suspended => "suspended",
        };
        write!(f, "{s}; next: {}", self.next_step())
    }
}

/// What [`Keyring::send_key_change`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyChange {
    /// The bank accepted HCS under this order ID; the new keys are in use.
    Changed(OrderId),
    /// An earlier HCS whose answer was lost had reached the bank: the new keys were
    /// already active and nothing was sent again.
    AlreadyActive,
}

/// New keys of a key change whose outcome is not known yet.
struct Pending {
    keys: Arc<Keys>,
    /// An HCS with these keys may have reached the bank.
    attempted: bool,
}

/// The persisted identity: subscriber, keys, onboarding progress, a pending key change and
/// a suspension.
///
/// ```no_run
/// use ebics_kit::{ExpectedHashes, Keyring, Lang, Subscriber, transport::Ureq};
///
/// # fn main() -> Result<(), ebics_kit::Error> {
/// let pass = "correct horse battery staple";
/// let subscriber = Subscriber::new("https://ebics.bank.example/ebicsweb", "BANKHOST", "PARTNER1", "USER1")?;
/// let mut keyring = Keyring::create(subscriber)?;                // RSA 3072, self-signed
/// let mut http = Ureq::new(4 << 20)?;
/// keyring.send_ini(&mut http)?;
/// keyring.send_hia(&mut http)?;
/// keyring.save("acme.ebics", pass)?;
/// std::fs::write("letter.html", keyring.letter().to_html(Lang::De)).expect("write");
///
/// // Days later, after the bank activated the subscriber:
/// let mut keyring = Keyring::open("acme.ebics", pass)?;
/// let offered = keyring.fetch_bank_keys(&mut http)?.clone();
/// println!("{offered}");
/// let expected = ExpectedHashes::parse("<authentication hash from the bank>", "<encryption hash>")?;
/// keyring.accept(offered.confirm(&expected)?)?;
/// keyring.save("acme.ebics", pass)?;
/// # Ok(()) }
/// ```
pub struct Keyring {
    subscriber: Subscriber,
    keys: Arc<Keys>,
    created: Timestamp,
    ini: Option<Option<OrderId>>,
    hia: Option<Option<OrderId>>,
    offered: Option<UnverifiedBankKeys>,
    bank: Option<BankKeys>,
    pending: Option<Pending>,
    suspended: bool,
}

impl Keyring {
    /// Generates keys for `subscriber`. Nothing is sent and nothing is saved yet.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`] if key generation fails.
    pub fn create(subscriber: Subscriber) -> Result<Self, Error> {
        let keys = Keys::generate(&subscriber)?;
        Ok(Self::with_keys(subscriber, keys))
    }

    /// A keyring around existing keys.
    #[must_use]
    pub fn with_keys(subscriber: Subscriber, keys: Keys) -> Self {
        Self {
            subscriber,
            keys: Arc::new(keys),
            created: Timestamp::now(),
            ini: None,
            hia: None,
            offered: None,
            bank: None,
            pending: None,
            suspended: false,
        }
    }

    /// The subscriber.
    #[must_use]
    pub fn subscriber(&self) -> &Subscriber {
        &self.subscriber
    }

    /// The subscriber's keys.
    #[must_use]
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// Where onboarding stands.
    #[must_use]
    pub fn state(&self) -> State {
        if self.suspended {
            return State::Suspended;
        }
        if self.pending.is_some() {
            return State::KeyChangePending;
        }
        match (&self.bank, &self.offered, self.ini.is_some(), self.hia.is_some()) {
            (Some(_), _, _, _) => State::Ready,
            (None, Some(_), _, _) => State::BankKeysOffered,
            (None, None, true, true) => State::LetterPending,
            (None, None, true, false) => State::IniSent,
            (None, None, false, true) => State::HiaSent,
            (None, None, false, false) => State::KeysCreated,
        }
    }

    /// The order IDs of INI and HIA, once sent.
    #[must_use]
    pub fn order_ids(&self) -> (Option<&OrderId>, Option<&OrderId>) {
        (self.ini.as_ref().and_then(Option::as_ref), self.hia.as_ref().and_then(Option::as_ref))
    }

    fn post<T: Transport>(&self, transport: &mut T, body: Vec<u8>) -> Result<Vec<u8>, Error> {
        let r = transport.post(self.subscriber.url(), body)?;
        crate::message::check_http(&r)?;
        Ok(r.body)
    }

    /// Sends INI (the signature key). Does nothing if INI was sent before.
    ///
    /// # Errors
    /// The bank's refusal or a transport failure; the state does not change.
    pub fn send_ini<T: Transport>(&mut self, transport: &mut T) -> Result<Option<OrderId>, Error> {
        if let Some(id) = &self.ini {
            return Ok(id.clone());
        }
        let request = onboarding::ini(&self.subscriber, &self.keys)?;
        let response = self.post(transport, request).map_err(|e| e.with_operation("INI"))?;
        let id = onboarding::ini_hia_response(&response, &Limits::default())?;
        self.ini = Some(id.clone());
        Ok(id)
    }

    /// Sends HIA (the authentication and encryption keys). Does nothing if HIA was sent
    /// before.
    ///
    /// # Errors
    /// The bank's refusal or a transport failure; the state does not change.
    pub fn send_hia<T: Transport>(&mut self, transport: &mut T) -> Result<Option<OrderId>, Error> {
        if let Some(id) = &self.hia {
            return Ok(id.clone());
        }
        let request = onboarding::hia(&self.subscriber, &self.keys)?;
        let response = self.post(transport, request).map_err(|e| e.with_operation("HIA"))?;
        let id = onboarding::ini_hia_response(&response, &Limits::default())?;
        self.hia = Some(id.clone());
        Ok(id)
    }

    /// The letter to print, sign and send to the bank.
    #[must_use]
    pub fn letter(&self) -> Letter {
        Letter::new(&self.subscriber, &self.keys, self.created)
    }

    /// Fetches the bank's keys (HPB). They stay unverified until you
    /// [`confirm`](UnverifiedBankKeys::confirm) their hashes and [`accept`](Self::accept)
    /// them.
    ///
    /// # Errors
    /// [`ErrorKind::AwaitingActivation`] while the bank has not activated the subscriber;
    /// [`ErrorKind::NotReady`] before INI and HIA were sent.
    pub fn fetch_bank_keys<T: Transport>(&mut self, transport: &mut T) -> Result<&UnverifiedBankKeys, Error> {
        if self.ini.is_none() || self.hia.is_none() {
            return Err(ErrorKind::NotReady { next_step: self.state().next_step() }.into());
        }
        let mut rng = SystemRng;
        let mut env = Env::new(Timestamp::now(), &mut rng);
        let request = onboarding::hpb(&self.subscriber, &self.keys, &mut env)?;
        let response = self.post(transport, request).map_err(|e| e.with_operation("HPB"))?;
        let offered = onboarding::hpb_response(&self.subscriber, &self.keys, &response, &Limits::default())?;
        Ok(self.offered.insert(offered))
    }

    /// The bank keys HPB delivered, not yet accepted.
    #[must_use]
    pub fn offered_bank_keys(&self) -> Option<&UnverifiedBankKeys> {
        self.offered.as_ref()
    }

    /// Accepts the bank's keys, confirmed against the published hashes.
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] if these are not the keys HPB delivered.
    pub fn accept(&mut self, keys: BankKeys) -> Result<(), Error> {
        let offered = self
            .offered
            .as_ref()
            .ok_or(ErrorKind::NotReady { next_step: "fetch the bank keys first (`fetch_bank_keys`)" })?;
        if offered.authentication != keys.authentication || offered.encryption != keys.encryption {
            return Err(
                ErrorKind::NotReady { next_step: "accept the keys `fetch_bank_keys` returned" }.into()
            );
        }
        self.bank = Some(keys);
        Ok(())
    }

    /// Forgets the accepted bank keys, after the bank changed them (`091008`). Fetch and
    /// confirm the new ones next.
    pub fn forget_bank_keys(&mut self) {
        self.bank = None;
        self.offered = None;
    }

    /// The session for [`Client`](crate::Client).
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] naming the next step while onboarding is not done.
    pub fn session(&self) -> Result<Session, Error> {
        if self.suspended {
            return Err(ErrorKind::Suspended.into());
        }
        if self.pending.as_ref().is_some_and(|p| p.attempted) {
            // The bank holds either key set; orders wait until the change is resolved.
            return Err(ErrorKind::NotReady { next_step: State::KeyChangePending.next_step() }.into());
        }
        let bank = self.bank.clone().ok_or(ErrorKind::NotReady { next_step: self.state().next_step() })?;
        Ok(Session::new(self.subscriber.clone(), Arc::clone(&self.keys), bank))
    }

    /// The new keys of a key change that is not finished.
    #[must_use]
    pub fn pending_keys(&self) -> Option<&Keys> {
        self.pending.as_ref().map(|p| &*p.keys)
    }

    /// Starts a key change: generates three new keys and keeps them as pending. **Save the
    /// keyring before** [`send_key_change`](Self::send_key_change): if the bank accepts the
    /// change and the program dies before saving, the keys the bank holds would be lost.
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] unless the state is [`State::Ready`];
    /// [`ErrorKind::Crypto`] if key generation fails.
    pub fn prepare_key_change(&mut self) -> Result<(), Error> {
        if self.state() != State::Ready {
            return Err(ErrorKind::NotReady { next_step: self.state().next_step() }.into());
        }
        let keys = Keys::generate(&self.subscriber)?;
        self.pending = Some(Pending { keys: Arc::new(keys), attempted: false });
        Ok(())
    }

    /// Sends the key change (HCS, EBICS 3.0.2 §4.6.1), signed with the current keys. No
    /// letter is needed. Save the keyring afterwards, also after an error.
    ///
    /// After an earlier attempt with an unknown outcome it first asks the bank (HAA with the
    /// new keys) whether the change already arrived, and sends HCS only if not.
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] without a pending change. A refusal by the bank discards
    /// the new keys; [`Error::outcome_unknown`] keeps them for the next call.
    pub fn send_key_change<T: Transport>(&mut self, transport: &mut T) -> Result<KeyChange, Error> {
        let Some(pending) = &self.pending else {
            return Err(ErrorKind::NotReady {
                next_step: "prepare a key change first (`prepare_key_change`)",
            }
            .into());
        };
        let bank =
            self.bank.clone().ok_or(ErrorKind::NotReady { next_step: "accept the bank keys first" })?;
        let new = Arc::clone(&pending.keys);
        if pending.attempted && self.probe(transport, &new, &bank)? {
            self.promote();
            return Ok(KeyChange::AlreadyActive);
        }
        let session = Session::new(self.subscriber.clone(), Arc::clone(&self.keys), bank);
        let mut client = crate::Client::with_transport(session, &mut *transport);
        let mut env_rng = SystemRng;
        let mut env = Env::new(Timestamp::now(), &mut env_rng);
        let start = crate::core::upload::hcs(client.session(), &new, &mut env)?;
        match client.run_upload("HCS (key change)", start) {
            Ok(id) => {
                self.promote();
                Ok(KeyChange::Changed(id))
            }
            Err(e) if e.outcome_unknown() => {
                if let Some(p) = &mut self.pending {
                    p.attempted = true;
                }
                Err(e)
            }
            Err(e) if e.return_code() == Some(crate::ReturnCode::AUTHENTICATION_FAILED) => {
                // The bank no longer takes the current keys: an earlier HCS whose outcome was
                // never saved (a crash) may have reached it. Never discard keys the bank holds.
                let mut transport = client.into_transport();
                let bank = self
                    .bank
                    .clone()
                    .ok_or(ErrorKind::NotReady { next_step: "accept the bank keys first" })?;
                if self.probe(&mut transport, &new, &bank)? {
                    self.promote();
                    return Ok(KeyChange::AlreadyActive);
                }
                Err(e)
            }
            Err(e) => {
                // Refused by the bank: the current keys stay and the new ones go.
                if matches!(e.kind(), ErrorKind::Bank { .. }) {
                    self.pending = None;
                }
                Err(e)
            }
        }
    }

    /// Whether the bank holds `new`: a verified HAA answer with them says yes,
    /// `061001 EBICS_AUTHENTICATION_FAILED` says no.
    fn probe<T: Transport>(
        &self,
        transport: &mut T,
        new: &Arc<Keys>,
        bank: &BankKeys,
    ) -> Result<bool, Error> {
        let session = Session::new(self.subscriber.clone(), Arc::clone(new), bank.clone());
        match crate::Client::with_transport(session, &mut *transport).haa() {
            Ok(_) => Ok(true),
            Err(e) if e.return_code() == Some(crate::ReturnCode::AUTHENTICATION_FAILED) => Ok(false),
            Err(e) if matches!(e.kind(), ErrorKind::Bank { code, .. } if code.code() == 90_005) => Ok(true),
            Err(e) => Err(e.with_operation("HCS (key change): checking which keys the bank holds")),
        }
    }

    fn promote(&mut self) {
        if let Some(p) = self.pending.take() {
            self.keys = p.keys;
        }
    }

    /// Suspends the subscriber (SPR, EBICS 3.0.2 §4.5): the bank refuses these keys from
    /// now on. Do this when the keys may be compromised. A pending key change is resolved
    /// first, so the suspension is signed with the keys the bank holds. Save the keyring
    /// afterwards.
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] before onboarding finished; the bank's refusal; an
    /// [`Error::outcome_unknown`] when the answer was lost (sending SPR again is harmless).
    pub fn suspend<T: Transport>(&mut self, transport: &mut T) -> Result<OrderId, Error> {
        if self.suspended {
            return Err(ErrorKind::Suspended.into());
        }
        let bank = self.bank.clone().ok_or(ErrorKind::NotReady { next_step: self.state().next_step() })?;
        if let Some(p) = &self.pending {
            let new = Arc::clone(&p.keys);
            if p.attempted && self.probe(transport, &new, &bank)? {
                self.promote();
            } else {
                self.pending = None;
            }
        }
        let session = Session::new(self.subscriber.clone(), Arc::clone(&self.keys), bank);
        let mut client = crate::Client::with_transport(session, &mut *transport);
        let mut env_rng = SystemRng;
        let mut env = Env::new(Timestamp::now(), &mut env_rng);
        let start = crate::core::upload::spr(client.session(), &mut env)?;
        let id = client.run_upload("SPR (suspension)", start)?;
        self.suspended = true;
        Ok(id)
    }

    /// Starts over after a suspension: new keys, and onboarding from INI with a fresh check
    /// of the bank's keys.
    ///
    /// # Errors
    /// [`ErrorKind::NotReady`] unless the state is [`State::Suspended`];
    /// [`ErrorKind::Crypto`] if key generation fails.
    pub fn restart(&mut self) -> Result<(), Error> {
        if !self.suspended {
            return Err(ErrorKind::NotReady { next_step: "only a suspended keyring starts over" }.into());
        }
        *self = Self::create(self.subscriber.clone())?;
        Ok(())
    }

    /// Reads a keyring file.
    ///
    /// # Errors
    /// [`KeyringError::WrongPassphraseOrTampered`] for a wrong passphrase or a modified
    /// file; [`KeyringError::Io`] if it cannot be read.
    pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<Self, Error> {
        let bytes = Zeroizing::new(std::fs::read(path).map_err(KeyringError::Io)?);
        Self::from_bytes(&bytes, passphrase)
    }

    /// Writes the keyring: to a temporary file next to `path`, readable by the owner only,
    /// then renamed over `path`.
    ///
    /// # Errors
    /// [`KeyringError::WeakPassphrase`] below [`MIN_PASSPHRASE`] characters;
    /// [`KeyringError::Io`] if writing fails.
    pub fn save(&self, path: impl AsRef<Path>, passphrase: &str) -> Result<(), Error> {
        let bytes = self.to_bytes(passphrase, &mut SystemRng)?;
        write_private(path.as_ref(), &bytes).map_err(|e| KeyringError::Io(e).into())
    }

    /// The encrypted file contents.
    ///
    /// # Errors
    /// [`KeyringError::WeakPassphrase`] below [`MIN_PASSPHRASE`] characters.
    pub fn to_bytes(&self, passphrase: &str, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(KeyringError::WeakPassphrase { min: MIN_PASSPHRASE }.into());
        }
        let salt = crate::crypto::random::<16>(rng)?;
        let nonce = crate::crypto::random::<12>(rng)?;
        let header = format!(
            "{MAGIC}\nkdf pbkdf2-hmac-sha256 {ITERATIONS} {}\naead aes-256-gcm {}\n",
            b64(&salt),
            b64(&nonce)
        );
        let key = derive(passphrase, &salt, ITERATIONS)?;
        let mut data = self.plaintext()?;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header.as_bytes()),
            &mut *data,
        )
        .map_err(|_| Error::crypto("keyring encryption failed"))?;
        let mut out = header.into_bytes();
        for line in b64(&data).as_bytes().chunks(76) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        Ok(out)
    }

    /// Reads encrypted file contents.
    ///
    /// # Errors
    /// [`KeyringError::WrongPassphraseOrTampered`] or [`KeyringError::Format`].
    pub fn from_bytes(bytes: &[u8], passphrase: &str) -> Result<Self, Error> {
        let format = |m: &str| Error::from(KeyringError::Format(m.to_owned()));
        let text = core::str::from_utf8(bytes).map_err(|_| format("not text"))?;
        let mut lines = text.splitn(4, '\n');
        let (l1, l2, l3, rest) = (
            lines.next().unwrap_or(""),
            lines.next().unwrap_or(""),
            lines.next().unwrap_or(""),
            lines.next().unwrap_or(""),
        );
        if l1 != MAGIC {
            return Err(format("not an ebics-kit keyring, or a newer version"));
        }
        let kdf: Vec<&str> = l2.split(' ').collect();
        let aead: Vec<&str> = l3.split(' ').collect();
        let (["kdf", "pbkdf2-hmac-sha256", iterations, salt], ["aead", "aes-256-gcm", nonce]) =
            (kdf.as_slice(), aead.as_slice())
        else {
            return Err(format("unknown key derivation or cipher"));
        };
        let iterations: u32 = iterations.parse().map_err(|_| format("bad iteration count"))?;
        if !(100_000..=10_000_000).contains(&iterations) {
            return Err(format("iteration count out of range"));
        }
        let salt = unb64(salt).map_err(|_| format("bad salt"))?;
        let nonce: [u8; 12] =
            unb64(nonce).ok().and_then(|n| n.try_into().ok()).ok_or_else(|| format("bad nonce"))?;
        let header_len = l1.len() + l2.len() + l3.len() + 3;
        let header = &bytes[..header_len.min(bytes.len())];
        let mut data = Zeroizing::new(unb64(rest).map_err(|_| format("bad ciphertext"))?);
        let key = derive(passphrase, &salt, iterations)?;
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(header), &mut data)
            .map_err(|_| KeyringError::WrongPassphraseOrTampered)?;
        Self::from_plaintext(plain)
    }

    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let pkcs8 = self.keys.to_pkcs8()?;
        let key = |use_: &str, der: &[u8], cert: &Certificate| {
            Element::new("", None, "Key")
                .attr("use", use_)
                .attr("pkcs8", b64(der))
                .attr("certificate", b64(cert.der()))
        };
        let sent = |name: &str, s: &Option<Option<OrderId>>| {
            s.as_ref().map(|id| {
                Element::new("", None, name).attr("orderId", id.as_ref().map_or("", |i| i.as_str()))
            })
        };
        let pair = |name: &str, a: &Certificate, e: &Certificate| {
            Element::new("", None, name).attr("authentication", b64(a.der())).attr("encryption", b64(e.der()))
        };
        let s = &self.subscriber;
        let mut doc = Element::new("", None, "Keyring")
            .attr("version", "1")
            .attr("created", self.created.unix_millis().to_string())
            .child(
                Element::new("", None, "Subscriber")
                    .attr("url", s.url())
                    .attr("host", s.host().as_str())
                    .attr("partner", s.partner().as_str())
                    .attr("user", s.user().as_str()),
            )
            .child(key("A006", &pkcs8.signature, self.keys.signature_certificate()))
            .child(key("X002", &pkcs8.authentication, self.keys.authentication_certificate()))
            .child(key("E002", &pkcs8.encryption, self.keys.encryption_certificate()))
            .opt_child(sent("Ini", &self.ini))
            .opt_child(sent("Hia", &self.hia))
            .opt_child(self.offered.as_ref().map(|o| pair("Offered", &o.authentication, &o.encryption)))
            .opt_child(self.bank.as_ref().map(|b| pair("Bank", &b.authentication, &b.encryption)));
        if let Some(p) = &self.pending {
            let new = p.keys.to_pkcs8()?;
            doc.push(
                Element::new("", None, "Pending")
                    .attr("attempted", if p.attempted { "true" } else { "false" })
                    .child(key("A006", &new.signature, p.keys.signature_certificate()))
                    .child(key("X002", &new.authentication, p.keys.authentication_certificate()))
                    .child(key("E002", &new.encryption, p.keys.encryption_certificate())),
            );
        }
        if self.suspended {
            doc.push(Element::new("", None, "Suspended"));
        }
        let out = Zeroizing::new(xml::write::document(&doc));
        wipe(&mut doc);
        Ok(out)
    }

    fn from_plaintext(plain: &[u8]) -> Result<Self, Error> {
        let format = |m: &str| Error::from(KeyringError::Format(m.to_owned()));
        let limits = Limits { max_response_bytes: 1 << 20, ..Limits::default() };
        let mut doc = xml::parse(plain, &limits).map_err(|_| format("unreadable contents"))?;
        let result = (|| {
            if doc.name != "Keyring" || doc.get_attr("version") != Some("1") {
                return Err(format("unknown contents version"));
            }
            known(&doc).map_err(|what| {
                format(&format!(
                    "it holds {what}, which this version does not know; a newer one wrote it. Saving would lose it"
                ))
            })?;
            let child = |name: &str| doc.elements().find(|e| e.name == name);
            let attr = |e: &Element, a: &str| {
                e.get_attr(a).map(str::to_owned).ok_or_else(|| format("missing field"))
            };
            let s = child("Subscriber").ok_or_else(|| format("no subscriber"))?;
            let subscriber = Subscriber::new(
                &attr(s, "url")?,
                &attr(s, "host")?,
                &attr(s, "partner")?,
                &attr(s, "user")?,
            )?;
            let key_in = |parent: &Element, use_: &str| -> Result<(Zeroizing<Vec<u8>>, Certificate), Error> {
                let k = parent
                    .elements()
                    .find(|e| e.name == "Key" && e.get_attr("use") == Some(use_))
                    .ok_or_else(|| format(&format!("the {use_} key is missing")))?;
                let der = k.get_attr("pkcs8").filter(|d| !d.is_empty());
                let der =
                    der.ok_or_else(|| format(&format!("the {use_} private key is not in this file")))?;
                let der = Zeroizing::new(unb64(der)?);
                let cert = Certificate::from_der(unb64(k.get_attr("certificate").unwrap_or(""))?)?;
                Ok((der, cert))
            };
            let keys_in = |parent: &Element| -> Result<Keys, Error> {
                let (s_der, s_cert) = key_in(parent, "A006")?;
                let (a_der, a_cert) = key_in(parent, "X002")?;
                let (e_der, e_cert) = key_in(parent, "E002")?;
                Keys::restore(
                    &KeysPkcs8 { signature: s_der, authentication: a_der, encryption: e_der },
                    [s_cert, a_cert, e_cert],
                )
            };
            let keys = keys_in(&doc)?;
            let pending = child("Pending")
                .map(|p| {
                    Ok::<_, Error>(Pending {
                        keys: Arc::new(keys_in(p)?),
                        attempted: p.get_attr("attempted") == Some("true"),
                    })
                })
                .transpose()?;
            let sent = |name: &str| -> Result<Option<Option<OrderId>>, Error> {
                match child(name) {
                    None => Ok(None),
                    Some(e) => match e.get_attr("orderId").unwrap_or("") {
                        "" => Ok(Some(None)),
                        id => Ok(Some(Some(OrderId::new(id)?))),
                    },
                }
            };
            let pair = |name: &str| -> Result<Option<(Certificate, Certificate)>, Error> {
                child(name)
                    .map(|e| {
                        Ok((
                            Certificate::from_der(unb64(&attr(e, "authentication")?)?)?,
                            Certificate::from_der(unb64(&attr(e, "encryption")?)?)?,
                        ))
                    })
                    .transpose()
            };
            let offered = pair("Offered")?.map(|(a, e)| UnverifiedBankKeys {
                host: subscriber.host().clone(),
                authentication: a,
                encryption: e,
            });
            let bank = pair("Bank")?.map(|(a, e)| BankKeys::new(a, e)).transpose()?;
            let created = doc
                .get_attr("created")
                .and_then(|c| c.parse().ok())
                .map_or_else(Timestamp::now, Timestamp::from_unix_millis);
            Ok(Self {
                subscriber,
                keys: Arc::new(keys),
                created,
                ini: sent("Ini")?,
                hia: sent("Hia")?,
                offered,
                bank,
                pending,
                suspended: child("Suspended").is_some(),
            })
        })();
        wipe(&mut doc);
        result
    }
}

fn derive(passphrase: &str, salt: &[u8], iterations: u32) -> Result<LessSafeKey, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    let n = NonZeroU32::new(iterations).ok_or_else(|| Error::crypto("bad iteration count"))?;
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, n, salt, passphrase.as_bytes(), &mut *key);
    let unbound =
        UnboundKey::new(&AES_256_GCM, &*key).map_err(|_| Error::crypto("keyring key setup failed"))?;
    Ok(LessSafeKey::new(unbound))
}

/// Refuses what a newer version may have added, by its name: reading past it would drop it
/// at the next save.
fn known(e: &Element) -> Result<(), String> {
    let (attributes, children): (&[&str], &[&str]) = match e.name.as_str() {
        "Keyring" => (
            &["version", "created"],
            &["Subscriber", "Key", "Ini", "Hia", "Offered", "Bank", "Pending", "Suspended"],
        ),
        "Subscriber" => (&["url", "host", "partner", "user"], &[]),
        "Key" => (&["use", "pkcs8", "certificate"], &[]),
        "Ini" | "Hia" => (&["orderId"], &[]),
        "Offered" | "Bank" => (&["authentication", "encryption"], &[]),
        "Pending" => (&["attempted"], &["Key"]),
        _ => (&[], &[]),
    };
    if let Some(a) = e.attrs.iter().find(|a| !attributes.contains(&a.name.as_str())) {
        return Err(format!("`{}` in `{}`", a.name, e.name));
    }
    if e.name == "Key" && !matches!(e.get_attr("use"), Some("A006" | "X002" | "E002")) {
        return Err(format!("a key for `{}`", e.get_attr("use").unwrap_or("")));
    }
    e.elements().try_for_each(|c| {
        if children.contains(&c.name.as_str()) {
            known(c)
        } else {
            Err(format!("`{}` in `{}`", c.name, e.name))
        }
    })
}

/// Overwrites every string in the tree (best effort for private keys in memory).
fn wipe(e: &mut Element) {
    for a in &mut e.attrs {
        a.value.zeroize();
    }
    for c in &mut e.children {
        match c {
            Node::Element(c) => wipe(c),
            Node::Text(t) => t.zeroize(),
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::other("the path has no file name"))?;
    let mut suffix = [0u8; 6];
    aws_lc_rs::rand::fill(&mut suffix).map_err(|_| std::io::Error::other("no randomness"))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut f = options.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("subscriber", &self.subscriber)
            .field("state", &self.state())
            .field("keys", &self.keys)
            .finish()
    }
}

#[cfg(all(test, feature = "testbank"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// 004-settle-and-unpack/SR-012: a file from a newer version is refused by name, never
    /// read past and rewritten.
    #[test]
    fn contents_this_version_does_not_know_are_refused() {
        let keyring = crate::testbank::TestBank::new().onboard("P1", "U1").unwrap();
        let plain = String::from_utf8(keyring.plaintext().unwrap().to_vec()).unwrap();
        assert!(Keyring::from_plaintext(plain.as_bytes()).is_ok());
        let pkcs8 = plain.split(" pkcs8=\"").nth(1).unwrap().split('"').next().unwrap();
        for (from, to, want) in [
            ("<Subscriber ", "<Hsm/><Subscriber ", "`Hsm` in `Keyring`"),
            ("<Subscriber ", "<Subscriber pin=\"1\" ", "`pin` in `Subscriber`"),
            ("<Bank ", "<Bank next=\"x\" ", "`next` in `Bank`"),
            ("use=\"A006\"", "use=\"A007\"", "a key for `A007`"),
            (&format!(" pkcs8=\"{pkcs8}\""), "", "the A006 private key is not in this file"),
        ] {
            assert!(plain.contains(from), "{from}");
            let e = Keyring::from_plaintext(plain.replacen(from, to, 1).as_bytes()).unwrap_err().to_string();
            assert!(e.contains(want) && !e.contains(pkcs8), "{want}: {e}");
        }
    }
}
