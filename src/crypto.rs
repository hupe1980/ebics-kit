//! The EBICS cryptography over aws-lc-rs: A006, X002 and E002.

use aws_lc_rs::cipher::{
    AES_128, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rsa::{
    self, KeySize, Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey,
    PublicEncryptingKey,
};
use aws_lc_rs::signature::{self, UnparsedPublicKey};
use zeroize::Zeroizing;

use crate::error::{Error, Verification};

/// A source of random bytes: nonces, transaction keys, padding, keyring salts.
///
/// [`SystemRng`] is the default. Tests and simulations may supply their own; it must be
/// cryptographically secure for anything that talks to a real bank.
pub trait Rng {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if no randomness is available.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

/// The operating system's random number generator (through aws-lc-rs).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRng;

impl Rng for SystemRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        aws_lc_rs::rand::fill(dest).map_err(|_| Error::crypto("the system random number generator failed"))
    }
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub(crate) fn random<const N: usize>(rng: &mut dyn Rng) -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    rng.fill(&mut b)?;
    Ok(b)
}

/// An RSA private key for signing (A006, X002).
pub(crate) struct SigningKey {
    kp: rsa::KeyPair,
}

impl SigningKey {
    pub fn generate() -> Result<Self, Error> {
        rsa::KeyPair::generate(KeySize::Rsa3072)
            .map(|kp| Self { kp })
            .map_err(|_| Error::crypto("RSA key generation failed"))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        let kp =
            rsa::KeyPair::from_pkcs8(der).map_err(|_| Error::crypto("not an RSA private key in PKCS#8"))?;
        if kp.public_modulus_len() < 256 {
            return Err(Error::crypto("the RSA key is shorter than 2048 bits"));
        }
        Ok(Self { kp })
    }

    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let der: Pkcs8V1Der<'static> = self.kp.as_der().map_err(|_| Error::crypto("PKCS#8 export failed"))?;
        Ok(Zeroizing::new(der.as_ref().to_vec()))
    }

    /// The public key as PKCS#1 `RSAPublicKey` DER.
    #[cfg(test)]
    pub fn public_key_der(&self) -> &[u8] {
        aws_lc_rs::signature::KeyPair::public_key(&self.kp).as_ref()
    }

    fn sign(&self, alg: &'static dyn signature::RsaEncoding, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; self.kp.public_modulus_len()];
        self.kp
            .sign(alg, &aws_lc_rs::rand::SystemRandom::new(), msg, &mut sig)
            .map_err(|_| Error::crypto("RSA signing failed"))?;
        Ok(sig)
    }

    /// X002: RSASSA-PKCS1-v1_5 with SHA-256.
    pub fn sign_x002(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(&signature::RSA_PKCS1_SHA256, msg)
    }

    /// A006: RSASSA-PSS with SHA-256 over the 32-byte hash of the order data: the data
    /// is hashed twice (EBICS 3.0.2 §14.1).
    pub fn sign_a006(&self, order_data: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(&signature::RSA_PSS_SHA256, &a006_digest(order_data))
    }
}

/// An RSA private key for decryption (E002).
pub(crate) struct DecryptionKey {
    key: PrivateDecryptingKey,
}

impl DecryptionKey {
    pub fn generate() -> Result<Self, Error> {
        PrivateDecryptingKey::generate(KeySize::Rsa3072)
            .map(|key| Self { key })
            .map_err(|_| Error::crypto("RSA key generation failed"))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        let key = PrivateDecryptingKey::from_pkcs8(der)
            .map_err(|_| Error::crypto("not an RSA private key in PKCS#8"))?;
        if key.key_size_bytes() < 256 {
            return Err(Error::crypto("the RSA key is shorter than 2048 bits"));
        }
        Ok(Self { key })
    }

    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let der: Pkcs8V1Der<'static> =
            self.key.as_der().map_err(|_| Error::crypto("PKCS#8 export failed"))?;
        Ok(Zeroizing::new(der.as_ref().to_vec()))
    }

    /// The public key as SubjectPublicKeyInfo DER.
    #[cfg(test)]
    pub fn public_spki(&self) -> Result<Vec<u8>, Error> {
        let der = self.key.public_key().as_der().map_err(|_| Error::crypto("public key export failed"))?;
        Ok(der.as_ref().to_vec())
    }

    /// Recovers a 16-byte transaction key. Every failure is the same error.
    fn decrypt_transaction_key(&self, encrypted: &[u8]) -> Result<Zeroizing<[u8; 16]>, Error> {
        let fail = || Error::integrity("the transaction key could not be decrypted");
        let dec = Pkcs1PrivateDecryptingKey::new(self.key.clone()).map_err(|_| fail())?;
        let mut buf = Zeroizing::new(vec![0u8; dec.min_output_size()]);
        let pt = dec.decrypt(encrypted, &mut buf).map_err(|_| fail())?;
        if pt.len() != 16 {
            return Err(fail());
        }
        let mut key = Zeroizing::new([0u8; 16]);
        key.copy_from_slice(pt);
        Ok(key)
    }
}

/// An RSA public key from a certificate.
#[derive(Clone)]
pub(crate) struct PublicKey {
    /// PKCS#1 `RSAPublicKey` DER, for signature verification.
    rsa: Vec<u8>,
    /// SubjectPublicKeyInfo DER, for encryption.
    spki: Vec<u8>,
    modulus_len: usize,
}

impl PublicKey {
    /// From SubjectPublicKeyInfo DER. Refuses keys under 2048 bits.
    pub fn from_spki(spki: &[u8]) -> Result<Self, Error> {
        let pk = rsa::PublicKey::from_der(spki)
            .map_err(|_| Error::untrusted(Verification::Certificate("not an RSA public key".into())))?;
        let modulus_len = pk.modulus_len();
        if modulus_len < 256 {
            return Err(Error::untrusted(Verification::Certificate(
                "the RSA key is shorter than 2048 bits".into(),
            )));
        }
        Ok(Self { rsa: pk.as_ref().to_vec(), spki: spki.to_vec(), modulus_len })
    }

    fn pad(&self, sig: &[u8]) -> Option<Vec<u8>> {
        // [S §11.1.2]: the signature value is "principally not filled up to the full
        // length"; left-pad it with zeros (node-ebics #47).
        if sig.len() > self.modulus_len {
            return None;
        }
        let mut padded = vec![0u8; self.modulus_len - sig.len()];
        padded.extend_from_slice(sig);
        Some(padded)
    }

    pub fn verify_x002(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = self.pad(sig).ok_or_else(|| Error::untrusted(Verification::Signature))?;
        UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &self.rsa)
            .verify(msg, &sig)
            .map_err(|_| Error::untrusted(Verification::Signature))
    }

    #[cfg_attr(not(feature = "testbank"), allow(dead_code))]
    pub fn verify_a006(&self, order_data: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = self.pad(sig).ok_or_else(|| Error::untrusted(Verification::Signature))?;
        UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, &self.rsa)
            .verify(&a006_digest(order_data), &sig)
            .map_err(|_| Error::untrusted(Verification::Signature))
    }

    fn encrypt_transaction_key(&self, key: &[u8; 16]) -> Result<Vec<u8>, Error> {
        let pk = PublicEncryptingKey::from_der(&self.spki)
            .map_err(|_| Error::crypto("not an RSA encryption key"))?;
        let enc =
            Pkcs1PublicEncryptingKey::new(pk).map_err(|_| Error::crypto("not an RSA encryption key"))?;
        let mut out = vec![0u8; enc.ciphertext_size()];
        let len = enc.encrypt(key, &mut out).map_err(|_| Error::crypto("RSA encryption failed"))?.len();
        out.truncate(len);
        Ok(out)
    }
}

/// The hash A006 signs and `DataDigest` carries: SHA-256 of the order data without CR,
/// LF and Ctrl-Z ([S §14]).
pub(crate) fn a006_digest(order_data: &[u8]) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for chunk in order_data.split(|b| matches!(b, b'\r' | b'\n' | 0x1a)) {
        ctx.update(chunk);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// An E002 transaction key (DEK): 16 random bytes, wiped on drop.
pub(crate) struct Dek(Zeroizing<[u8; 16]>);

impl Dek {
    pub fn random(rng: &mut dyn Rng) -> Result<Self, Error> {
        Ok(Self(Zeroizing::new(random::<16>(rng)?)))
    }

    /// Recovers the key from its RSA encryption. Every failure is the same error.
    pub fn unwrap(key: &DecryptionKey, encrypted: &[u8]) -> Result<Self, Error> {
        key.decrypt_transaction_key(encrypted).map(Self)
    }

    /// The key encrypted with RSA PKCS#1 v1.5 for `to` ([S §11.3.2.1]).
    pub fn wrap(&self, to: &PublicKey) -> Result<Vec<u8>, Error> {
        to.encrypt_transaction_key(&self.0)
    }

    /// AES-128-CBC, zero IV, ISO 10126 padding.
    pub fn encrypt(&self, mut data: Vec<u8>, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        let pad = 16 - data.len() % 16;
        let mut filler = vec![0u8; pad - 1];
        rng.fill(&mut filler)?;
        data.extend_from_slice(&filler);
        data.push(pad as u8);
        let key = UnboundCipherKey::new(&AES_128, self.0.as_ref())
            .map_err(|_| Error::crypto("AES key setup failed"))?;
        let enc = EncryptingKey::cbc(key).map_err(|_| Error::crypto("AES key setup failed"))?;
        enc.less_safe_encrypt(&mut data, EncryptionContext::Iv128(FixedLength::from([0u8; 16])))
            .map_err(|_| Error::crypto("AES encryption failed"))?;
        Ok(data)
    }

    /// The reverse of [`encrypt`](Self::encrypt). Every failure (block length, padding) is
    /// the same error.
    pub fn decrypt(&self, mut data: Vec<u8>) -> Result<Vec<u8>, Error> {
        let fail = || Error::integrity("the transaction key could not be decrypted");
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(fail());
        }
        let k = UnboundCipherKey::new(&AES_128, self.0.as_ref()).map_err(|_| fail())?;
        let dec = DecryptingKey::cbc(k).map_err(|_| fail())?;
        dec.decrypt(&mut data, DecryptionContext::Iv128(FixedLength::from([0u8; 16]))).map_err(|_| fail())?;
        let pad = usize::from(data[data.len() - 1]);
        if pad == 0 || pad > 16 {
            return Err(fail());
        }
        data.truncate(data.len() - pad);
        Ok(data)
    }
}

/// E002 output: the RSA-encrypted transaction key and the AES ciphertext.
#[cfg(test)]
pub(crate) struct Encrypted {
    pub transaction_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// E002 encryption of one payload with a fresh key.
#[cfg(test)]
pub(crate) fn e002_encrypt(to: &PublicKey, data: Vec<u8>, rng: &mut dyn Rng) -> Result<Encrypted, Error> {
    let dek = Dek::random(rng)?;
    let ciphertext = dek.encrypt(data, rng)?;
    Ok(Encrypted { transaction_key: dek.wrap(to)?, ciphertext })
}

/// E002 decryption of one payload.
#[cfg(test)]
pub(crate) fn e002_decrypt(
    key: &DecryptionKey,
    transaction_key: &[u8],
    data: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    Dek::unwrap(key, transaction_key)?.decrypt(data)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::OnceLock;

    /// Key generation is slow; tests share keys.
    pub(crate) fn shared_signing() -> &'static Vec<u8> {
        static K: OnceLock<Vec<u8>> = OnceLock::new();
        K.get_or_init(|| SigningKey::generate().unwrap().to_pkcs8().unwrap().to_vec())
    }

    pub(crate) fn shared_decryption() -> &'static Vec<u8> {
        static K: OnceLock<Vec<u8>> = OnceLock::new();
        K.get_or_init(|| DecryptionKey::generate().unwrap().to_pkcs8().unwrap().to_vec())
    }

    #[test]
    fn a006_strips_cr_lf_ctrl_z() {
        assert_eq!(a006_digest(b"a\r\nb\x1ac\n"), sha256(b"abc"));
    }

    #[test]
    fn a006_and_x002_verify() {
        let k = SigningKey::from_pkcs8(shared_signing()).unwrap();
        let spki = {
            // PKCS#1 → verification works on either encoding.
            k.public_key_der().to_vec()
        };
        let pk = PublicKey::from_spki(&spki).unwrap();
        let sig = k.sign_a006(b"<doc>\r\n</doc>").unwrap();
        pk.verify_a006(b"<doc></doc>", &sig).unwrap();
        assert!(pk.verify_a006(b"<doc>x</doc>", &sig).is_err());
        let sig = k.sign_x002(b"signed info").unwrap();
        pk.verify_x002(b"signed info", &sig).unwrap();
        assert!(pk.verify_x002(b"signed inf0", &sig).is_err());
    }

    #[test]
    fn short_signatures_are_left_padded() {
        let k = SigningKey::from_pkcs8(shared_signing()).unwrap();
        let pk = PublicKey::from_spki(k.public_key_der()).unwrap();
        // Find a message whose signature starts with a zero byte.
        for i in 0u32.. {
            let msg = i.to_be_bytes();
            let sig = k.sign_x002(&msg).unwrap();
            if sig[0] == 0 {
                pk.verify_x002(&msg, &sig[1..]).unwrap();
                break;
            }
            assert!(i < 5000);
        }
    }

    #[test]
    fn e002_roundtrip_and_one_error() {
        let k = DecryptionKey::from_pkcs8(shared_decryption()).unwrap();
        let pk = PublicKey::from_spki(&k.public_spki().unwrap()).unwrap();
        for len in [0usize, 1, 15, 16, 17, 1000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let enc = e002_encrypt(&pk, data.clone(), &mut SystemRng).unwrap();
            assert_eq!(enc.ciphertext.len() % 16, 0);
            assert!(enc.ciphertext.len() > len);
            assert_eq!(e002_decrypt(&k, &enc.transaction_key, enc.ciphertext).unwrap(), data);
        }
        let enc = e002_encrypt(&pk, b"x".to_vec(), &mut SystemRng).unwrap();
        let mut bad_key = enc.transaction_key.clone();
        bad_key[5] ^= 1;
        let e1 = e002_decrypt(&k, &bad_key, enc.ciphertext.clone()).unwrap_err().to_string();
        let e2 =
            e002_decrypt(&k, &enc.transaction_key, enc.ciphertext[..8].to_vec()).unwrap_err().to_string();
        assert_eq!(e1, e2);
        // SR-017: broken padding gives the same error. Flipping the top bit of the last
        // byte of the first block flips the pad byte of the second to 129..=144.
        let enc = e002_encrypt(&pk, vec![0x41; 17], &mut SystemRng).unwrap();
        let mut ct = enc.ciphertext.clone();
        ct[15] ^= 0x80;
        let e3 = e002_decrypt(&k, &enc.transaction_key, ct).unwrap_err().to_string();
        assert_eq!(e1, e3);
    }
}
