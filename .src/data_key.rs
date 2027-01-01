//! A data key, and the one place Xmip seals data at rest with it.

use crate::SecretError;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
// aws-lc-rs's one error, which says nothing: matched by its name where it
// is turned into this crate's.
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hkdf;
use codec::random;
use std::fmt;
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// The length of every key here, in bytes: AES-256 and keyed BLAKE3 alike.
pub(crate) const KEY_LEN: usize = 32;

/// The length of the authentication tag AES-256-GCM appends.
const TAG_LEN: usize = 16;

/// A 256-bit data key: what seals, derives and hashes.
///
/// It is never written as it is. A [`crate::KeyStore`] wraps it, and the
/// wrapped bytes are what a store keeps. Its bytes are overwritten when it
/// is dropped, and `Debug` does not print them.
///
/// The cipher is set up from the bytes once, at first use, and kept with
/// them: a Storage node seals and opens under one key for every record it
/// writes and reads, and set up again each time it was some sixty a Message
/// (open problem 33, 2026-10-21). The keyed hash needs no setup.
pub struct DataKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    cipher: OnceLock<LessSafeKey>,
}

/// HKDF's output length, which aws-lc-rs asks for as a type.
struct KeyLength;

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

impl DataKey {
    /// A fresh key from the operating system's random source, drawn through
    /// `codec::random` straight into the bytes that are overwritten on drop.
    /// It cannot fail: `codec::random` panics where the operating system has
    /// no random source, as the standard library's own hash keys do.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        random::fill(bytes.as_mut());
        Self::of(bytes)
    }

    fn of(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self {
            bytes,
            cipher: OnceLock::new(),
        }
    }

    /// A key from bytes a store kept: exactly thirty-two of them.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, SecretError> {
        let Ok(key) = <[u8; KEY_LEN]>::try_from(bytes) else {
            return Err(SecretError::Invalid {
                what: format!("a key of {} bytes, not {KEY_LEN}", bytes.len()),
            });
        };
        Ok(Self::of(Zeroizing::new(key)))
    }

    /// The key's bytes as a primary Storage node hands them to its standby,
    /// inside Xmip's mutual TLS between the two, so the standby keeps the
    /// same records under its own key-encryption key
    /// (`xmip-core-persist`'s `storage::standby`). The one way a key leaves
    /// its node; overwritten when dropped.
    #[must_use]
    pub fn handed(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes.to_vec())
    }

    /// A key its primary handed ([`DataKey::handed`]).
    ///
    /// # Errors
    ///
    /// [`SecretError::Invalid`] where `bytes` are not thirty-two.
    pub fn taken(bytes: &[u8]) -> Result<Self, SecretError> {
        Self::from_bytes(bytes)
    }

    /// The key's bytes, for a store that holds a key-encryption key as
    /// bytes. Never leaves the crate.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// A second key for another purpose, derived from this one by
    /// HKDF-SHA-256 with `purpose` as its info, so one wrapped key serves
    /// several and no two purposes share a key.
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if HKDF refuses the length, which it does not
    /// for thirty-two bytes.
    pub fn derive(&self, purpose: &[u8]) -> Result<Self, SecretError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
            .extract(self.bytes())
            .expand(&[purpose], KeyLength)
            .and_then(|okm| okm.fill(bytes.as_mut()))
            .map_err(|Unspecified| SecretError::store("key derivation failed"))?;
        Ok(Self::of(bytes))
    }

    /// `plaintext` sealed by AES-256-GCM under a fresh random nonce, with
    /// `aad` authenticated beside it: the nonce, the ciphertext and the tag.
    ///
    /// `aad` is what the sealed bytes belong to — a record's key, a key's
    /// name — so bytes moved to another place fail to open there.
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] when the cipher fails.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SecretError> {
        self.seal_after(&[], aad, plaintext)
    }

    /// As [`DataKey::seal`], after `prefix`: the prefix, then what `seal`
    /// returns, in one allocation — what a store that marks each value with
    /// its layout keeps, never copied again to put the mark first.
    ///
    /// # Errors
    ///
    /// As [`DataKey::seal`].
    pub fn seal_after(
        &self,
        prefix: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        let mut sealed = Vec::with_capacity(Self::sealed_length(prefix.len() + plaintext.len()));
        self.seal_into(&mut sealed, prefix, aad, plaintext)?;
        Ok(sealed)
    }

    /// As [`DataKey::seal_after`], written after what `out` holds: the
    /// prefix, the nonce, the text sealed in place after it, and the tag —
    /// so a store sealing a batch of records seals them all into one
    /// buffer, never one allocation a record (2026-11-20). Where sealing
    /// fails, `out` holds what it held before.
    ///
    /// # Errors
    ///
    /// As [`DataKey::seal`].
    pub fn seal_into(
        &self,
        out: &mut Vec<u8>,
        prefix: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(), SecretError> {
        let nonce: [u8; NONCE_LEN] = random::array();
        let before = out.len();
        out.extend_from_slice(prefix);
        out.extend_from_slice(&nonce);
        let start = out.len();
        out.extend_from_slice(plaintext);
        let sealed = self
            .cipher()
            .and_then(|cipher| {
                cipher
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut out[start..],
                    )
                    .map_err(|Unspecified| SecretError::store("sealing failed"))
            })
            .inspect_err(|_| out.truncate(before))?;
        out.extend_from_slice(sealed.as_ref());
        Ok(())
    }

    /// How long `length` bytes — a prefix and the text — are once sealed:
    /// with the nonce and the tag.
    #[must_use]
    pub const fn sealed_length(length: usize) -> usize {
        length + NONCE_LEN + TAG_LEN
    }

    /// What [`DataKey::seal`] sealed with the same `aad`, authenticated.
    ///
    /// # Errors
    ///
    /// [`SecretError::Refused`] when the bytes are too short to be sealed,
    /// or fail their tag: altered, sealed under another key, or sealed for
    /// another `aad`.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, SecretError> {
        self.open_owned(aad, sealed.to_vec(), 0)
    }

    /// As [`DataKey::open`], what was sealed standing in `held` after its
    /// first `prefix` bytes, which name a layout: opened where it lies and
    /// moved to the front, so a record read from a store is never copied to
    /// be opened.
    ///
    /// # Errors
    ///
    /// As [`DataKey::open`].
    pub fn open_owned(
        &self,
        aad: &[u8],
        mut held: Vec<u8>,
        prefix: usize,
    ) -> Result<Vec<u8>, SecretError> {
        let sealed = held.get(prefix..).unwrap_or_default();
        let Some(nonce) = sealed
            .first_chunk::<NONCE_LEN>()
            .filter(|_| sealed.len() >= NONCE_LEN + TAG_LEN)
        else {
            return Err(SecretError::Refused {
                reason: format!("{} bytes cannot be a sealed value", sealed.len()),
            });
        };
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let opened = self
            .cipher()?
            .open_within(nonce, Aad::from(aad), &mut held, prefix + NONCE_LEN..)
            .map_err(|Unspecified| SecretError::Refused {
                reason: "the authentication tag does not match: altered, another key, \
                         or another place"
                    .to_string(),
            })?
            .len();
        held.truncate(opened);
        Ok(held)
    }

    /// Keyed BLAKE3 of `data` under this key: a name that can be looked up
    /// again and does not say what it names (ADR-0063, amendment
    /// 2026-11-02).
    #[must_use]
    pub fn keyed_hash(&self, data: &[u8]) -> [u8; KEY_LEN] {
        blake3::keyed_hash(&self.bytes, data).into()
    }

    /// The cipher, set up at its first use.
    fn cipher(&self) -> Result<&LessSafeKey, SecretError> {
        if let Some(cipher) = self.cipher.get() {
            return Ok(cipher);
        }
        let cipher = UnboundKey::new(&AES_256_GCM, self.bytes())
            .map(LessSafeKey::new)
            .map_err(|Unspecified| SecretError::store("AES-256-GCM refused the key"))?;
        Ok(self.cipher.get_or_init(|| cipher))
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn what_is_sealed_opens_with_the_same_key_and_place() {
        let key = DataKey::generate();
        let sealed = key
            .seal(b"orders/4711", b"payload")
            .expect("the text should be sealed");
        assert_eq!(
            key.open(b"orders/4711", &sealed)
                .expect("the sealed text should open"),
            b"payload"
        );
    }

    #[test]
    fn a_key_handed_and_taken_opens_what_its_giver_sealed_and_nothing_else_is_a_key() {
        let key = DataKey::generate();
        let sealed = key
            .seal(b"orders/4711", b"payload")
            .expect("the text should be sealed");
        let taken = DataKey::taken(&key.handed()).expect("a handed key should be taken");
        assert_eq!(
            taken
                .open(b"orders/4711", &sealed)
                .expect("the sealed text should open"),
            b"payload"
        );
        assert!(DataKey::taken(&[7; 31]).is_err(), "thirty-one bytes");
    }

    #[test]
    fn values_sealed_into_one_buffer_each_open_where_they_lie() {
        let key = DataKey::generate();
        let mut out = b"kept".to_vec();
        key.seal_into(&mut out, &[1], b"a", b"first")
            .expect("the text should be sealed");
        let between = out.len();
        key.seal_into(&mut out, &[1], b"b", b"second")
            .expect("the text should be sealed");
        assert_eq!(&out[..4], b"kept", "what it held before, as it was");
        let (first, second) = (&out[4..between], &out[between..]);
        assert_eq!(first.len(), DataKey::sealed_length(1 + 5));
        assert_eq!(first[0], 1, "the prefix first");
        assert_eq!(
            key.open(b"a", &first[1..])
                .expect("the sealed text should open"),
            b"first"
        );
        assert_eq!(
            key.open(b"b", &second[1..])
                .expect("the sealed text should open"),
            b"second"
        );
        let alone = key
            .seal_after(&[1], b"a", b"first")
            .expect("the text should be sealed");
        assert_eq!(alone.capacity(), alone.len(), "one allocation, its length");
    }

    #[test]
    fn every_seal_takes_a_fresh_nonce() {
        let key = DataKey::generate();
        let first = key.seal(b"a", b"same").expect("the text should be sealed");
        let second = key.seal(b"a", b"same").expect("the text should be sealed");
        assert_ne!(first, second);
    }

    #[test]
    fn an_altered_byte_is_refused() {
        let key = DataKey::generate();
        let mut sealed = key
            .seal(b"a", b"payload")
            .expect("the text should be sealed");
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_matches!(key.open(b"a", &sealed), Err(SecretError::Refused { .. }));
    }

    #[test]
    fn another_key_or_another_place_is_refused() {
        let key = DataKey::generate();
        let sealed = key
            .seal(b"a", b"payload")
            .expect("the text should be sealed");
        let other = DataKey::generate();
        assert_matches!(other.open(b"a", &sealed), Err(SecretError::Refused { .. }));
        assert_matches!(key.open(b"b", &sealed), Err(SecretError::Refused { .. }));
        assert_matches!(
            key.open(b"a", &sealed[..10]),
            Err(SecretError::Refused { .. })
        );
    }

    #[test]
    fn derived_keys_differ_by_purpose_and_repeat_for_the_same_one() {
        let key = DataKey::generate();
        let a = key.derive(b"record").expect("a key should be derived");
        let b = key.derive(b"lookup").expect("a key should be derived");
        assert_ne!(a.bytes(), b.bytes());
        assert_eq!(
            a.bytes(),
            key.derive(b"record")
                .expect("a key should be derived")
                .bytes()
        );
    }

    #[test]
    fn a_keyed_hash_repeats_and_depends_on_the_key() {
        let key = DataKey::generate();
        assert_eq!(key.keyed_hash(b"orders"), key.keyed_hash(b"orders"));
        let other = DataKey::generate();
        assert_ne!(key.keyed_hash(b"orders"), other.keyed_hash(b"orders"));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_and_debug_hides_the_bytes() {
        assert_matches!(
            DataKey::from_bytes(&[0; 16]),
            Err(SecretError::Invalid { .. })
        );
        let key = DataKey::generate();
        assert_eq!(format!("{key:?}"), "DataKey(..)");
    }
}
