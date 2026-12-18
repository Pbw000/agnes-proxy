// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keyed integrity primitives: HMAC-SHA256 tags over canonical byte strings.
//!
//! These are the building blocks for tamper-evident records. The threat they
//! address is an attacker who can freely rewrite the storage but does not hold
//! the MAC key, so a tag they cannot forge is the only thing that distinguishes
//! a genuine record from a forged one.
//!
//! Two properties matter and are easy to get wrong:
//!
//! * **Length prefixing.** Concatenating variable-length fields is ambiguous:
//!   `("ab", "c")` and `("a", "bc")` produce identical byte streams and would
//!   therefore share a tag. Every field is written as a 4-byte little-endian
//!   length followed by its bytes, which makes the encoding injective.
//!
//! * **Constant-time comparison.** A tag compared with `==` leaks its prefix
//!   through timing, which is enough to recover the expected tag byte by byte
//!   and therefore to forge one. Verification folds the difference over every
//!   byte with no early exit.
//!
//! Fields are fed **straight into the HMAC state** rather than accumulated in a
//! scratch buffer, so signing a record copies nothing but the final digest. The
//! output is an owned [`Digest`] rather than a bare array, so it travels through
//! the call graph without being copied field by field.

use ring::hmac;
use zeroize::ZeroizeOnDrop;

/// Length of a tag in bytes.
pub const TAG_LEN: usize = 32;

/// Errors from MAC operations.
#[derive(Debug, thiserror::Error)]
pub enum MacError {
    /// The tag did not match the expected value.
    #[error("mac mismatch")]
    Mismatch,
}

/// A 32-byte MAC tag.
///
/// Owning the bytes (rather than borrowing from the HMAC state) is what lets a
/// caller store, compare and return a tag without re-copying it.
/// Zeroized on drop so intermediate tags (e.g. derived subkeys) don't linger.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Digest([u8; TAG_LEN]);

impl Digest {
    /// Wrap existing bytes.
    pub fn from_bytes(bytes: [u8; TAG_LEN]) -> Self {
        Self(bytes)
    }

    /// Wrap a slice, which must be exactly [`TAG_LEN`] long.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    /// The raw tag bytes.
    pub fn as_bytes(&self) -> &[u8; TAG_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A tag is not secret — it is stored in plaintext — but it is derived
        // from credentials, so print it compactly rather than as a byte array.
        write!(f, "Digest({})", hex::encode(self.0))
    }
}

/// Constant-time comparison of two equal-length byte slices.
///
/// Folds every byte with no early exit, so the running time does not reveal the
/// length of a matching prefix.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// An HMAC-SHA256 signing key.
///
/// Wraps `ring::hmac::Key`, which stores its inner/outer `BlockContext`
/// inline (no heap allocation). On drop the entire struct memory is zeroed
/// via volatile write, wiping both block contexts.
///
/// [`Debug`] is redacted so a key cannot reach a log line.
#[derive(Clone)]
pub struct Mac {
    key: hmac::Key,
}

impl Drop for Mac {
    fn drop(&mut self) {
        // hmac::Key is two inline BlockContexts — no heap pointer to chase.
        // Volatile-zero the whole struct footprint to prevent key material from
        // lingering in freed memory.
        let len = std::mem::size_of_val(self);
        let ptr = self as *mut Self as *mut u8;
        // SAFETY: `ptr` points to `self` which is valid for `len` bytes (the entire
        // struct footprint). `write_bytes` writes zeros; no other references exist
        // since we are in `drop`. The subsequent compiler fence prevents the optimizer
        // from eliding this dead-store.
        unsafe { std::ptr::write_bytes(ptr, 0, len) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mac(<redacted>)")
    }
}

impl Mac {
    /// Build a key from raw bytes.
    pub fn new(key: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }

    /// Derive a domain-separated subkey.
    ///
    /// Distinct labels yield independent subkeys, so a tag minted for one
    /// purpose can never be accepted for another.
    pub fn derive(&self, label: &str) -> Self {
        Self::new(self.sign(label.as_bytes()).as_ref())
    }

    /// Sign `message`.
    pub fn sign(&self, message: &[u8]) -> Digest {
        let tag = hmac::sign(&self.key, message);
        Digest::from_slice(tag.as_ref()).expect("hmac tag is always TAG_LEN")
    }

    /// Verify `expected` in constant time.
    pub fn verify(&self, message: &[u8], expected: &[u8]) -> Result<(), MacError> {
        let actual = self.sign(message);
        if ct_eq(actual.as_ref(), expected) {
            Ok(())
        } else {
            Err(MacError::Mismatch)
        }
    }

    /// Begin a canonical encoding, fed directly into the HMAC state.
    pub fn begin(&self) -> MacInput {
        MacInput {
            hash: hmac::Context::with_key(&self.key),
        }
    }
}

/// A canonical byte string being signed.
///
/// Holds a live HMAC context rather than a scratch buffer, so each field is
/// absorbed once and nothing is staged in memory. Build one with [`Mac::begin`].
pub struct MacInput {
    hash: hmac::Context,
}

impl MacInput {
    /// Append a length-prefixed field.
    pub fn field(&mut self, bytes: &[u8]) -> &mut Self {
        self.hash.update(&(bytes.len() as u32).to_le_bytes());
        self.hash.update(bytes);
        self
    }

    /// Append a length-prefixed byte field.
    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.field(bytes)
    }

    /// Append a length-prefixed string field.
    pub fn str(&mut self, value: &str) -> &mut Self {
        self.field(value.as_bytes())
    }

    /// Append a fixed-width integer field.
    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.hash.update(&value.to_le_bytes());
        self
    }

    /// Append a single-byte flag.
    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.hash.update(&[u8::from(value)]);
        self
    }

    /// Finish, returning the tag.
    pub fn finish(self) -> Digest {
        let tag = self.hash.sign();
        Digest::from_slice(tag.as_ref()).expect("hmac tag is always TAG_LEN")
    }

    /// Finish and verify against `expected`, in constant time.
    pub fn verify(self, expected: &[u8]) -> Result<(), MacError> {
        let actual = self.finish();
        if ct_eq(actual.as_ref(), expected) {
            Ok(())
        } else {
            Err(MacError::Mismatch)
        }
    }
}

/// Encrypt a secret to a self-contained blob under `key`.
///
/// The 12-byte AEAD nonce is appended to the ciphertext, so the caller stores
/// one opaque value. ChaCha20-Poly1305 authenticates as well as encrypts, so a
/// blob edited by an attacker fails to open rather than decrypting to garbage.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
    let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
        .map_err(|_| SealError::InvalidKey)?;
    let key = ring::aead::LessSafeKey::new(unbound);
    let nonce_bytes: [u8; 12] = rand::random();
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);

    let mut out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut out)
        .map_err(|_| SealError::SealFailed)?;
    out.extend_from_slice(&nonce_bytes);
    Ok(out)
}

/// Open a blob produced by [`seal`], returning the plaintext.
pub fn open(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, SealError> {
    if blob.len() < 12 + 16 {
        return Err(SealError::TooShort);
    }
    let (body, nonce_bytes) = blob.split_at(blob.len() - 12);
    let nonce: [u8; 12] = nonce_bytes.try_into().map_err(|_| SealError::TooShort)?;

    let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
        .map_err(|_| SealError::InvalidKey)?;
    let key = ring::aead::LessSafeKey::new(unbound);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);

    let mut buf = body.to_vec();
    let plaintext = key
        .open_in_place(nonce, ring::aead::Aad::empty(), &mut buf)
        .map_err(|_| SealError::OpenFailed)?;
    Ok(plaintext.to_vec())
}

/// Errors from AEAD sealing.
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// The key was rejected.
    #[error("invalid aead key")]
    InvalidKey,
    /// Encryption failed.
    #[error("failed to seal")]
    SealFailed,
    /// The blob was too short to contain a nonce and tag.
    #[error("ciphertext too short")]
    TooShort,
    /// Decryption or authentication failed.
    #[error("failed to open")]
    OpenFailed,
}

/// The canonical encoding for the credential half of a record.
///
/// Covers the enable flag, the password-change timestamp and the password tag:
/// a middleware that must decide whether an account may authenticate needs to
/// trust `enabled`, an unsigned flag could be flipped with one `UPDATE`, and an
/// unsigned `pwd_ts` could be rolled forward to match a replayed token.
///
/// Kept as a free function so the layout is stated once and the writer and the
/// reader provably agree.
pub fn cred_input(
    mac: &Mac,
    user: &str,
    enabled: bool,
    pwd_ts: u64,
    pw_mac: &[u8],
) -> MacInput {
    let mut input = mac.begin();
    input.str(user).bool(enabled).u64(pwd_ts).raw(pw_mac);
    input
}

/// The canonical encoding for the policy half of a record.
///
/// Deliberately excludes `enabled`: that flag lives in the credential half, so
/// reading it does not require loading the (much larger) sealed secret.
pub fn policy_input(mac: &Mac, user: &str, otp_enabled: bool, enc_otp: &[u8]) -> MacInput {
    let mut input = mac.begin();
    input.str(user).bool(otp_enabled).raw(enc_otp);
    input
}
