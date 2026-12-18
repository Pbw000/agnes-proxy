// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rotating-salt proof-of-work challenge.
//!
//! The primitive is a two-slot salt ring: `current` plus the `previous` slot, so
//! a client that fetched the salt just before a rotation still validates.
//! Rotation is **caller-driven** — [`RotatingChallenge::rotate`] is a plain
//! synchronous call, leaving the choice of timer to the caller.
//!
//! Everything is raw bytes: the salt is hashed as its big-endian `u64` and the
//! claim is the SHA-512 digest itself. No hex anywhere, so neither side pays for
//! an encode/decode round-trip and the comparison is a single byte-slice check.

use ring::digest::{Context, SHA512, SHA512_OUTPUT_LEN};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Length of the salt in bytes (a big-endian `u64`).
pub const SALT_LEN: usize = 8;

/// Length of the claim in bytes (a SHA-512 digest).
pub const CLAIM_LEN: usize = SHA512_OUTPUT_LEN;

/// Upper bound on the difficulty, in leading zero bits.
///
/// Caps the work a client can be asked to do. 14 bits is ~16k attempts at the
/// median, well within a browser's budget for a rate-limited account; the cap
/// exists so a corrupted or forged failure counter cannot demand an unsolvable
/// proof.
pub const MAX_DIFFICULTY: usize = 26;

/// Errors from challenge validation.
#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    /// The salt was neither the current nor the previous rotation.
    #[error("unknown salt")]
    InvalidSalt,
    /// The claim was not [`CLAIM_LEN`] bytes.
    #[error("malformed claim")]
    InvalidFormat,
    /// The claim did not carry enough leading zero bits.
    #[error("insufficient proof of work")]
    InsufficientWork,
    /// The recomputed hash did not match the claim.
    #[error("hash mismatch")]
    HashMismatch,
}

/// A type that can feed its canonical bytes into a running hash.
///
/// Implementors write their fields in a fixed order; the challenge appends the
/// salt afterwards, so both sides agree on the byte stream without an
/// intermediate buffer.
pub trait IntoHashContext {
    /// Update `hash` with this payload's canonical byte representation.
    fn update_hash(&self, hash: &mut Context);
}

/// A two-slot rotating salt.
#[derive(Debug)]
pub struct RotatingChallenge {
    current: AtomicU64,
    previous: AtomicU64,
}

impl Default for RotatingChallenge {
    fn default() -> Self {
        Self::new()
    }
}

impl RotatingChallenge {
    /// Seed both slots with independent random values.
    pub fn new() -> Self {
        Self {
            current: AtomicU64::new(rand::random()),
            previous: AtomicU64::new(rand::random()),
        }
    }

    /// The salt a client should currently use.
    pub fn current_salt(&self) -> u64 {
        self.current.load(Ordering::Relaxed)
    }

    /// The salt issued before the last rotation.
    pub fn previous_salt(&self) -> u64 {
        self.previous.load(Ordering::Relaxed)
    }

    /// Rotate: the current salt becomes the previous one and a fresh salt is
    /// minted.
    pub fn rotate(&self) {
        let old = self.current.swap(rand::random(), Ordering::Relaxed);
        self.previous.store(old, Ordering::Relaxed);
    }
}

/// A proof-of-work challenge over a rotating salt.
///
/// Cheap to clone: the salt ring is shared behind an [`Arc`], so a copy can be
/// moved into a rotation task while the original stays in the application
/// state.
///
/// The difficulty is a **runtime value**, supplied at validation time, so it can
/// be raised for an account that has been failing without restarting anything.
#[derive(Debug, Clone)]
pub struct Challenge {
    salt: Arc<RotatingChallenge>,
}

impl Default for Challenge {
    fn default() -> Self {
        Self::new()
    }
}

impl Challenge {
    /// Create a challenge with a fresh salt ring.
    pub fn new() -> Self {
        Self {
            salt: Arc::new(RotatingChallenge::new()),
        }
    }

    /// The salt a client should fetch before solving.
    pub fn current_salt(&self) -> u64 {
        self.salt.current_salt()
    }

    /// Rotate the salt ring.
    pub fn rotate(&self) {
        self.salt.rotate();
    }

    /// A handle to the salt ring that can be moved into a rotation task.
    pub fn salt_handle(&self) -> Arc<RotatingChallenge> {
        Arc::clone(&self.salt)
    }

    /// Validate a claim against the payload it was solved for.
    ///
    /// The claim must be `SHA512(payload || salt_be)` — the raw 64-byte digest,
    /// starting with `difficulty` zero **bits** — where `salt_be` is the salt's
    /// **big-endian** 8-byte encoding ([`SALT_LEN`]). No encoding is involved on
    /// either side.
    ///
    /// `difficulty` is bounded by [`MAX_DIFFICULTY`]; a larger value is treated
    /// as the cap so a forged high difficulty cannot make validation
    /// unreachable.
    pub fn validate<T: IntoHashContext>(
        &self,
        salt: u64,
        claim: &[u8],
        payload: &T,
        difficulty: usize,
    ) -> Result<(), ChallengeError> {
        if claim.len() != CLAIM_LEN {
            return Err(ChallengeError::InvalidFormat);
        }
        let needed = difficulty.min(MAX_DIFFICULTY);
        if !has_leading_zero_bits(claim, needed) {
            return Err(ChallengeError::InsufficientWork);
        }
        if salt != self.salt.current_salt() && salt != self.salt.previous_salt() {
            return Err(ChallengeError::InvalidSalt);
        }

        let mut hash = Context::new(&SHA512);
        payload.update_hash(&mut hash);
        hash.update(&salt.to_be_bytes());

        // The claim is public — the client computed and sent it — so there is
        // nothing to leak and a plain comparison suffices.
        if hash.finish().as_ref() != claim {
            return Err(ChallengeError::HashMismatch);
        }
        Ok(())
    }
}

/// Check whether `data` starts with at least `bits` leading zero bits.
fn has_leading_zero_bits(data: &[u8], bits: usize) -> bool {
    let mut remaining = bits;
    for &b in data {
        if remaining == 0 {
            return true;
        }
        if remaining >= 8 {
            if b != 0 {
                return false;
            }
            remaining -= 8;
        } else {
            let mask = 0xFFu8 << (8 - remaining);
            if b & mask != 0 {
                return false;
            }
            remaining = 0;
        }
    }
    remaining == 0
}
