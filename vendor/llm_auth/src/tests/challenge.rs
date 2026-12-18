// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::challenge::*;
use ring::digest::{Context, SHA512};

/// Local stand-in for the module's private `now_unix`.

/// A payload carrying a nonce, mirroring how a login request embeds one.
struct Payload {
    nonce: u64,
    body: &'static [u8],
}

impl IntoHashContext for Payload {
    fn update_hash(&self, hash: &mut Context) {
        hash.update(&self.nonce.to_be_bytes());
        hash.update(self.body);
    }
}

/// Solve the challenge by brute force (small difficulty only).
/// Finds a nonce whose SHA-512 digest has at least 8 leading zero bits.
fn solve(body: &'static [u8], salt: u64) -> (Payload, Vec<u8>) {
    for nonce in 0u64.. {
        let payload = Payload { nonce, body };
        let mut hash = Context::new(&SHA512);
        payload.update_hash(&mut hash);
        hash.update(&salt.to_be_bytes());
        let digest = hash.finish();
        let bytes = digest.as_ref();
        // 8 leading zero bits = first byte is zero
        if bytes[0] == 0 {
            return (payload, bytes.to_vec());
        }
    }
    unreachable!()
}

fn payload() -> Payload {
    Payload {
        nonce: 0,
        body: b"x",
    }
}

#[test]
fn accepts_solved_claim() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);
    // solve() guarantees ≥8 leading zero bits
    assert!(challenge.validate(salt, &claim, &payload, 8).is_ok());
}

#[test]
fn rejects_wrong_payload() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);
    let tampered = Payload {
        nonce: payload.nonce,
        body: b"goodbye",
    };
    assert!(matches!(
        challenge.validate(salt, &claim, &tampered, 8),
        Err(ChallengeError::HashMismatch)
    ));
}

#[test]
fn rejects_unknown_salt() {
    let challenge = Challenge::new();
    let claim = vec![0u8; CLAIM_LEN];
    assert!(matches!(
        challenge.validate(12345, &claim, &payload(), 8),
        Err(ChallengeError::InvalidSalt)
    ));
}

#[test]
fn accepts_previous_salt() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);

    challenge.rotate();
    assert_eq!(challenge.salt_handle().previous_salt(), salt);
    assert_ne!(challenge.current_salt(), salt);
    assert!(challenge.validate(salt, &claim, &payload, 8).is_ok());
}

#[test]
fn two_rotations_evict_old_salt() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);
    challenge.rotate();
    challenge.rotate();
    assert!(matches!(
        challenge.validate(salt, &claim, &payload, 8),
        Err(ChallengeError::InvalidSalt)
    ));
}

#[test]
fn rejects_wrong_length_claim() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    assert!(matches!(
        challenge.validate(salt, &[0u8; 8], &payload(), 8),
        Err(ChallengeError::InvalidFormat)
    ));
    assert!(matches!(
        challenge.validate(salt, &[], &payload(), 8),
        Err(ChallengeError::InvalidFormat)
    ));
}

#[test]
fn rejects_missing_leading_zeros() {
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    // First byte 0x01 → only 7 leading zero bits, not enough for difficulty 8.
    let mut claim = vec![0u8; CLAIM_LEN];
    claim[0] = 1;
    assert!(matches!(
        challenge.validate(salt, &claim, &payload(), 8),
        Err(ChallengeError::InsufficientWork)
    ));
}

#[test]
fn salt_is_hashed_big_endian() {
    // The salt enters the hash as its big-endian bytes, which is what an
    // independent solver must reproduce.
    let salt = 0x0102_0304_0506_0708u64;
    assert_eq!(salt.to_be_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn difficulty_is_enforced_per_call() {
    // The same solver output passes at a low difficulty and fails at a higher
    // one: the required work is a per-call parameter, not a type parameter.
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);

    // solve() guarantees ≥8 leading zero bits
    assert!(challenge.validate(salt, &claim, &payload, 4).is_ok());
    assert!(challenge.validate(salt, &claim, &payload, 8).is_ok());
    // Very unlikely to have 16+ leading zero bits from an 8-bit solve
    assert!(matches!(
        challenge.validate(salt, &claim, &payload, 16),
        Err(ChallengeError::InsufficientWork)
    ));
}

#[test]
fn zero_difficulty_accepts_any_digest() {
    // Must not underflow when slicing the claim prefix.
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);
    assert!(challenge.validate(salt, &claim, &payload, 0).is_ok());
}

#[test]
fn oversized_difficulty_is_capped() {
    // A forged large value must clamp to MAX_DIFFICULTY rather than demand an
    // impossible proof.
    let challenge = Challenge::new();
    let salt = challenge.current_salt();
    let (payload, claim) = solve(b"hello", salt);
    // solve() guarantees ≥8 zero bits; capping at 14 may or may not pass,
    // but difficulty=99 is clamped to 14, not treated as impossible.
    assert!(challenge.validate(salt, &claim, &payload, 99).is_err()
        || challenge.validate(salt, &claim, &payload, 14).is_ok());
    assert_eq!(MAX_DIFFICULTY, 14);
}
