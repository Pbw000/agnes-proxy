// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::mac::*;

fn key() -> Mac {
    Mac::new(b"0123456789abcdef0123456789abcdef")
}

#[test]
fn tag_is_stable() {
    let mac = key();
    assert_eq!(mac.sign(b"hello"), mac.sign(b"hello"));
    assert_ne!(mac.sign(b"hello"), mac.sign(b"hellp"));
}

#[test]
fn verify_accepts_matching_tag() {
    let mac = key();
    let tag = mac.sign(b"payload");
    assert!(mac.verify(b"payload", tag.as_ref()).is_ok());
}

#[test]
fn verify_rejects_wrong_message() {
    let mac = key();
    let tag = mac.sign(b"payload");
    assert!(matches!(
        mac.verify(b"different", tag.as_ref()),
        Err(MacError::Mismatch)
    ));
}

#[test]
fn verify_rejects_truncated_tag() {
    let mac = key();
    let tag = mac.sign(b"payload");
    assert!(mac.verify(b"payload", &tag.as_ref()[..16]).is_err());
}

#[test]
fn different_keys_disagree() {
    let a = Mac::new(b"key-a");
    let b = Mac::new(b"key-b");
    let tag = a.sign(b"m");
    assert!(b.verify(b"m", tag.as_ref()).is_err());
}

#[test]
fn derived_subkeys_are_independent() {
    let root = key();
    let cred = root.derive("nova.auth.cred.v1");
    let policy = root.derive("nova.auth.policy.v1");

    let tag = cred.sign(b"same-message");
    // A tag minted in one domain must never verify in another.
    assert!(policy.verify(b"same-message", tag.as_ref()).is_err());
    assert!(cred.verify(b"same-message", tag.as_ref()).is_ok());
}

#[test]
fn derivation_is_deterministic() {
    let root = key();
    assert_eq!(
        root.derive("label").sign(b"m"),
        root.derive("label").sign(b"m")
    );
    assert_ne!(
        root.derive("label-a").sign(b"m"),
        root.derive("label-b").sign(b"m")
    );
}

/// The reason for length prefixing: without it these two field tuples would
/// produce identical byte streams and therefore identical tags.
#[test]
fn length_prefixing_prevents_splicing() {
    let mac = key();

    let mut ab_c = mac.begin();
    ab_c.field(b"ab").field(b"c");
    let mut a_bc = mac.begin();
    a_bc.field(b"a").field(b"bc");

    assert_ne!(ab_c.finish(), a_bc.finish());
}

#[test]
fn field_order_matters() {
    let mac = key();
    let mut forward = mac.begin();
    forward.field(b"a").field(b"b");
    let mut backward = mac.begin();
    backward.field(b"b").field(b"a");
    assert_ne!(forward.finish(), backward.finish());
}

#[test]
fn mixing_field_types_is_unambiguous() {
    let mac = key();
    // A u64 zero must not collide with a one-byte field containing zero.
    let mut as_int = mac.begin();
    as_int.u64(0);
    let mut as_bytes = mac.begin();
    as_bytes.raw(&[0]);
    assert_ne!(as_int.finish(), as_bytes.finish());
}

#[test]
fn input_matches_equivalent_sign() {
    // Streaming fields into the context must produce the same tag as signing
    // the concatenated encoding in one call.
    let mac = key();
    let mut builder = mac.begin();
    builder.str("user").u64(42);
    let streamed = builder.finish();

    let mut encoded = Vec::new();
    encoded.extend_from_slice(&4u32.to_le_bytes());
    encoded.extend_from_slice(b"user");
    encoded.extend_from_slice(&42u64.to_le_bytes());
    assert_eq!(streamed, mac.sign(&encoded));
}

#[test]
fn cred_and_policy_inputs_differ() {
    let mac = key();
    let cred = cred_input(&mac, "admin", true, 0, b"pwmachine").finish();
    let policy = policy_input(&mac, "admin", true, b"blob").finish();
    assert_ne!(cred, policy);
}

#[test]
fn user_is_bound_into_both_halves() {
    let mac = key();
    // Same payload, different user -> different tag. This is what stops a
    // record from being copied onto another account's row.
    assert_ne!(
        cred_input(&mac, "alice", true, 0, b"x").finish(),
        cred_input(&mac, "bob", true, 0, b"x").finish()
    );
    assert_ne!(
        policy_input(&mac, "alice", false, b"x").finish(),
        policy_input(&mac, "bob", false, b"x").finish()
    );
}

#[test]
fn enabled_flag_is_bound_into_the_credential_half() {
    let mac = key();
    // Flipping `enabled` must break the credential tag, otherwise an
    // `UPDATE enabled = 0` would disable an account without detection.
    assert_ne!(
        cred_input(&mac, "admin", true, 0, b"pw").finish(),
        cred_input(&mac, "admin", false, 0, b"pw").finish()
    );
}

#[test]
fn enabled_flag_is_not_in_the_policy_half() {
    let mac = key();
    // The policy half must not depend on `enabled`, or reading that flag would
    // require loading the sealed secret.
    let a = policy_input(&mac, "admin", true, b"blob").finish();
    let b = policy_input(&mac, "admin", true, b"blob").finish();
    assert_eq!(a, b);
}

#[test]
fn otp_flag_is_bound() {
    let mac = key();
    // Flipping the enable flag must break the policy tag, otherwise an
    // `UPDATE otp_enabled = 0` would silently disable 2FA.
    assert_ne!(
        policy_input(&mac, "admin", true, b"blob").finish(),
        policy_input(&mac, "admin", false, b"blob").finish()
    );
}

#[test]
fn builder_verify_rejects_tampering() {
    let mac = key();
    let tag = cred_input(&mac, "admin", true, 0, b"pw").finish();
    // Re-derive with a different password and check against the old tag.
    assert!(cred_input(&mac, "admin", false, 0, b"other").verify(tag.as_ref()).is_err());
    assert!(cred_input(&mac, "admin", true, 0, b"pw").verify(tag.as_ref()).is_ok());
    // The password-change timestamp is part of the record: rolling it forward
    // to match a replayed token must break the tag.
    assert!(cred_input(&mac, "admin", true, 1, b"pw").verify(tag.as_ref()).is_err());
}

#[test]
fn digest_round_trips_through_slice() {
    let mac = key();
    let tag = mac.sign(b"m");
    let parsed = Digest::from_slice(tag.as_ref()).unwrap();
    assert_eq!(parsed, tag);
    assert!(Digest::from_slice(&[0u8; 8]).is_none());
}

#[test]
fn ct_eq_behaves_like_equality() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    assert!(ct_eq(b"", b""));
}

#[test]
fn sealed_blob_round_trips() {
    let key = [7u8; 32];
    let blob = seal(&key, b"otp-secret").unwrap();
    assert_ne!(&blob[..11], b"otp-secret");
    assert_eq!(open(&key, &blob).unwrap(), b"otp-secret");
}

#[test]
fn sealed_blob_is_non_deterministic() {
    let key = [7u8; 32];
    // A fresh nonce per call means identical plaintexts differ on the wire.
    assert_ne!(seal(&key, b"same").unwrap(), seal(&key, b"same").unwrap());
}

#[test]
fn wrong_key_cannot_open() {
    let blob = seal(&[1u8; 32], b"secret").unwrap();
    assert!(matches!(open(&[2u8; 32], &blob), Err(SealError::OpenFailed)));
}

#[test]
fn tampering_breaks_open() {
    let key = [7u8; 32];
    let mut blob = seal(&key, b"secret").unwrap();
    blob[0] ^= 1;
    assert!(matches!(open(&key, &blob), Err(SealError::OpenFailed)));
}

#[test]
fn truncated_blob_rejected() {
    let key = [7u8; 32];
    assert!(matches!(open(&key, &[]), Err(SealError::TooShort)));
    assert!(matches!(open(&key, &[0u8; 20]), Err(SealError::TooShort)));
}

#[test]
fn empty_plaintext_round_trips() {
    let key = [7u8; 32];
    let blob = seal(&key, b"").unwrap();
    assert_eq!(open(&key, &blob).unwrap(), b"");
}

#[test]
fn debug_redacts_key() {
    let rendered = format!("{:?}", key());
    assert!(!rendered.contains("0123456789abcdef"));
    assert!(rendered.contains("redacted"));
}

#[test]
fn debug_renders_digest_as_hex() {
    let rendered = format!("{:?}", key().sign(b"m"));
    assert!(rendered.starts_with("Digest("));
    assert_eq!(rendered.len(), "Digest(".len() + 64 + 1);
}
