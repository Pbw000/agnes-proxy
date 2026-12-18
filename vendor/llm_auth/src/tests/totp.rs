// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::totp::*;

/// RFC 6238 Appendix B: secret is ASCII "12345678901234567890".
const RFC_SECRET: &[u8] = b"12345678901234567890";

fn code_at(t: u64) -> String {
    format_code(totp_at(RFC_SECRET, t, DEFAULT_STEP, DEFAULT_DIGITS), DEFAULT_DIGITS)
}

#[test]
fn rfc6238_sha1_vectors() {
    // (unix time, expected 8-digit code)
    let vectors = [
        (59u64, 94287082u32),
        (1_111_111_109, 7081804),
        (1_111_111_111, 14050471),
        (1_234_567_890, 89005924),
        (2_000_000_000, 69279037),
        (20_000_000_000, 65353130),
    ];
    for (t, expected) in vectors {
        assert_eq!(
            totp_at_with(RFC_SECRET, t, 30, 8, Algorithm::Sha1),
            expected,
            "vector t={t}"
        );
    }
}

#[test]
fn rfc6238_sha256_vectors() {
    // Appendix B uses a 32-byte key for SHA256.
    let secret = b"12345678901234567890123456789012";
    let vectors = [
        (59u64, 46119246u32),
        (1_111_111_109, 68084774),
        (2_000_000_000, 90698825),
    ];
    for (t, expected) in vectors {
        assert_eq!(
            totp_at_with(secret, t, 30, 8, Algorithm::Sha256),
            expected,
            "vector t={t}"
        );
    }
}

#[test]
fn rfc6238_sha512_vectors() {
    let secret = b"1234567890123456789012345678901234567890123456789012345678901234";
    let vectors = [
        (59u64, 90693936u32),
        (1_111_111_109, 25091201),
        (2_000_000_000, 38618901),
    ];
    for (t, expected) in vectors {
        assert_eq!(
            totp_at_with(secret, t, 30, 8, Algorithm::Sha512),
            expected,
            "vector t={t}"
        );
    }
}

#[test]
fn format_code_zero_pads() {
    assert_eq!(format_code(1, 6), "000001");
    assert_eq!(format_code(0, 6), "000000");
    assert_eq!(format_code(123456, 6), "123456");
    assert_eq!(format_code(5, 8), "00000005");
}

#[test]
fn verify_accepts_same_step() {
    assert!(verify(RFC_SECRET, &code_at(59), 59, 0));
}

#[test]
fn verify_tolerates_skew() {
    let now = 1_000_000u64;
    for t in [now - DEFAULT_STEP, now, now + DEFAULT_STEP] {
        assert!(
            verify(RFC_SECRET, &code_at(t), now, DEFAULT_SKEW),
            "skew should accept the code for t={t}"
        );
    }
}

#[test]
fn verify_rejects_outside_skew() {
    let now = 1_000_000u64;
    assert!(!verify(RFC_SECRET, &code_at(now + 600), now, 1));
}

#[test]
fn verify_rejects_malformed() {
    assert!(!verify(RFC_SECRET, "", now_unix(), 1));
    assert!(!verify(RFC_SECRET, "abcdef", now_unix(), 1));
    assert!(!verify(RFC_SECRET, "12345", now_unix(), 1));
    assert!(!verify(RFC_SECRET, "1234567", now_unix(), 1));
    assert!(!verify(b"", "123456", now_unix(), 1));
}

#[test]
fn verify_ignores_surrounding_whitespace() {
    let now = 59u64;
    let code = code_at(now);
    assert!(verify(RFC_SECRET, &format!(" {code} "), now, 0));
}

#[test]
fn secret_base32_round_trip() {
    let secret = Secret::from_bytes(RFC_SECRET);
    let decoded = Secret::from_base32(secret.base32()).unwrap();
    assert_eq!(decoded.as_bytes(), RFC_SECRET);
    // Lower-case, padded and whitespace-separated input is accepted.
    let padded = format!("  {}====== ", secret.base32().to_ascii_lowercase());
    assert_eq!(Secret::from_base32(&padded).unwrap().as_bytes(), RFC_SECRET);
}

#[test]
fn empty_secret_rejected() {
    assert!(matches!(
        Secret::from_base32(""),
        Err(TotpError::EmptySecret)
    ));
    assert!(matches!(
        Secret::from_base32("===="),
        Err(TotpError::EmptySecret)
    ));
}

#[test]
fn invalid_base32_rejected() {
    assert!(matches!(
        Secret::from_base32("0189!!"),
        Err(TotpError::InvalidBase32)
    ));
}

#[test]
fn random_secret_is_usable() {
    let secret = Secret::random();
    assert_eq!(secret.as_bytes().len(), SECRET_LEN);
    let now = now_unix();
    let code = format_code(
        totp_at(secret.as_bytes(), now, DEFAULT_STEP, DEFAULT_DIGITS),
        DEFAULT_DIGITS,
    );
    assert!(verify(secret.as_bytes(), &code, now, DEFAULT_SKEW));
}

#[test]
fn otpauth_uri_shape() {
    let secret = Secret::from_base32("JBSWY3DPEHPK3PXP").unwrap();
    let uri = secret.otpauth_uri("Nova Agent", "admin@example.com");
    assert!(uri.starts_with("otpauth://totp/Nova%20Agent:admin%40example.com?"));
    assert!(uri.contains("secret=JBSWY3DPEHPK3PXP"));
    assert!(uri.contains("issuer=Nova%20Agent"));
    // SHA1/6/30 are defaults and are omitted.
    assert!(!uri.contains("algorithm="));
    assert!(!uri.contains("digits="));
    assert!(!uri.contains("period="));
}

#[test]
fn otpauth_uri_explicit_params() {
    let secret = Secret::from_base32("JBSWY3DPEHPK3PXP").unwrap();
    let uri = secret.uri("Iss", "acct", Algorithm::Sha256, 8, 60);
    assert!(uri.contains("algorithm=SHA256"));
    assert!(uri.contains("digits=8"));
    assert!(uri.contains("period=60"));
}

#[test]
fn percent_encoding_handles_utf8() {
    let secret = Secret::from_base32("JBSWY3DPEHPK3PXP").unwrap();
    let uri = secret.otpauth_uri("应用", "acct");
    assert!(uri.contains("issuer=%E5%BA%94%E7%94%A8"), "got {uri}");
}

#[test]
fn debug_does_not_leak_secret() {
    let rendered = format!("{:?}", Secret::from_base32("JBSWY3DPEHPK3PXP").unwrap());
    assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
    assert!(rendered.contains("redacted"));
}

#[test]
fn leading_zeros_preserved() {
    // A code whose numeric value has fewer digits than requested must compare
    // equal to its zero-padded form.
    let (t, code) = (0..2000u64)
        .find_map(|t| {
            let code = totp_at(RFC_SECRET, t * DEFAULT_STEP, DEFAULT_STEP, DEFAULT_DIGITS);
            (code < 100_000).then_some((t, code))
        })
        .expect("a 6-digit code with a leading zero should exist");
    let s = format_code(code, DEFAULT_DIGITS);
    assert!(s.starts_with('0'));
    assert!(verify(RFC_SECRET, &s, t * DEFAULT_STEP, 0));
}

#[test]
fn zero_step_falls_back_to_default() {
    let now = 59u64;
    assert_eq!(
        totp_at(RFC_SECRET, now, 0, DEFAULT_DIGITS),
        totp_at(RFC_SECRET, now, DEFAULT_STEP, DEFAULT_DIGITS)
    );
}
