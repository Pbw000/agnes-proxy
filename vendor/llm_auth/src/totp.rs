// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 6238 time-based one-time passwords (2FA).
//!
//! The primitive set is deliberately small: mint a secret, render an `otpauth`
//! URI for a QR code, verify a submitted code. Persisting the secret and
//! gating the login flow on success are the caller's responsibility.
//!
//! Verified against the RFC 6238 Appendix B test vectors.

use ring::hmac;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default time step, in seconds.
pub const DEFAULT_STEP: u64 = 30;

/// Default number of digits.
pub const DEFAULT_DIGITS: u32 = 6;

/// Default number of time steps tolerated in either direction (±1 step, i.e.
/// 90 seconds of clock drift).
pub const DEFAULT_SKEW: u64 = 1;

/// Length of a generated secret in bytes (160 bits, the RFC 4226 recommendation
/// for HMAC-SHA1).
pub const SECRET_LEN: usize = 20;

/// Hash algorithm backing the HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// HMAC-SHA1 — what every authenticator app assumes.
    #[default]
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

impl Algorithm {
    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }

    /// The `algorithm` parameter written into an `otpauth` URI. `SHA1` is the
    /// implicit default and is therefore omitted.
    fn uri_name(self) -> Option<&'static str> {
        match self {
            Self::Sha1 => None,
            Self::Sha256 => Some("SHA256"),
            Self::Sha512 => Some("SHA512"),
        }
    }
}

/// Errors from TOTP operations.
#[derive(Debug, thiserror::Error)]
pub enum TotpError {
    /// The secret was empty.
    #[error("secret must not be empty")]
    EmptySecret,
    /// The secret was not valid base32.
    #[error("secret is not valid base32")]
    InvalidBase32,
}

/// A generated TOTP secret.
///
/// The bytes are the raw key; [`Secret::base32`] is what gets shown to the user
/// (or embedded in a QR code). Keep the raw bytes — base32 is a transport
/// encoding, not the key itself.
#[derive(Clone)]
pub struct Secret {
    bytes: Vec<u8>,
    base32: String,
}

impl Secret {
    /// Generate a random [`SECRET_LEN`]-byte secret.
    pub fn random() -> Self {
        Self::from_bytes(&rand::random::<[u8; SECRET_LEN]>())
    }

    /// Wrap an existing raw key.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            base32: data_encoding::BASE32_NOPAD.encode(bytes),
        }
    }

    /// Parse a user-facing base32 secret (padding, case and whitespace
    /// insensitive).
    pub fn from_base32(encoded: &str) -> Result<Self, TotpError> {
        let cleaned: String = encoded
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let bytes = data_encoding::BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| TotpError::InvalidBase32)?;
        if bytes.is_empty() {
            return Err(TotpError::EmptySecret);
        }
        Ok(Self::from_bytes(&bytes))
    }

    /// The raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The unpadded upper-case base32 rendering.
    pub fn base32(&self) -> &str {
        &self.base32
    }

    /// Build the `otpauth://totp/...` URI an authenticator app scans, with the
    /// default SHA1 / 6 digits / 30 s parameters.
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> String {
        self.uri(issuer, account, Algorithm::Sha1, DEFAULT_DIGITS, DEFAULT_STEP)
    }

    /// Build the `otpauth` URI with explicit parameters.
    ///
    /// The label and issuer are percent-encoded; parameters equal to the
    /// defaults are omitted, matching what common authenticator apps emit.
    pub fn uri(
        &self,
        issuer: &str,
        account: &str,
        algorithm: Algorithm,
        digits: u32,
        step: u64,
    ) -> String {
        let mut uri = String::with_capacity(128);
        uri.push_str("otpauth://totp/");
        percent_encode_into(issuer, &mut uri);
        uri.push(':');
        percent_encode_into(account, &mut uri);
        uri.push_str("?secret=");
        uri.push_str(&self.base32);
        uri.push_str("&issuer=");
        percent_encode_into(issuer, &mut uri);
        if let Some(name) = algorithm.uri_name() {
            let _ = write!(uri, "&algorithm={name}");
        }
        if digits != DEFAULT_DIGITS {
            let _ = write!(uri, "&digits={digits}");
        }
        if step != DEFAULT_STEP {
            let _ = write!(uri, "&period={step}");
        }
        uri
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key material.
        f.debug_struct("Secret").field("base32", &"<redacted>").finish()
    }
}

/// Seconds since the Unix epoch, or `0` if the clock is before 1970.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Compute the code for an explicit Unix timestamp.
///
/// This is the RFC 6238 `TOTP(K, T)` function: `HOTP(K, floor(T / step))`.
pub fn totp_at(secret: &[u8], unix_secs: u64, step: u64, digits: u32) -> u32 {
    totp_at_with(secret, unix_secs, step, digits, Algorithm::Sha1)
}

/// Compute the code with an explicit algorithm.
pub fn totp_at_with(
    secret: &[u8],
    unix_secs: u64,
    step: u64,
    digits: u32,
    algorithm: Algorithm,
) -> u32 {
    let step = if step == 0 { DEFAULT_STEP } else { step };
    hotp(secret, unix_secs / step, digits, algorithm)
}

/// RFC 4226 HOTP.
fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: Algorithm) -> u32 {
    let mac = hmac::sign(
        &hmac::Key::new(algorithm.hmac(), secret),
        &counter.to_be_bytes(),
    );
    let digest = mac.as_ref();
    // Dynamic truncation: the low nibble of the last byte selects the offset.
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let code = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    code % 10u32.pow(digits)
}

/// Format `code` as a zero-padded `digits`-wide decimal string.
pub fn format_code(code: u32, digits: u32) -> String {
    format!("{code:0width$}", width = digits as usize)
}

/// Verify a submitted code against `now ± skew` steps.
///
/// Returns `false` for malformed input rather than a distinct error, so a
/// caller cannot distinguish "bad code" from "bad parameters".
pub fn verify(secret: &[u8], code: &str, now: u64, skew: u64) -> bool {
    verify_with(secret, code, now, skew, DEFAULT_STEP, DEFAULT_DIGITS)
}

/// Verify with explicit parameters.
pub fn verify_with(
    secret: &[u8],
    code: &str,
    now: u64,
    skew: u64,
    step: u64,
    digits: u32,
) -> bool {
    let step = if step == 0 { DEFAULT_STEP } else { step };
    let code = code.trim();
    if secret.is_empty()
        || code.len() != digits as usize
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    // Walk the accepted window without an early exit, so the number of
    // comparisons does not reveal which step matched.
    let mut matched = false;
    for offset in 0..=skew {
        for time in [now.saturating_sub(offset * step), now + offset * step] {
            let candidate = format_code(totp_at(secret, time, step, digits), digits);
            matched |= candidate == code;
        }
    }
    matched
}

/// Percent-encode everything outside the RFC 3986 unreserved set.
fn percent_encode_into(input: &str, out: &mut String) {
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}
