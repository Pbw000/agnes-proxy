// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stateless authentication primitives.
//!
//! This crate deliberately contains **only** primitives. It does not own a
//! database, an HTTP framework, a middleware layer or an async runtime — the
//! caller decides how credentials are stored, how requests are routed and how
//! rotation is scheduled.
//!
//! | Module | Responsibility |
//! |--------|----------------|
//! | [`mac`] | Keyed HMAC-SHA256 tags, canonical encoding, AEAD sealing |
//! | [`jwt`] | HS512 JWT sign / verify on `ring::hmac`; `exp` validated with 60s leeway |
//! | [`totp`] | RFC 6238 TOTP (2FA) — secret generation, verification, otpauth URL |
//! | [`challenge`] | Rotating-salt proof-of-work challenge (raw bytes, no encoding) |
//!
//! The crate is synchronous, dependency-light and free of global state. The
//! caller owns storage, transport and task scheduling.
//!
//! There is deliberately no password-hashing module. Credentials are stored as
//! keyed tags ([`mac`]), which is strictly stronger against a stolen database:
//! a salted hash can be attacked offline, a keyed tag cannot be tested at all
//! without the key.
//!
//! # Example
//!
//! ```
//! use llm_auth::{challenge, jwt, mac, totp};
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Serialize, Deserialize)]
//! struct Principal {
//!     username: String,
//! }
//!
//! // 1. Hash a password for storage. The tag is keyed, so a stolen database
//! //    yields nothing an attacker can test a guess against offline.
//! let mac = mac::Mac::new(b"credential-root-key");
//! let stored = mac.sign(b"hunter2");
//! assert!(mac.verify(b"hunter2", stored.as_ref()).is_ok());
//! assert!(mac.verify(b"wrong", stored.as_ref()).is_err());
//!
//! // 2. Issue a JWT. `exp` is carried in the standard claims and checked by
//! //    the verifier, so the caller never inspects it by hand.
//! let key = [0u8; 128];
//! let token = jwt::generate_token(
//!     Principal { username: "admin".into() },
//!     &key,
//!     3600,
//! )
//! .unwrap();
//! let principal: Principal = jwt::verify_token(&token, &key).unwrap();
//! assert_eq!(principal.username, "admin");
//!
//! // 3. 2FA: mint a secret, build the QR URI, verify a submitted code.
//! let secret = totp::Secret::random();
//! assert!(secret.otpauth_uri("Nova", "admin").starts_with("otpauth://totp/"));
//! let now = totp::now_unix();
//! let code = totp::totp_at(secret.as_bytes(), now, totp::DEFAULT_STEP, totp::DEFAULT_DIGITS);
//! assert!(totp::verify(secret.as_bytes(), &format!("{code:06}"), now, totp::DEFAULT_SKEW));
//!
//! // 4. Proof of work with a runtime difficulty, and a caller-driven rotation.
//! let pow = challenge::Challenge::new();
//! let _salt = pow.current_salt();
//! pow.rotate();
//! ```

pub mod challenge;
pub mod jwt;
pub mod mac;
pub mod totp;

#[cfg(test)]
mod tests;
