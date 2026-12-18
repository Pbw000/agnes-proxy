//! AgnesProxy — a low-latency, multi-tenant gateway in front of the Agnes AI
//! API (chat, images, video) with deterministic prompt-hash slot balancing.
//!
//! # Architecture
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`config`] | TOML + environment configuration, typed and validated |
//! | [`app`] | Runtime composition: state, router, bootstrap, shutdown |
//! | [`gateway`] | Byte-for-byte `/v1/*` forwarding, slot retry/marking, video pins |
//! | [`responses`] | OpenAI Responses API translated onto chat/completions |
//! | [`slots`] | Upstream key ring, state machine, deterministic selection |
//! | [`users`] | Gateway keys (sha256-addressed), per-key RPM window |
//! | [`store`] | SQLite persistence and the single-writer log/history actor |
//! | [`guard`] | Per-IP brute-force ladder (Bloom ring + flip blacklist + PoW) |
//! | [`blobs`] | Content-addressed inline image payloads |
//! | [`admin`] | Console API, session auth and the embedded web UI |
//! | [`crypto`] | Master key, AEAD sealing, admin password tags |
//! | [`http`] | Response helpers and header policy |
//!
//! Every hot path is zero-copy where the protocol allows it: forwarded request
//! and response bodies are `Bytes`/streams that are never re-serialised, and
//! the Responses translation layer borrows from the request buffer.

pub mod admin;
pub mod app;
pub mod blobs;
pub mod config;
pub mod crypto;
pub mod error;
pub mod gateway;
pub mod guard;
pub mod http;
pub mod peek;
pub mod responses;
pub mod slots;
pub mod sse;
pub mod store;
pub mod time;
pub mod users;
