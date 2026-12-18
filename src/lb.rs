//! Deterministic slot selection.
//!
//! Requirement: hash of the first user message picks a slot; if that slot is
//! marked (rate-limited / quota-exhausted / invalid) the *same* hash is probed
//! forward (h+1, h+2, ...) until an unmarked slot is found. Deterministic per
//! prompt, sticky across turns of the same conversation.

use crate::state::{Slot, SlotStatus};
use std::sync::Arc;

/// FNV-1a 64-bit. Zero dependency, good enough for bucket selection.
#[inline]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Walk the ring starting at `h % n`, skipping unavailable slots.
/// Returns `(slot, probe_count)`; `probe_count == 0` means the hash's home slot.
pub fn pick(slots: &[Arc<Slot>], h: u64) -> Option<(Arc<Slot>, usize)> {
    let n = slots.len();
    if n == 0 {
        return None;
    }
    let start = (h % n as u64) as usize;
    for i in 0..n {
        let s = &slots[(start + i) % n];
        if s.is_available() {
            return Some((s.clone(), i));
        }
    }
    None
}

/// Extract the hash seed from a request body without building a JSON tree.
///
/// The peek borrows the first user message text straight out of the request
/// buffer (see [`crate::peek`]), so a body carrying base64 images costs no
/// allocation here. Bodies above the cap fall back to hashing the first
/// 64 KiB, which stays deterministic (and sticky) for the same payload.
pub fn seed_from_body(body: &[u8]) -> u64 {
    const PARSE_CAP: usize = 1 << 20; // 1 MiB
    if body.len() <= PARSE_CAP {
        if let Some(text) = crate::peek::first_user_text(body) {
            return fnv1a64(text.as_bytes());
        }
    }
    let cap = body.len().min(64 * 1024);
    fnv1a64(&body[..cap])
}

/// Debug helper: what statuses look like from the selector's view.
#[allow(dead_code)]
pub fn describe(slots: &[Arc<Slot>]) -> Vec<(String, &'static str)> {
    slots
        .iter()
        .map(|s| {
            let st = match s.status() {
                SlotStatus::Healthy => "healthy",
                SlotStatus::Cooling => "cooling",
                SlotStatus::Exhausted => "exhausted",
                SlotStatus::Invalid => "invalid",
            };
            (s.name.clone(), st)
        })
        .collect()
}
