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

/// Extract the hash seed from a request body without full deserialization of
/// large payloads (base64 images/videos can be 100MB+).
pub fn seed_from_body(body: &[u8]) -> u64 {
    const PARSE_CAP: usize = 1 << 20; // 1 MiB
    if body.len() <= PARSE_CAP {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
            if let Some(seed) = seed_from_json(&v) {
                return fnv1a64(seed.as_bytes());
            }
        }
    }
    // Fallback: first 64 KiB of the raw body (deterministic, still sticky).
    let cap = body.len().min(64 * 1024);
    fnv1a64(&body[..cap])
}

/// First user message text (skips system/developer turns), else prompt/input.
fn seed_from_json(v: &serde_json::Value) -> Option<String> {
    if let Some(msgs) = v.get("messages").and_then(|m| m.as_array()) {
        for m in msgs {
            if m.get("role").and_then(|r| r.as_str()) == Some("user") {
                if let Some(text) = content_text(m.get("content")) {
                    if !text.is_empty() {
                        return Some(text);
                    }
                }
            }
        }
        // No user turn (e.g. tools-only): fall back to the whole message array.
        if let Some(first) = msgs.first() {
            return serde_json::to_string(first).ok();
        }
    }
    if let Some(p) = v.get("prompt").and_then(|p| p.as_str()) {
        return Some(p.to_string());
    }
    if let Some(i) = v.get("input").and_then(|i| i.as_str()) {
        return Some(i.to_string());
    }
    None
}

fn content_text(c: Option<&serde_json::Value>) -> Option<String> {
    match c? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(items) => {
            let mut out = String::new();
            for it in items {
                if it.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(t) = it.get("text").and_then(|t| t.as_str()) {
                        out.push_str(t);
                    }
                }
            }
            Some(out)
        }
        _ => None,
    }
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
