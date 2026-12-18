//! Inline image handling for stored conversations.
//!
//! * New `data:` URLs of the current request are content-addressed into the
//!   blob store and the stored item list keeps a `agnesproxy://blob/<sha>` ref.
//! * History refs are materialised back into data URLs only for the outgoing
//!   chat request; the stored list is never rewritten again.
//! * Reads (`GET /v1/responses/{id}` and `input_items`) inline the blobs so a
//!   client never sees a ref.

use super::request::ItemHead;
use super::request::PartHead;
use super::translate::{is_message, str_borrowed};
use crate::app::AppState;
use crate::blobs::BLOB_PREFIX;
use memchr::memmem;
use serde_json::value::RawValue;
use std::borrow::Cow;

/// Inline payloads at least this big are moved to the blob store.
pub const IMG_DEDUPE_MIN: usize = 4096; // bytes — 4 KiB

/// Resolved form of one image occurrence, produced in walk order so the build
/// pass can consume it without a key map.
pub enum Resolved<'a> {
    /// Emit this data URL (blob payload).
    Text(Cow<'a, str>),
    /// Leave the value exactly as it arrived.
    Raw,
}

pub enum ImgKind<'a> {
    /// Inline data URL worth deduplicating.
    Inline,
    /// `agnesproxy://blob/<sha>` reference.
    Blob(&'a str),
    /// Anything else (http URL, short data URL).
    Keep,
}

/// `body` is passed so only payloads living in the *current* request can be
/// deduplicated: a data URL that came out of stored history is not ours to
/// rewrite.
pub fn classify_image<'a>(url: &'a str, body: &[u8]) -> ImgKind<'a> {
    if let Some(sha) = url.strip_prefix(BLOB_PREFIX) {
        return ImgKind::Blob(sha);
    }
    if url.len() >= IMG_DEDUPE_MIN && url.starts_with("data:") {
        let p = url.as_ptr() as usize;
        let base = body.as_ptr() as usize;
        if p >= base && p + url.len() <= base + body.len() {
            return ImgKind::Inline;
        }
    }
    ImgKind::Keep
}

/// Walk every image URL of every message item in a fixed order, so the resolve
/// pass and the build pass stay aligned without a key map.
pub fn for_each_image<'a>(items: &[&'a RawValue], mut f: impl FnMut(&'a str)) {
    for raw in items {
        let Ok(item) = serde_json::from_str::<ItemHead<'a>>(raw.get()) else {
            continue;
        };
        if !is_message(item.ty.as_deref()) {
            continue;
        }
        let Some(content) = item.content else {
            continue;
        };
        if content.get().as_bytes().first() != Some(&b'[') {
            continue;
        }
        let Ok(parts) = serde_json::from_str::<Vec<PartHead<'a>>>(content.get()) else {
            continue;
        };
        for p in parts {
            if p.ty.as_deref() != Some("input_image") {
                continue;
            }
            if let Some(url) = p.image_url.and_then(str_borrowed) {
                f(url);
            }
        }
    }
}

/// Copy `buf`, replacing the given byte ranges with their refs.
pub fn rewrite_spans(buf: &[u8], spans: &[(usize, usize, &str)]) -> Vec<u8> {
    if spans.is_empty() {
        return buf.to_vec();
    }
    let mut sorted: Vec<&(usize, usize, &str)> = spans.iter().collect();
    sorted.sort_unstable_by_key(|(o, _, _)| *o);
    let extra: usize = sorted
        .iter()
        .map(|(_, l, r)| r.len().saturating_sub(*l))
        .sum();
    let mut out = Vec::with_capacity(buf.len() + extra);
    let mut pos = 0usize;
    for (off, len, rep) in sorted {
        let end = (*off).min(buf.len());
        if end > pos {
            out.extend_from_slice(&buf[pos..end]);
        }
        out.extend_from_slice(rep.as_bytes());
        pos = (off + len).min(buf.len());
    }
    out.extend_from_slice(&buf[pos..]);
    out
}

/// Re-serialise the new items (raw slices, comma separated) with image refs
/// spliced in. Item bodies stay byte-for-byte.
pub fn rewrite_items(body: &[u8], items: &[&RawValue], spans: &[(usize, usize, &str)]) -> String {
    let base = body.as_ptr() as usize;
    let mut out = String::with_capacity(body.len());
    out.push('[');
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let raw = it.get();
        let off = raw.as_ptr() as usize - base;
        let end = off + raw.len();
        let local: Vec<(usize, usize, &str)> = spans
            .iter()
            .filter(|(o, l, _)| *o >= off && o + l <= end)
            .map(|(o, l, r)| (o - off, *l, *r))
            .collect();
        out.push_str(&String::from_utf8_lossy(&rewrite_spans(
            raw.as_bytes(),
            &local,
        )));
    }
    out.push(']');
    out
}

/// Replace every blob ref of a stored item list with its data URL.
pub async fn inline_blobs(st: &AppState, items_json: &str) -> Vec<u8> {
    let buf = items_json.as_bytes();
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut shas: Vec<&str> = Vec::new();
    for m in memmem::find_iter(buf, BLOB_PREFIX.as_bytes()) {
        let start = m + BLOB_PREFIX.len();
        let end = start
            + buf[start..]
                .iter()
                .position(|&c| !c.is_ascii_hexdigit())
                .unwrap_or(buf.len() - start);
        if end > start {
            spans.push((m, end - m, &items_json[start..end]));
            shas.push(&items_json[start..end]);
        }
    }
    if spans.is_empty() {
        return buf.to_vec();
    }
    let loaded = st.blobs.load_many(&shas).await;
    let replaced: Vec<(usize, usize, &str)> = spans
        .iter()
        .map(|(o, l, sha)| (*o, *l, loaded.get(*sha).map(|s| s.as_str()).unwrap_or(*sha)))
        .collect();
    rewrite_spans(buf, &replaced)
}

/// Join two JSON arrays of items without re-encoding either.
pub fn splice_items(prev: &str, new: &str) -> String {
    let p = prev.trim();
    let n = new.trim();
    let p_empty = p.is_empty() || p == "[]";
    let n_empty = n.is_empty() || n == "[]";
    match (p_empty, n_empty) {
        (_, true) => {
            if p_empty {
                "[]".to_string()
            } else {
                p.to_string()
            }
        }
        (true, false) => n.to_string(),
        (false, false) => {
            let mut s = String::with_capacity(p.len() + n.len());
            s.push_str(&p[..p.len() - 1]);
            s.push(',');
            s.push_str(&n[1..]);
            s
        }
    }
}

/// Turn a dedupe span list plus their refs into rewrite spans.
pub fn ref_spans<'a>(spans: &[(usize, usize)], refs: &'a [String]) -> Vec<(usize, usize, &'a str)> {
    spans
        .iter()
        .zip(refs.iter())
        .map(|((off, len), r)| (*off, *len, r.as_str()))
        .collect()
}
