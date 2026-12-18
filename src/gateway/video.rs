//! Video task pins.
//!
//! `GET /agnesapi?video_id=…` is account-scoped upstream, so a poll must land
//! on the slot that created the task. `POST /v1/videos` is therefore the one
//! response whose body we buffer (≤256 KiB) — just enough to read the task id
//! — and the poll path pins to that slot.

use crate::app::AppState;
use crate::http;
use crate::peek;
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

/// video_id → (slot name, expiry). Bounded, pruned on overflow.
const PIN_CAP: usize = 50_000;
const PIN_TTL_SECS: u64 = 24 * 3600;
/// Larger create-responses are streamed instead of buffered (no pin).
const CAPTURE_CAP: u64 = 256 * 1024;

#[derive(Default)]
pub struct VideoPins {
    map: Mutex<HashMap<String, (Arc<str>, u64)>>,
}

impl VideoPins {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin(&self, video_id: String, slot: &str) {
        let mut map = self.map.lock();
        if map.len() >= PIN_CAP {
            let now = crate::time::now_secs();
            map.retain(|_, (_, exp)| *exp > now);
            if map.len() >= PIN_CAP {
                map.clear();
            }
        }
        map.insert(
            video_id,
            (Arc::from(slot), crate::time::now_secs() + PIN_TTL_SECS),
        );
    }

    pub fn get(&self, video_id: &str) -> Option<Arc<str>> {
        let map = self.map.lock();
        map.get(video_id)
            .and_then(|(slot, exp)| (*exp > crate::time::now_secs()).then(|| slot.clone()))
    }
}

/// Slot pinned for a poll target, when the task is known.
pub fn video_pin(st: &AppState, target: &str) -> Option<Arc<str>> {
    st.videos.get(&query_param(target, "video_id")?)
}

/// Buffer a small create-response, learn `video_id → slot`, then rebuild the
/// response byte-for-byte.
pub async fn pin_response(st: &AppState, slot_name: &str, resp: reqwest::Response) -> Response {
    if resp.content_length().unwrap_or(0) > CAPTURE_CAP {
        return crate::gateway::pass_through(resp);
    }
    let status = resp.status();
    let headers = http::forward_response_headers(resp.headers());
    let Ok(bytes) = resp.bytes().await else {
        return http::json_error(
            StatusCode::BAD_GATEWAY,
            "upstream video response read failed",
        );
    };
    if bytes.len() as u64 <= CAPTURE_CAP
        && let Some(video_id) = peek::video_id(&bytes).filter(|s| !s.is_empty())
    {
        st.videos.pin(video_id.to_string(), slot_name);
    }
    rebuild(status, headers, bytes)
}

fn rebuild(status: StatusCode, headers: axum::http::HeaderMap, bytes: bytes::Bytes) -> Response {
    let len = bytes.len();
    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        out.headers_mut().insert("content-length", v);
    }
    out
}

/// First value of `key` in the query string of `target`.
fn query_param(target: &str, key: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

/// Percent-decode a query value; `+` is a space.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
