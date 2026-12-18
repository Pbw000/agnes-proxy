//! The forwarding core.
//!
//! Pure proxy semantics: the request body is forwarded byte-for-byte, the
//! response is piped through untouched (SSE included). The only things we do
//! with the payload are:
//!   * a read-only peek at the request body to derive the slot hash + model
//!     name for logging;
//!   * a small buffered read of `POST /v1/videos` responses to learn the
//!     `video_id -> slot` mapping (video polling is account-scoped upstream,
//!     so the poll request must land on the same key).
//!
//! [`forward`] is shared with the Responses API front-end (`/v1/responses`),
//! which translates its payload to a chat/completions request and reuses the
//! same slot selection, retry and marking loop.

use crate::lb;
use crate::state::{AppState, Slot, User, now_secs};
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// video_id -> slot pins kept in memory.
const VIDEO_PIN_CAP: usize = 50_000;
const VIDEO_PIN_TTL: u64 = 24 * 3600;

pub async fn proxy(State(st): State<AppState>, req: Request) -> Response {
    let t0 = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    let Some(user) = authenticate(&st, req.headers()) else {
        return json_err(401, "invalid proxy api key");
    };
    if let Some(resp) = rpm_gate(&user) {
        return resp;
    }

    let (parts, body) = req.into_parts();
    let body = match to_bytes(body, st.cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => return json_err(413, "request body too large"),
    };
    let seed = if body.is_empty() {
        lb::fnv1a64(format!("{path}{query}").as_bytes())
    } else {
        lb::seed_from_body(&body)
    };
    let model = peek_model(&body);

    // Video polling is account-scoped: pin to the slot that created the task.
    let pinned: Option<String> = if path.starts_with("/agnesapi") {
        query_param(&query, "video_id").and_then(|vid| {
            let m = st.video_slots.lock();
            m.get(&vid).map(|(slot, _)| slot.clone())
        })
    } else {
        None
    };

    match forward(
        &st,
        &user,
        method.clone(),
        &path,
        &query,
        &parts.headers,
        body,
        seed,
        &model,
        pinned.as_deref(),
        &path,
        t0,
    )
    .await
    {
        Ok(f) => {
            // Learn video_id -> slot while the body is small.
            if method == Method::POST && path == "/v1/videos" && f.code < 300 {
                match maybe_pin_video(&st, &f.slot.name, f.resp).await {
                    Ok(resp) => resp,
                    Err(resp) => pass_through(resp),
                }
            } else {
                pass_through(f.resp)
            }
        }
        Err(resp) => resp,
    }
}

/// A live upstream response plus the slot that produced it.
pub struct Forward {
    pub resp: reqwest::Response,
    pub slot: Arc<Slot>,
    pub code: u16,
}

/// Slot selection + retry + marking loop, shared by the byte-for-byte proxy
/// and the Responses API front-end.
///
/// Returns `Err(response)` with a client-facing JSON error once every attempt
/// failed (all slots unavailable, or `max_retries` marked responses).
/// A `2xx`/`4xx` that is *not* a slot-marking code (401/402/403/429) is
/// returned as `Ok` so the caller can decide what to do with it.
#[allow(clippy::too_many_arguments)]
pub async fn forward(
    st: &AppState,
    user: &User,
    method: Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: Bytes,
    seed: u64,
    model: &str,
    pinned: Option<&str>,
    log_path: &str,
    t0: Instant,
) -> Result<Forward, Response> {
    let url = format!("{}{}{}", st.cfg.upstream, path, query);

    let mut fwd = HeaderMap::new();
    for (k, v) in headers.iter() {
        let name = k.as_str();
        if HOP_BY_HOP.contains(&name)
            || name == "authorization"
            || name == "x-api-key"
            || name == "x-admin-token"
        {
            continue;
        }
        fwd.insert(k.clone(), v.clone());
    }

    let max_tries = st.cfg.max_retries.max(1);
    let mut last_err = String::from("no slot available");
    let mut last_status = 503u16;

    for attempt in 0..max_tries {
        let Some((slot, probe)) = pick_slot(st, pinned, seed) else {
            last_err = "all slots unavailable (exhausted / invalid / cooling)".into();
            last_status = 503;
            break;
        };
        if probe > 0 {
            slot.probe_hits.fetch_add(1, Ordering::Relaxed);
        }
        slot.inflight.fetch_add(1, Ordering::Relaxed);

        let mut req_builder = st
            .client
            .request(method.clone(), &url)
            .headers(fwd.clone())
            .header(
                HeaderName::from_static("authorization"),
                HeaderValue::from_str(&format!("Bearer {}", slot.key))
                    .unwrap_or_else(|_| HeaderValue::from_static("")),
            )
            .body(body.clone());
        if let Some(ct) = headers.get("content-type") {
            req_builder = req_builder.header("content-type", ct.clone());
        }

        let send = tokio::time::timeout(Duration::from_secs(120), req_builder.send()).await;
        let outcome = match send {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("upstream send timeout (120s)".into()),
        };

        match outcome {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if matches!(code, 402 | 429 | 401 | 403) {
                    let body_txt = resp.text().await.unwrap_or_default();
                    match classify(code, &body_txt) {
                        Class::Quota => slot.mark_quota(code, &body_txt),
                        Class::RateLimit => slot.mark_429(
                            &body_txt,
                            st.cfg.rate_limit_cooldown_secs,
                            st.cfg.rate_limit_cooldown_max_secs,
                        ),
                        Class::Auth => slot.mark_invalid(code, &body_txt),
                        Class::Other => slot.mark_invalid(code, &body_txt),
                    }
                    last_err = format!("slot {} returned {code}: {}", slot.name, head(&body_txt));
                    last_status = code;
                    slot.inflight.fetch_sub(1, Ordering::Relaxed);
                    log(
                        st,
                        &user.name,
                        log_path,
                        model,
                        &slot.name,
                        probe,
                        code,
                        t0,
                        &head(&body_txt),
                    );
                    tracing::warn!(slot = %slot.name, code, attempt, "slot marked, retrying");
                    continue;
                }

                if code < 400 {
                    slot.mark_ok();
                }

                slot.inflight.fetch_sub(1, Ordering::Relaxed);
                log(
                    st, &user.name, log_path, model, &slot.name, probe, code, t0, "",
                );
                return Ok(Forward { resp, slot, code });
            }
            Err(e) => {
                slot.mark_net_err(&e);
                last_err = format!("slot {}: {e}", slot.name);
                last_status = 502;
                slot.inflight.fetch_sub(1, Ordering::Relaxed);
                tracing::warn!(slot = %slot.name, err = %e, attempt, "upstream send failed");
            }
        }
    }

    log(
        st,
        &user.name,
        log_path,
        model,
        "-",
        0,
        last_status,
        t0,
        &last_err,
    );
    Err(json_err(last_status, &last_err))
}

/// Slot selection runs in a synchronous helper so the read guard never spans
/// an await (parking_lot guards are not `Send`).
fn pick_slot(st: &AppState, pinned: Option<&str>, seed: u64) -> Option<(Arc<Slot>, usize)> {
    let ring = st.slots.read();
    if let Some(name) = pinned {
        if let Some(s) = ring.iter().find(|s| s.name == name) {
            if s.is_available() {
                return Some((s.clone(), 0));
            }
        }
    }
    lb::pick(&ring, seed)
}

/// Upstream quirk: "用户额度不足" comes back as **403** with
/// `{"code":"insufficient_user_quota"}`, not 402. Split it from real auth
/// failures so a broke account doesn't poison the key as `invalid`.
enum Class {
    Quota,
    RateLimit,
    Auth,
    Other,
}

fn classify(code: u16, body: &str) -> Class {
    match code {
        429 => Class::RateLimit,
        402 => Class::Quota,
        401 => Class::Auth,
        403 => {
            let low = body.to_ascii_lowercase();
            let quota_markers = [
                "insufficient_user_quota",
                "insufficient_quota",
                "insufficient quota",
                "额度不足",
                "余额不足",
                "credits",
            ];
            if quota_markers.iter().any(|m| low.contains(m)) {
                Class::Quota
            } else {
                Class::Auth
            }
        }
        _ => Class::Other,
    }
}

/// Pipe the upstream response through without touching the payload.
fn pass_through(resp: reqwest::Response) -> Response {
    let status = resp.status();
    let headers = filtered_headers(resp.headers());
    let body = Body::from_stream(resp.bytes_stream());
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

fn filtered_headers(src: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (k, v) in src {
        if HOP_BY_HOP.contains(&k.as_str()) {
            continue;
        }
        headers.insert(k.clone(), v.clone());
    }
    headers
}

/// Buffer a small JSON body, extract `video_id`, remember the slot.
/// Returns `None` when the body is too large to buffer (falls back to
/// streaming pass-through).
async fn maybe_pin_video(
    st: &AppState,
    slot_name: &str,
    resp: reqwest::Response,
) -> Result<Response, reqwest::Response> {
    const CAP: u64 = 256 * 1024;
    if resp.content_length().unwrap_or(0) > CAP {
        return Err(resp);
    }
    let status = resp.status();
    let headers = filtered_headers(resp.headers());
    let Ok(bytes) = resp.bytes().await else {
        return Ok(json_err(502, "upstream video response read failed"));
    };
    if bytes.len() as u64 > CAP {
        let len = bytes.len();
        let mut out = Response::new(Body::from(bytes));
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        let _ = out.headers_mut().insert(
            "content-length",
            HeaderValue::from_str(&len.to_string()).unwrap(),
        );
        return Ok(out);
    }
    if let Some(vid) = extract_video_id(&bytes) {
        let mut m = st.video_slots.lock();
        if m.len() >= VIDEO_PIN_CAP {
            let now = now_secs();
            m.retain(|_, (_, exp)| *exp > now);
            if m.len() >= VIDEO_PIN_CAP {
                m.clear();
            }
        }
        m.insert(vid, (slot_name.to_string(), now_secs() + VIDEO_PIN_TTL));
    }
    let len = bytes.len();
    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    let _ = out.headers_mut().insert(
        "content-length",
        HeaderValue::from_str(&len.to_string()).unwrap(),
    );
    Ok(out)
}

fn extract_video_id(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    for k in ["video_id", "id", "task_id"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn query_param(query: &str, key: &str) -> Option<String> {
    let q = query.strip_prefix('?').unwrap_or(query);
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        if it.next() == Some(key) {
            if let Some(v) = it.next() {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn authenticate(st: &AppState, headers: &HeaderMap) -> Option<Arc<User>> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))?;
    let key = raw.trim();
    if key.is_empty() {
        return None;
    }
    st.auth(key)
}

/// Per-key RPM cap; returns the ready 429 response when exceeded.
pub(crate) fn rpm_gate(user: &User) -> Option<Response> {
    let Err(wait) = user.rpm.check(user.rpm_limit) else {
        return None;
    };
    let mut resp = json_err(
        429,
        &format!("local key rpm limit exceeded ({} rpm)", user.rpm_limit),
    );
    if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
        resp.headers_mut().insert("retry-after", v);
    }
    Some(resp)
}

fn peek_model(body: &[u8]) -> String {
    if body.len() > (1 << 20) {
        return String::new();
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("model").and_then(|m| m.as_str()).map(str::to_string))
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn log(
    st: &AppState,
    user: &str,
    path: &str,
    model: &str,
    slot: &str,
    probe: usize,
    status: u16,
    t0: Instant,
    err: &str,
) {
    let _ = st.log_tx.send(crate::store::LogRow {
        ts: now_secs() as i64,
        user: user.to_string(),
        path: path.to_string(),
        model: model.to_string(),
        slot: slot.to_string(),
        probe: probe as u32,
        status,
        latency_ms: t0.elapsed().as_millis() as u64,
        err: err.to_string(),
    });
}

fn head(s: &str) -> String {
    s.trim().chars().take(200).collect()
}

pub fn json_err(status: u16, msg: &str) -> Response {
    let body = serde_json::json!({
        "error": { "message": msg, "type": "agnes_proxy_error", "code": status }
    });
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp
}
