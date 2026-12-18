//! Byte-for-byte forwarding of the upstream API surface.
//!
//! Pure proxy semantics: the request body is forwarded untouched, the response
//! is piped through as a stream (SSE included). The only payload reads are:
//! * a borrowed peek at the request body to derive the slot seed and model;
//! * a ≤256 KiB buffer of `POST /v1/videos` responses to learn the
//!   `video_id → slot` pin (video polling is account-scoped upstream).
//!
//! [`forward`] is shared with the Responses front-end, which translates its
//! payload to chat/completions and reuses the same selection, retry and marking
//! loop.

pub mod video;

use crate::app::AppState;
use crate::error::ForwardError;
use crate::http;
use crate::peek;
use crate::slots::seed_from_body;
use crate::store::LogRow;
use crate::users::User;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Upstream send timeout: header arrival only, the body streams afterwards.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(120);

/// The pieces of one request that the forwarder needs.
pub struct Forward<'a> {
    pub method: Method,
    /// Path plus query string, appended to the upstream base URL.
    pub target: &'a str,
    pub headers: &'a HeaderMap,
    pub body: &'a Bytes,
    pub seed: u64,
    pub model: &'a str,
    /// Video-polling pin: the slot that created the task.
    pub pinned: Option<&'a str>,
    pub log_path: &'a str,
    pub started: Instant,
}

/// A live upstream response plus the slot that produced it.
pub struct Forwarded {
    pub resp: reqwest::Response,
    pub slot: Arc<crate::slots::Slot>,
    pub code: u16,
}

pub async fn proxy(State(st): State<AppState>, req: Request) -> Response {
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    let target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or(path);
    let is_video_create = parts.method == Method::POST && path == "/v1/videos";

    let Some(user) = authenticate(&st, &parts.headers) else {
        return crate::error::ApiError::InvalidKey.into_response();
    };
    if let Some(resp) = rpm_gate(&user) {
        return resp;
    }

    let body = match to_bytes(body, st.cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => return crate::error::ApiError::BodyTooLarge.into_response(),
    };
    let seed = if body.is_empty() {
        crate::slots::fnv1a64(target.as_bytes())
    } else {
        seed_from_body(&body)
    };
    // Borrowed peek: no JSON tree for the body (it can carry base64 images).
    let model = peek::model(&body).unwrap_or_default();

    let pinned = if path.starts_with("/agnesapi") {
        video::video_pin(&st, target)
    } else {
        None
    };

    let forwarded = forward(
        &st,
        &user,
        Forward {
            method: parts.method,
            target,
            headers: &parts.headers,
            body: &body,
            seed,
            model,
            pinned: pinned.as_deref(),
            log_path: path,
            started,
        },
    )
    .await;

    match forwarded {
        Ok(f) => {
            if f.code < 300 && is_video_create {
                video::pin_response(&st, &f.slot.name, f.resp).await
            } else {
                pass_through(f.resp)
            }
        }
        Err(e) => e.into_response(),
    }
}

/// Slot selection + retry + marking loop shared by the byte proxy and the
/// Responses front-end.
///
/// Responses that mark a slot (401/402/403/429) are retried; anything else is
/// returned to the caller. Once the response is returned, the body streams
/// untouched — retries never duplicate a generated stream or a video task.
pub async fn forward(
    st: &AppState,
    user: &User,
    f: Forward<'_>,
) -> Result<Forwarded, ForwardError> {
    let url = format!("{}{}", st.cfg.upstream, f.target);
    let mut headers = http::forward_request_headers(f.headers);
    // `Authorization` is per slot; the rest of the header set is reused.
    headers.remove("content-type");

    let max_tries = st.cfg.max_retries.max(1);
    let mut last_error: Option<ForwardError> = None;

    for attempt in 0..max_tries {
        let Some((slot, probe)) = st.slots.pick(f.seed, f.pinned) else {
            return Err(ForwardError::NoSlot);
        };
        if probe > 0 {
            slot.probe_hits.fetch_add(1, Ordering::Relaxed);
        }
        let _inflight = slot.begin();

        let request = st
            .client
            .request(f.method.clone(), &url)
            .headers(headers.clone())
            .header(axum::http::header::AUTHORIZATION, slot.auth.clone())
            .body(f.body.clone());
        let request = match f.headers.get(axum::http::header::CONTENT_TYPE) {
            Some(ct) => request.header(axum::http::header::CONTENT_TYPE, ct.clone()),
            None => request,
        };

        let outcome = tokio::time::timeout(UPSTREAM_TIMEOUT, request.send()).await;
        let resp = match outcome {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                let detail: Box<str> = e.to_string().into_boxed_str();
                slot.mark_net_err(&detail);
                tracing::warn!(slot = %slot.name, error = %detail, attempt, "upstream send failed");
                last_error = Some(ForwardError::Transport {
                    detail: detail.clone(),
                });
                continue;
            }
            Err(_) => {
                slot.mark_net_err("upstream send timeout");
                tracing::warn!(slot = %slot.name, attempt, "upstream send timed out");
                last_error = Some(ForwardError::Timeout);
                continue;
            }
        };

        let code = resp.status().as_u16();
        if matches!(code, 401 | 402 | 403 | 429) {
            let body_text = resp.text().await.unwrap_or_default();
            let class = classify(code, &body_text);
            match class {
                Class::Quota => slot.mark_quota(code, &body_text),
                Class::RateLimit => slot.mark_429(
                    &body_text,
                    st.cfg.rate_limit_cooldown_secs,
                    st.cfg.rate_limit_cooldown_max_secs,
                ),
                Class::Auth | Class::Other => slot.mark_invalid(code, &body_text),
            }
            let detail: Box<str> = head(&body_text).into();
            log_request(st, user, &f, &slot.name, probe, code, Some(&detail));
            tracing::warn!(slot = %slot.name, code, attempt, "slot marked, retrying");
            last_error = Some(ForwardError::Rejected {
                status: StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
                detail,
            });
            continue;
        }

        if code < 400 {
            slot.mark_ok();
        }
        log_request(st, user, &f, &slot.name, probe, code, None);
        drop(_inflight);
        return Ok(Forwarded { resp, slot, code });
    }

    let error = last_error.unwrap_or(ForwardError::NoSlot);
    log_request(
        st,
        user,
        &f,
        "-",
        0,
        error.status().as_u16(),
        Some(error.detail()),
    );
    Err(error)
}

/// Upstream quirk: "用户额度不足" comes back as **403** with
/// `{"code":"insufficient_user_quota"}`, not 402. Split it from real auth
/// failures so a broke account is not poisoned as `invalid`.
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
            // COLD PATH: only on upstream rejections; the marker scan is
            // bounded to the first 4 KiB.
            // `str::get` keeps the slice on a UTF-8 boundary; quota markers
            // are ASCII or CJK, so a mid-char cut would panic.
            let head = body.get(..4096).unwrap_or(body);
            let low = head.to_ascii_lowercase();
            const QUOTA_MARKERS: [&str; 6] = [
                "insufficient_user_quota",
                "insufficient_quota",
                "insufficient quota",
                "额度不足",
                "余额不足",
                "credits",
            ];
            if QUOTA_MARKERS.iter().any(|m| low.contains(m)) {
                Class::Quota
            } else {
                Class::Auth
            }
        }
        _ => Class::Other,
    }
}

/// Pipe the upstream response through without touching the payload.
pub fn pass_through(resp: reqwest::Response) -> Response {
    let status = resp.status();
    let headers = http::forward_response_headers(resp.headers());
    let mut out = Response::new(Body::from_stream(resp.bytes_stream()));
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// Proxy credential → enabled gateway key.
pub fn authenticate(st: &AppState, headers: &HeaderMap) -> Option<Arc<User>> {
    st.users.auth(http::proxy_key(headers)?)
}

/// Per-key RPM cap; returns the ready 429 response when exceeded.
pub fn rpm_gate(user: &User) -> Option<Response> {
    let Err(wait) = user.rpm.check(user.rpm_limit) else {
        return None;
    };
    let msg = format!("local key rpm limit exceeded ({} rpm)", user.rpm_limit);
    let mut resp = http::json_error(StatusCode::TOO_MANY_REQUESTS, &msg);
    if let Ok(v) = axum::http::HeaderValue::from_str(&wait.to_string()) {
        resp.headers_mut().insert("retry-after", v);
    }
    Some(resp)
}

fn log_request(
    st: &AppState,
    user: &User,
    f: &Forward<'_>,
    slot: &str,
    probe: usize,
    status: u16,
    err: Option<&str>,
) {
    st.writer.log(LogRow {
        ts: crate::time::now_secs() as i64,
        user: user.name.clone(),
        path: f.log_path.to_string(),
        model: f.model.to_string(),
        slot: slot.to_string(),
        probe: probe as u32,
        status,
        latency_ms: f.started.elapsed().as_millis() as u64,
        err: err.map(|e| e.to_string()).unwrap_or_default(),
    });
}

/// First 200 chars of an upstream body, for logs and client errors.
fn head(s: &str) -> String {
    s.trim().chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_and_auth_403_are_split() {
        assert!(matches!(
            classify(403, r#"{"code":"insufficient_user_quota"}"#),
            Class::Quota
        ));
        assert!(matches!(classify(403, "用户额度不足"), Class::Quota));
        assert!(matches!(
            classify(403, r#"{"error":"invalid api key"}"#),
            Class::Auth
        ));
        assert!(matches!(classify(429, ""), Class::RateLimit));
        assert!(matches!(classify(402, ""), Class::Quota));
    }

    /// A body whose 4 KiB mark falls inside a CJK character must not panic.
    #[test]
    fn long_utf8_body_is_truncated_safely() {
        let body = "汉".repeat(3000);
        assert!(matches!(classify(403, &body), Class::Auth));
    }
}
