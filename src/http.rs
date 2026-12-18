//! HTTP plumbing shared by every surface: response constructors, header
//! policy (hop-by-hop stripping), credential extraction and client addresses.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::borrow::Cow;
use std::net::SocketAddr;

/// RFC 7230 hop-by-hop headers plus the framing headers we re-derive.
const HOP_BY_HOP: [&str; 10] = [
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

/// Credentials the gateway consumes itself and must never leak upstream.
const CONSUMED: [&str; 3] = ["authorization", "x-api-key", "x-admin-token"];

#[inline]
pub fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// Copy request headers minus hop-by-hop and gateway credentials.
pub fn forward_request_headers(src: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(src.len());
    for (k, v) in src {
        let name = k.as_str();
        if is_hop_by_hop(name) || CONSUMED.contains(&name) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Copy response headers minus hop-by-hop framing.
pub fn forward_response_headers(src: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(src.len());
    for (k, v) in src {
        if is_hop_by_hop(k.as_str()) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    message: &'a str,
    #[serde(rename = "type")]
    ty: &'static str,
    code: u16,
}

/// Gateway-shaped error: `{"error":{message,type,code}}`.
pub fn json_error(status: StatusCode, message: &str) -> Response {
    let body = ErrorEnvelope {
        error: ErrorBody {
            message,
            ty: "agnes_proxy_error",
            code: status.as_u16(),
        },
    };
    json_response(status, &body)
}

#[derive(Serialize)]
struct ResponsesErrorEnvelope<'a> {
    error: ResponsesErrorBody<'a>,
}

#[derive(Serialize)]
struct ResponsesErrorBody<'a> {
    message: &'a str,
    #[serde(rename = "type")]
    ty: &'static str,
    param: Option<&'a str>,
    code: Option<&'a str>,
}

/// Responses-API-shaped error: the OpenAI client libraries parse this.
pub fn responses_error(status: StatusCode, message: &str) -> Response {
    let ty = if status.is_server_error() {
        "server_error"
    } else {
        "invalid_request_error"
    };
    let body = ResponsesErrorEnvelope {
        error: ResponsesErrorBody {
            message,
            ty,
            param: None,
            code: None,
        },
    };
    json_response(status, &body)
}

/// Serialise a value straight into a JSON response.
pub fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = status;
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            resp
        }
        // Serialisation of our own typed payloads cannot fail; surface it as a
        // plain 500 instead of panicking inside a request.
        Err(e) => {
            tracing::error!(error = %e, "response serialisation failed");
            let mut resp = Response::new(Body::from("{\"error\":{\"message\":\"encode failed\"}}"));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            resp
        }
    }
}

/// Admin-console error shape: `{"ok":false,"error":"..."}`.
pub fn admin_error(status: StatusCode, message: &str) -> Response {
    #[derive(Serialize)]
    struct Body<'a> {
        ok: bool,
        error: &'a str,
    }
    json_response(
        status,
        &Body {
            ok: false,
            error: message,
        },
    )
}

/// Raw JSON body with an explicit status (used to relay upstream errors).
pub fn raw_json(status: StatusCode, body: String) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp
}

/// Status-only response with an optional `Retry-After`.
pub fn bare(status: StatusCode, retry_after: Option<u64>) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    if let Some(secs) = retry_after
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert("retry-after", v);
    }
    resp
}

/// Proxy credential from `Authorization: Bearer …` or `x-api-key`.
pub fn proxy_key(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))?;
    let key = raw.trim();
    (!key.is_empty()).then_some(key)
}

/// Session token from the cookie or an `Authorization: Bearer` header.
pub fn session_token<'a>(headers: &'a HeaderMap, cookie: &str) -> Option<Cow<'a, str>> {
    if let Some(token) = cookie_value(headers, cookie) {
        return Some(Cow::Borrowed(token));
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|v| Cow::Borrowed(v.trim()))
        .filter(|v| !v.is_empty())
}

/// Value of one cookie by name.
pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// First hop of `X-Forwarded-For`, else the socket peer.
pub fn client_ip<'a>(headers: &'a HeaderMap, addr: SocketAddr) -> Cow<'a, str> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Cow::Owned(addr.ip().to_string()))
}

/// Attach `Content-Type` to an otherwise raw response.
pub fn with_content_type(mut resp: Response, ct: &'static str) -> Response {
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static(ct));
    resp
}

/// Cheap constant-time comparison for shared secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Header value from a static name/value pair, ignoring invalid pairs.
#[inline]
pub fn header(name: &'static str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    HeaderValue::from_str(value)
        .ok()
        .map(|v| (HeaderName::from_static(name), v))
}

/// HTML response helper for the console shell.
pub fn html(body: &'static str) -> Response {
    with_content_type(
        (StatusCode::OK, body).into_response(),
        "text/html; charset=utf-8",
    )
}
