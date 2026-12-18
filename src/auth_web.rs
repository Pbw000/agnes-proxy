//! Web console authentication: a single administrator account, HS512 session
//! JWT (via the vendored `llm_auth`), and brute-force lockout.

use crate::ipguard::Verdict;
use crate::state::{AppState, now_secs};
use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use llm_auth::jwt;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const SESSION_COOKIE: &str = "agnes_session";
pub const SESSION_TTL: usize = 8 * 3600;

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub user: String,
}

pub fn issue_token(st: &AppState, user: &str) -> Result<String, String> {
    jwt::generate_token(
        Session {
            user: user.to_string(),
        },
        st.crypto.jwt_secret(),
        SESSION_TTL,
    )
    .map_err(|e| e.to_string())
}

pub fn verify_session(st: &AppState, token: &str) -> Option<String> {
    jwt::verify_token::<Session>(token, st.crypto.jwt_secret())
        .ok()
        .map(|s| s.user)
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k == SESSION_COOKIE {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|v| v.trim().to_string())
}

/// Bootstrap the single admin account on first start. The initial password is
/// `config.admin_token`; there is no registration endpoint by design.
pub fn ensure_admin(st: &AppState) -> Result<(), String> {
    let user = st
        .store
        .get_setting("admin_user")?
        .unwrap_or_else(|| "admin".to_string());
    let tag = match st.store.get_setting("admin_pw_tag")? {
        Some(t) => t,
        None => {
            let t = st.crypto.admin_tag(&st.cfg.admin_token);
            st.store.set_setting("admin_pw_tag", &t)?;
            st.store.set_setting("admin_user", &user)?;
            eprintln!(
                "[auth] admin account initialised (user={user}, password=config.admin_token)"
            );
            t
        }
    };
    *st.admin.username.write() = user;
    *st.admin.pw_tag.write() = tag;
    Ok(())
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
    /// Proof-of-work answer, required once the IP has failed enough times.
    #[serde(default)]
    pub challenge: Option<PowAnswer>,
}

#[derive(Deserialize)]
pub struct PowAnswer {
    pub id: String,
    pub nonce: u64,
}

/// Client address: `X-Forwarded-For` first hop when behind a proxy, otherwise
/// the socket peer.
pub fn client_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| addr.ip().to_string())
}

/// Status code only — no explanation, nothing to fingerprint.
fn bare(status: StatusCode, retry_after: Option<u64>) -> Response {
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = status;
    if let Some(secs) = retry_after {
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert("retry-after", v);
        }
    }
    resp
}

fn banned(retry_after: u64) -> Response {
    bare(StatusCode::TOO_MANY_REQUESTS, Some(retry_after))
}

/// The challenge is the only thing the client cannot guess, so it is the only
/// payload we return: two short fields, no prose.
fn challenge_required(st: &AppState, ip: &str, difficulty: u8) -> Response {
    let ch = st.ipguard.issue_challenge(ip, difficulty);
    let body = format!("{{\"c\":\"{}\",\"d\":{}}}", ch.id, ch.difficulty);
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp
}

pub async fn login(
    State(st): State<AppState>,
    addr: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = client_ip(&headers, addr.0);

    // Gate 1: ban / challenge escalation, keyed by IP only.
    match st.ipguard.check(&ip) {
        Verdict::Banned { retry_after } => return banned(retry_after),
        Verdict::Challenge { difficulty } => {
            let solved = req
                .challenge
                .as_ref()
                .is_some_and(|a| st.ipguard.verify_challenge(&ip, &a.id, a.nonce));
            if !solved {
                return challenge_required(&st, &ip, difficulty);
            }
        }
        Verdict::Ok => {}
    }

    let user_ok = req.username == *st.admin.username.read();
    let tag = st.admin.pw_tag.read().clone();
    // Always run the tag check so a wrong username costs the same as a wrong
    // password.
    let pass_ok = st.crypto.verify_admin(&req.password, &tag);

    if user_ok && pass_ok {
        st.ipguard.on_success(&ip);
        return match issue_token(&st, &req.username) {
            Ok(token) => {
                let mut resp = Json(serde_json::json!({
                    "ok": true,
                    "user": req.username,
                    "token": token,
                    "expires_in": SESSION_TTL,
                }))
                .into_response();
                let cookie = format!(
                    "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}"
                );
                if let Ok(v) = HeaderValue::from_str(&cookie) {
                    resp.headers_mut().insert("set-cookie", v);
                }
                resp
            }
            Err(e) => json(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
    }

    // Escalate by IP. No artificial delay: the Bloom ladder is what costs the
    // attacker, and a fast response keeps this task from holding a slot.
    match st.ipguard.on_fail(&ip) {
        Verdict::Banned { retry_after } => {
            tracing::warn!(ip = %ip, "ip banned");
            banned(retry_after)
        }
        Verdict::Challenge { difficulty } => {
            tracing::warn!(ip = %ip, difficulty, "challenge escalated");
            challenge_required(&st, &ip, difficulty)
        }
        Verdict::Ok => bare(StatusCode::UNAUTHORIZED, None),
    }
}

/// Cheap per-request gate: banned IPs never reach the proxy or the admin API.
pub async fn ip_gate(
    State(st): State<AppState>,
    addr: ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let admin = req.uri().path().starts_with("/admin");
    let ip = client_ip(req.headers(), addr.0);
    if let Some(wait) = st.ipguard.is_banned(&ip) {
        return bare(
            if admin {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::FORBIDDEN
            },
            Some(wait),
        );
    }
    next.run(req).await
}

pub async fn logout() -> Response {
    let mut resp = Json(serde_json::json!({"ok": true})).into_response();
    resp.headers_mut().insert(
        "set-cookie",
        HeaderValue::from_static("agnes_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
    );
    resp
}

pub async fn me(State(st): State<AppState>) -> Response {
    Json(serde_json::json!({
        "user": *st.admin.username.read(),
        "session_ttl": SESSION_TTL,
        "admin_token_enabled": !st.cfg.admin_token.is_empty(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct PasswordReq {
    pub old: String,
    pub new: String,
}

pub async fn change_password(State(st): State<AppState>, Json(req): Json<PasswordReq>) -> Response {
    let tag = st.admin.pw_tag.read().clone();
    if !st.crypto.verify_admin(&req.old, &tag) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        return json(StatusCode::UNAUTHORIZED, "current password is wrong");
    }
    if req.new.chars().count() < 8 {
        return json(
            StatusCode::BAD_REQUEST,
            "new password must be at least 8 characters",
        );
    }
    let new_tag = st.crypto.admin_tag(&req.new);
    if let Err(e) = st.store.set_setting("admin_pw_tag", &new_tag) {
        return json(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    *st.admin.pw_tag.write() = new_tag;
    match issue_token(&st, &st.admin.username.read()) {
        Ok(token) => {
            let mut resp = Json(serde_json::json!({"ok": true, "token": token})).into_response();
            let cookie = format!(
                "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}"
            );
            if let Ok(v) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert("set-cookie", v);
            }
            resp
        }
        Err(e) => json(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

/// Gate for `/admin/api/*` and the console page.
pub async fn require_admin(
    State(st): State<AppState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let token = cookie_token(&headers).or_else(|| bearer(&headers));
    if let Some(t) = token {
        if verify_session(&st, &t).is_some() {
            return next.run(req).await;
        }
    }
    // Legacy shared token for scripts/CI.
    if let Some(v) = headers.get("x-admin-token").and_then(|v| v.to_str().ok()) {
        if !st.cfg.admin_token.is_empty() && ct_eq(v.as_bytes(), st.cfg.admin_token.as_bytes()) {
            return next.run(req).await;
        }
    }
    json(StatusCode::UNAUTHORIZED, "login required")
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

fn json(status: StatusCode, msg: &str) -> Response {
    let mut resp = Json(serde_json::json!({"ok": false, "error": msg})).into_response();
    *resp.status_mut() = status;
    resp
}

/// Current unix time, exposed for the UI's clock skew display.
#[allow(dead_code)]
pub fn server_time() -> u64 {
    now_secs()
}
