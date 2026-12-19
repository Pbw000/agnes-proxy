//! Console authentication: one administrator account, HS512 session JWT and
//! the per-IP brute-force ladder.

use super::super::app::{AdminAccount, AppState};
use crate::config::Config;
use crate::crypto::Crypto;
use crate::error::StartupError;
use crate::guard::Verdict;
use crate::http;
use crate::store::Store;
use crate::time::now_secs;
use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use llm_auth::jwt;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const SESSION_COOKIE: &str = "agnes_session";
pub const SESSION_TTL: usize = 8 * 3600;

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub user: String,
}

pub fn issue_token(st: &AppState, user: &str) -> Result<String, jwt::AuthError> {
    jwt::generate_token(
        Session {
            user: user.to_string(),
        },
        st.crypto.jwt_secret(),
        SESSION_TTL,
    )
}

pub fn verify_session(st: &AppState, token: &str) -> Option<String> {
    jwt::verify_token::<Session>(token, st.crypto.jwt_secret())
        .ok()
        .map(|s| s.user)
}

/// Bootstrap the single admin account on first start. The initial password is
/// `config.admin_token`; there is no registration endpoint by design.
pub fn ensure_admin(
    store: &Store,
    crypto: &Crypto,
    cfg: &Config,
    admin: &AdminAccount,
) -> Result<(), StartupError> {
    let user = store
        .get_setting("admin_user")?
        .unwrap_or_else(|| "admin".to_string());
    let tag = match store.get_setting("admin_pw_tag")? {
        Some(t) => t,
        None => {
            if cfg.admin_token.is_empty() {
                return Err(crate::error::StartupError::AdminConfig);
            }
            let t = crypto.admin_tag(&cfg.admin_token);
            store.set_setting("admin_pw_tag", &t)?;
            store.set_setting("admin_user", &user)?;
            eprintln!("[auth] admin account initialised (user={user})");
            t
        }
    };
    *admin.username.write() = user;
    *admin.pw_tag.write() = tag;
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

#[derive(Serialize)]
struct ChallengeBody<'a> {
    c: &'a str,
    d: u8,
}

fn challenge_required(st: &AppState, ip: &str, difficulty: u8) -> Response {
    let challenge = st.guard.issue_challenge(ip, difficulty);
    let mut resp = http::json_response(
        StatusCode::UNAUTHORIZED,
        &ChallengeBody {
            c: &challenge.id,
            d: challenge.difficulty,
        },
    );
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    resp
}

pub async fn login(
    State(st): State<AppState>,
    addr: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = http::client_ip(&headers, addr.0);

    // Gate 1: ban / challenge escalation, keyed by IP only.
    match st.guard.check(&ip) {
        Verdict::Banned { retry_after } => {
            return http::bare(StatusCode::TOO_MANY_REQUESTS, Some(retry_after));
        }
        Verdict::Challenge { difficulty } => {
            let solved = req
                .challenge
                .as_ref()
                .is_some_and(|a| st.guard.verify_challenge(&ip, &a.id, a.nonce));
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
        st.guard.on_success(&ip);
        return match issue_token(&st, &req.username) {
            Ok(token) => {
                let mut resp = http::json_response(
                    StatusCode::OK,
                    &LoginOk {
                        ok: true,
                        user: &req.username,
                        token: &token,
                        expires_in: SESSION_TTL,
                    },
                );
                set_session_cookie(&mut resp, &token, SESSION_TTL);
                resp
            }
            Err(e) => http::admin_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
    }

    // Escalate by IP. The Bloom ladder is what costs the attacker; no
    // artificial delay keeps this task from holding a slot.
    match st.guard.on_fail(&ip) {
        Verdict::Banned { retry_after } => {
            tracing::warn!(ip = %ip, "ip banned");
            http::bare(StatusCode::TOO_MANY_REQUESTS, Some(retry_after))
        }
        Verdict::Challenge { difficulty } => {
            tracing::warn!(ip = %ip, difficulty, "challenge escalated");
            challenge_required(&st, &ip, difficulty)
        }
        Verdict::Ok => http::bare(StatusCode::UNAUTHORIZED, None),
    }
}

#[derive(Serialize)]
struct LoginOk<'a> {
    ok: bool,
    user: &'a str,
    token: &'a str,
    expires_in: usize,
}

fn set_session_cookie(resp: &mut Response, token: &str, max_age: usize) {
    let cookie =
        format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}");
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert("set-cookie", v);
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
    let ip = http::client_ip(req.headers(), addr.0);
    if let Some(wait) = st.guard.is_banned(&ip) {
        return http::bare(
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
    let mut resp = http::json_response(StatusCode::OK, &OkBody { ok: true });
    resp.headers_mut().insert(
        "set-cookie",
        HeaderValue::from_static("agnes_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
    );
    resp
}

#[derive(Serialize)]
struct OkBody {
    ok: bool,
}

#[derive(Serialize)]
struct MeBody<'a> {
    user: &'a str,
    session_ttl: usize,
    admin_token_enabled: bool,
}

pub async fn me(State(st): State<AppState>) -> Response {
    let user = st.admin.username.read().clone();
    http::json_response(
        StatusCode::OK,
        &MeBody {
            user: &user,
            session_ttl: SESSION_TTL,
            admin_token_enabled: !st.cfg.admin_token.is_empty(),
        },
    )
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
        return http::admin_error(StatusCode::UNAUTHORIZED, "current password is wrong");
    }
    if req.new.chars().count() < 8 {
        return http::admin_error(
            StatusCode::BAD_REQUEST,
            "new password must be at least 8 characters",
        );
    }
    let new_tag = st.crypto.admin_tag(&req.new);
    let store = st.store.clone();
    if let Err(e) = store
        .run(move |s| s.set_setting("admin_pw_tag", &new_tag))
        .await
    {
        return http::admin_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    *st.admin.pw_tag.write() = st.crypto.admin_tag(&req.new);
    match issue_token(&st, &st.admin.username.read()) {
        Ok(token) => {
            let mut resp = http::json_response(
                StatusCode::OK,
                &LoginOk {
                    ok: true,
                    user: &st.admin.username.read(),
                    token: &token,
                    expires_in: SESSION_TTL,
                },
            );
            set_session_cookie(&mut resp, &token, SESSION_TTL);
            resp
        }
        Err(e) => http::admin_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Gate for `/admin/api/*` (except login/logout).
pub async fn require_admin(
    State(st): State<AppState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    if let Some(token) = http::session_token(&headers, SESSION_COOKIE)
        && verify_session(&st, &token).is_some()
    {
        return next.run(req).await;
    }
    // Legacy shared token for scripts/CI.
    if let Some(v) = headers.get("x-admin-token").and_then(|v| v.to_str().ok())
        && !st.cfg.admin_token.is_empty()
        && http::ct_eq(v.as_bytes(), st.cfg.admin_token.as_bytes())
    {
        return next.run(req).await;
    }
    http::admin_error(StatusCode::UNAUTHORIZED, "login required")
}

/// Exposed for the console's clock-skew display.
pub fn server_time() -> u64 {
    now_secs()
}
