//! Admin API + embedded web console.

use crate::state::{AppState, gen_local_key, hex_hash, sha256};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/overview", get(overview))
        .route("/slots/{name}/reset", post(reset_slot))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", delete(delete_user).patch(patch_user))
        .route("/logs", get(logs))
}

/// Constant-time-ish admin token check.
pub async fn require_admin(
    State(st): State<AppState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let given = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
        })
        .unwrap_or("");
    if ct_eq(given.as_bytes(), st.cfg.admin_token.as_bytes()) {
        next.run(req).await
    } else {
        crate::proxy::json_err(401, "invalid admin token")
    }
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

async fn overview(State(st): State<AppState>) -> Json<Value> {
    let slots: Vec<Value> = st
        .slots
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "tail": s.key_tail,
                "status": s.status().as_str(),
                "cooldown_remaining": s.cooldown_remaining(),
                "consecutive_429": s.consecutive_rl.load(std::sync::atomic::Ordering::Relaxed),
                "ok": s.ok.load(std::sync::atomic::Ordering::Relaxed),
                "fail": s.fail.load(std::sync::atomic::Ordering::Relaxed),
                "probe_hits": s.probe_hits.load(std::sync::atomic::Ordering::Relaxed),
                "last_status": s.last_status.load(std::sync::atomic::Ordering::Relaxed),
                "last_error": s.last_error(),
                "last_ok_at": s.last_ok_at.load(std::sync::atomic::Ordering::Relaxed),
                "inflight": s.inflight.load(std::sync::atomic::Ordering::Relaxed),
            })
        })
        .collect();
    let users = st.users.read().len();
    Json(json!({
        "uptime_secs": crate::state::now_secs().saturating_sub(st.started_at),
        "slots": slots,
        "users": users,
        "config": {
            "listen": st.cfg.listen,
            "upstream": st.cfg.upstream,
            "max_retries": st.cfg.max_retries,
            "cooldown_base": st.cfg.rate_limit_cooldown_secs,
            "cooldown_max": st.cfg.rate_limit_cooldown_max_secs,
        }
    }))
}

async fn reset_slot(State(st): State<AppState>, Path(name): Path<String>) -> Response {
    match st.slot_by_name(&name) {
        Some(s) => {
            s.reset();
            Json(json!({"ok": true})).into_response()
        }
        None => crate::proxy::json_err(404, "no such slot"),
    }
}

async fn list_users(State(st): State<AppState>) -> Response {
    match st.store.list_users() {
        Ok(rows) => {
            let out: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.id, "name": r.name, "key_prefix": r.key_prefix,
                        "enabled": r.enabled, "created_at": r.created_at, "note": r.note
                    })
                })
                .collect();
            Json(json!({"users": out})).into_response()
        }
        Err(e) => crate::proxy::json_err(500, &e),
    }
}

#[derive(Deserialize)]
struct NewUser {
    name: String,
    #[serde(default)]
    note: String,
}

async fn create_user(State(st): State<AppState>, Json(body): Json<NewUser>) -> Response {
    if body.name.trim().is_empty() {
        return crate::proxy::json_err(400, "name required");
    }
    let key = gen_local_key();
    let h = sha256(&key);
    match st
        .store
        .create_user(body.name.trim(), &key, &hex_hash(&h), &body.note)
    {
        Ok(id) => {
            if let Err(e) = st.reload_users() {
                return crate::proxy::json_err(500, &e);
            }
            Json(json!({"id": id, "key": key})).into_response()
        }
        Err(e) => crate::proxy::json_err(500, &e),
    }
}

async fn delete_user(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.store.delete_user(id).and_then(|_| st.reload_users()) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => crate::proxy::json_err(500, &e),
    }
}

#[derive(Deserialize)]
struct PatchUser {
    enabled: bool,
}

async fn patch_user(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(body): Json<PatchUser>,
) -> Response {
    match st
        .store
        .set_user_enabled(id, body.enabled)
        .and_then(|_| st.reload_users())
    {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => crate::proxy::json_err(500, &e),
    }
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default = "d_limit")]
    limit: i64,
}
fn d_limit() -> i64 {
    100
}

async fn logs(State(st): State<AppState>, Query(q): Query<LogQuery>) -> Response {
    match st.store.recent_logs(q.limit) {
        Ok(rows) => {
            let out: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "ts": r.ts, "user": r.user, "path": r.path, "model": r.model,
                        "slot": r.slot, "probe": r.probe, "status": r.status,
                        "latency_ms": r.latency_ms, "err": r.err
                    })
                })
                .collect();
            Json(json!({"logs": out})).into_response()
        }
        Err(e) => crate::proxy::json_err(500, &e),
    }
}

// ---------------------------------------------------------------------------
// Embedded console assets
// ---------------------------------------------------------------------------

pub async fn index() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}

pub async fn assets(Path(file): Path<String>) -> Response {
    let (body, ct) = match file.as_str() {
        "app.js" => (
            include_str!("../web/app.js"),
            "application/javascript; charset=utf-8",
        ),
        "style.css" => (include_str!("../web/style.css"), "text/css; charset=utf-8"),
        _ => return crate::proxy::json_err(404, "not found"),
    };
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static(ct));
    resp
}
