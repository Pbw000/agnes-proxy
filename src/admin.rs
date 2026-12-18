//! Admin API + embedded web console.

use crate::auth_web;
use crate::state::{AppState, gen_local_key, hex_hash, key_tail, sha256};
use axum::extract::{Path, Query, State};
use axum::http::HeaderValue;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Routes reachable without a session (login / logout).
pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/login", post(auth_web::login))
        .route("/logout", post(auth_web::logout))
}

/// Routes behind the session gate.
pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/me", get(auth_web::me))
        .route("/password", post(auth_web::change_password))
        .route("/overview", get(overview))
        .route("/slots", get(list_slots).post(create_slot))
        .route("/slots/test-all", post(test_all_slots))
        .route("/slots/{id}", patch(update_slot).delete(delete_slot))
        .route("/slots/{id}/reset", post(reset_slot))
        .route("/slots/{id}/test", post(test_slot))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", delete(delete_user).patch(patch_user))
        .route("/users/{id}/test", post(test_user))
        .route("/logs", get(logs))
}

fn err(status: u16, msg: &str) -> Response {
    let mut resp = Json(json!({"ok": false, "error": msg})).into_response();
    *resp.status_mut() =
        axum::http::StatusCode::from_u16(status).unwrap_or(axum::http::StatusCode::BAD_REQUEST);
    resp
}

async fn overview(State(st): State<AppState>) -> Json<Value> {
    let slots = st.slots.read();
    let healthy = slots.iter().filter(|s| s.is_available()).count();
    let users = st.users.read().len();
    let up: u64 = slots.iter().map(|s| s.ok.load(Ordering::Relaxed)).sum();
    let down: u64 = slots.iter().map(|s| s.fail.load(Ordering::Relaxed)).sum();
    Json(json!({
        "uptime_secs": crate::state::now_secs().saturating_sub(st.started_at),
        "slots_total": slots.len(),
        "slots_available": healthy,
        "users": users,
        "requests_ok": up,
        "requests_fail": down,
        "config": {
            "listen": st.cfg.listen,
            "upstream": st.cfg.upstream,
            "max_retries": st.cfg.max_retries,
            "cooldown_base": st.cfg.rate_limit_cooldown_secs,
            "cooldown_max": st.cfg.rate_limit_cooldown_max_secs,
            "slot_max_inflight": st.cfg.slot_max_inflight,
        }
    }))
}

// ---------------------------------------------------------------------------
// Upstream slots (encrypted at rest)
// ---------------------------------------------------------------------------

fn slot_json(s: &crate::state::Slot) -> Value {
    json!({
        "id": s.id,
        "name": s.name,
        "key_tail": s.key_tail,
        "enabled": s.is_enabled(),
        "status": s.status().as_str(),
        "cooldown_remaining": s.cooldown_remaining(),
        "consecutive_429": s.consecutive_rl.load(Ordering::Relaxed),
        "ok": s.ok.load(Ordering::Relaxed),
        "fail": s.fail.load(Ordering::Relaxed),
        "probe_hits": s.probe_hits.load(Ordering::Relaxed),
        "last_status": s.last_status.load(Ordering::Relaxed),
        "last_error": s.last_error(),
        "last_ok_at": s.last_ok_at.load(Ordering::Relaxed),
        "inflight": s.inflight.load(Ordering::Relaxed),
    })
}

async fn list_slots(State(st): State<AppState>) -> Response {
    let meta: std::collections::HashMap<i64, (i64, String)> = st
        .store
        .list_slots()
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id, (r.created_at, r.note)))
        .collect();
    let slots = st.slots.read();
    let out: Vec<Value> = slots
        .iter()
        .map(|s| {
            let (created_at, note) = meta.get(&s.id).cloned().unwrap_or((0, String::new()));
            let mut v = slot_json(s);
            v["created_at"] = json!(created_at);
            v["note"] = json!(note);
            v
        })
        .collect();
    Json(json!({"slots": out})).into_response()
}

#[derive(Deserialize)]
struct NewSlot {
    name: String,
    key: String,
    #[serde(default)]
    note: String,
    #[serde(default = "d_true")]
    enabled: bool,
}
fn d_true() -> bool {
    true
}

async fn create_slot(State(st): State<AppState>, Json(b): Json<NewSlot>) -> Response {
    let name = b.name.trim();
    let key = b.key.trim();
    if name.is_empty() || key.is_empty() {
        return err(400, "name and key are required");
    }
    let enc = match st.crypto.seal(key) {
        Ok(v) => v,
        Err(e) => return err(500, &e),
    };
    match st
        .store
        .insert_slot(name, &enc, &key_tail(key), b.enabled, b.note.trim())
    {
        Ok(id) => match st.reload_slots() {
            Ok(_) => Json(json!({"ok": true, "id": id})).into_response(),
            Err(e) => err(500, &e),
        },
        Err(e) => err(409, &e),
    }
}

#[derive(Deserialize)]
struct PatchSlot {
    name: Option<String>,
    key: Option<String>,
    enabled: Option<bool>,
    note: Option<String>,
}

async fn update_slot(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<PatchSlot>,
) -> Response {
    if st.slot_by_id(id).is_none() {
        return err(404, "no such slot");
    }
    let name = b.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (enc, tail) = match b.key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => match st.crypto.seal(k) {
            Ok(v) => (Some(v), Some(key_tail(k))),
            Err(e) => return err(500, &e),
        },
        None => (None, None),
    };
    let note = b.note.as_deref().map(str::trim);
    match st
        .store
        .update_slot(id, name, enc.as_deref(), tail.as_deref(), b.enabled, note)
    {
        Ok(_) => match st.reload_slots() {
            Ok(_) => Json(json!({"ok": true})).into_response(),
            Err(e) => err(500, &e),
        },
        Err(e) => err(409, &e),
    }
}

async fn delete_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.store.delete_slot(id).and_then(|_| st.reload_slots()) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => err(500, &e),
    }
}

async fn reset_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.slot_by_id(id) {
        Some(s) => {
            s.reset();
            Json(json!({"ok": true})).into_response()
        }
        None => err(404, "no such slot"),
    }
}

/// Live connectivity probe: `GET /v1/models` with this slot's key. Costs no
/// tokens and never touches a slot's quota.
async fn probe_slot(st: &AppState, slot: &crate::state::Slot) -> Value {
    let url = format!("{}/v1/models", st.cfg.upstream);
    let t0 = Instant::now();
    let res = st
        .client
        .get(&url)
        .header("authorization", format!("Bearer {}", slot.key))
        .timeout(Duration::from_secs(20))
        .send()
        .await;
    match res {
        Ok(r) => {
            let status = r.status().as_u16();
            let body = r.text().await.unwrap_or_default();
            let models = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("data").and_then(|d| d.as_array()).map(|a| a.len()))
                .unwrap_or(0);
            if status == 200 {
                slot.mark_ok();
            }
            json!({
                "ok": status == 200,
                "status": status,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "models": models,
                "detail": if status == 200 { String::new() } else { body.chars().take(200).collect() },
            })
        }
        Err(e) => json!({
            "ok": false,
            "status": 0,
            "latency_ms": t0.elapsed().as_millis() as u64,
            "models": 0,
            "detail": e.to_string(),
        }),
    }
}

async fn test_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.slot_by_id(id) {
        Some(s) => Json(probe_slot(&st, &s).await).into_response(),
        None => err(404, "no such slot"),
    }
}

async fn test_all_slots(State(st): State<AppState>) -> Response {
    let slots: Vec<std::sync::Arc<crate::state::Slot>> = st.slots.read().clone();
    let mut tasks = Vec::with_capacity(slots.len());
    for s in slots {
        let st2 = st.clone();
        tasks.push(tokio::spawn(async move {
            let r = probe_slot(&st2, &s).await;
            (s.id, s.name.clone(), r)
        }));
    }
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        if let Ok((id, name, r)) = t.await {
            out.push(json!({"id": id, "name": name, "result": r}));
        }
    }
    Json(json!({"ok": true, "results": out})).into_response()
}

// ---------------------------------------------------------------------------
// Local API keys (gateway keys)
// ---------------------------------------------------------------------------

async fn list_users(State(st): State<AppState>) -> Response {
    match st.store.list_users() {
        Ok(rows) => {
            let mem = st.users.read();
            let out: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let used = mem
                        .values()
                        .find(|u| u.id == r.id)
                        .map(|u| u.rpm.used_this_minute())
                        .unwrap_or(0);
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "key_prefix": r.key_prefix,
                        "enabled": r.enabled,
                        "created_at": r.created_at,
                        "note": r.note,
                        "rpm_limit": r.rpm_limit,
                        "rpm_used": used,
                    })
                })
                .collect();
            Json(json!({"users": out})).into_response()
        }
        Err(e) => err(500, &e),
    }
}

#[derive(Deserialize)]
struct NewUser {
    name: String,
    #[serde(default)]
    note: String,
    /// 0 = unlimited
    #[serde(default)]
    rpm_limit: u32,
}

async fn create_user(State(st): State<AppState>, Json(b): Json<NewUser>) -> Response {
    let name = b.name.trim();
    if name.is_empty() {
        return err(400, "name required");
    }
    let key = gen_local_key();
    let h = sha256(&key);
    match st
        .store
        .create_user(name, &key, &hex_hash(&h), b.note.trim(), b.rpm_limit)
    {
        Ok(id) => match st.reload_users() {
            Ok(_) => Json(json!({"ok": true, "id": id, "key": key})).into_response(),
            Err(e) => err(500, &e),
        },
        Err(e) => err(500, &e),
    }
}

async fn delete_user(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.store.delete_user(id).and_then(|_| st.reload_users()) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => err(500, &e),
    }
}

#[derive(Deserialize)]
struct PatchUser {
    enabled: Option<bool>,
    rpm_limit: Option<u32>,
    note: Option<String>,
}

async fn patch_user(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<PatchUser>,
) -> Response {
    let r = (|| {
        if let Some(e) = b.enabled {
            st.store.set_user_enabled(id, e)?;
        }
        if let Some(rpm) = b.rpm_limit {
            st.store.set_user_rpm(id, rpm)?;
        }
        if let Some(n) = b.note.as_deref().map(str::trim) {
            st.store.set_user_note(id, n)?;
        }
        st.reload_users()
    })();
    match r {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => err(500, &e),
    }
}

/// Validate that a gateway key is live and show its current RPM window.
async fn test_user(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    let mem = st.users.read();
    match mem.values().find(|u| u.id == id) {
        Some(u) => Json(json!({
            "ok": u.enabled,
            "enabled": u.enabled,
            "name": u.name,
            "key_prefix": u.key_prefix,
            "rpm_limit": u.rpm_limit,
            "rpm_used": u.rpm.used_this_minute(),
        }))
        .into_response(),
        None => err(404, "no such key"),
    }
}

// ---------------------------------------------------------------------------
// Request log
// ---------------------------------------------------------------------------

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
        Err(e) => err(500, &e),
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
        _ => return err(404, "not found"),
    };
    let mut resp = (axum::http::StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static(ct));
    resp
}
