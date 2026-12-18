//! Admin console: JSON API and the embedded web UI.

pub mod assets;
pub mod auth;

use crate::app::AppState;
use crate::http;
use crate::slots::Slot;
use crate::store::{LogRow, UserRow};
use crate::time::now_secs;
use crate::users::{gen_local_key, hex_hash, sha256};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Routes reachable without a session (login / logout).
pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/login", post(auth::login))
        .route("/logout", post(auth::logout))
}

/// Routes behind the session gate.
pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/me", get(auth::me))
        .route("/password", post(auth::change_password))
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

fn err(status: StatusCode, msg: &str) -> Response {
    http::admin_error(status, msg)
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OverviewConfig<'a> {
    listen: &'a str,
    upstream: &'a str,
    max_retries: usize,
    cooldown_base: u64,
    cooldown_max: u64,
    slot_max_inflight: usize,
}

#[derive(Serialize)]
struct Overview<'a> {
    uptime_secs: u64,
    slots_total: usize,
    slots_available: usize,
    users: usize,
    requests_ok: u64,
    requests_fail: u64,
    config: OverviewConfig<'a>,
}

async fn overview(State(st): State<AppState>) -> Response {
    let slots = st.slots.snapshot();
    let available = slots.iter().filter(|s| s.is_available()).count();
    let ok = slots.iter().map(|s| s.ok.load(Ordering::Relaxed)).sum();
    let fail = slots.iter().map(|s| s.fail.load(Ordering::Relaxed)).sum();
    http::json_response(
        StatusCode::OK,
        &Overview {
            uptime_secs: now_secs().saturating_sub(st.started_at),
            slots_total: slots.len(),
            slots_available: available,
            users: st.users.count(),
            requests_ok: ok,
            requests_fail: fail,
            config: OverviewConfig {
                listen: &st.cfg.listen,
                upstream: &st.cfg.upstream,
                max_retries: st.cfg.max_retries,
                cooldown_base: st.cfg.rate_limit_cooldown_secs,
                cooldown_max: st.cfg.rate_limit_cooldown_max_secs,
                slot_max_inflight: st.cfg.slot_max_inflight,
            },
        },
    )
}

// ---------------------------------------------------------------------------
// Upstream slots
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SlotView<'a> {
    id: i64,
    name: &'a str,
    key_tail: &'a str,
    enabled: bool,
    status: &'static str,
    cooldown_remaining: u64,
    consecutive_429: u32,
    ok: u64,
    fail: u64,
    probe_hits: u64,
    last_status: u32,
    last_error: Option<String>,
    last_ok_at: u64,
    inflight: u64,
    created_at: i64,
    note: &'a str,
}

fn slot_view<'a>(s: &'a Slot, created_at: i64, note: &'a str) -> SlotView<'a> {
    SlotView {
        id: s.id,
        name: &s.name,
        key_tail: &s.key_tail,
        enabled: s.is_enabled(),
        status: s.status().label(),
        cooldown_remaining: s.cooldown_remaining(),
        consecutive_429: s.consecutive_rl.load(Ordering::Relaxed),
        ok: s.ok.load(Ordering::Relaxed),
        fail: s.fail.load(Ordering::Relaxed),
        probe_hits: s.probe_hits.load(Ordering::Relaxed),
        last_status: s.last_status.load(Ordering::Relaxed),
        last_error: s.last_error(),
        last_ok_at: s.last_ok_at.load(Ordering::Relaxed),
        inflight: s.inflight.load(Ordering::Relaxed),
        created_at,
        note,
    }
}

#[derive(Serialize)]
struct SlotsBody<'a> {
    slots: Vec<SlotView<'a>>,
}

async fn list_slots(State(st): State<AppState>) -> Response {
    let store = st.store.clone();
    let rows = match store.run(|s| s.list_slots()).await {
        Ok(rows) => rows,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let slots = st.slots.snapshot();
    let views: Vec<SlotView<'_>> = slots
        .iter()
        .map(|s| {
            let row = rows.iter().find(|r| r.id == s.id);
            slot_view(
                s,
                row.map(|r| r.created_at).unwrap_or(0),
                row.map(|r| r.note.as_str()).unwrap_or(""),
            )
        })
        .collect();
    http::json_response(StatusCode::OK, &SlotsBody { slots: views })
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

#[derive(Serialize)]
struct Created {
    ok: bool,
    id: i64,
}

async fn create_slot(State(st): State<AppState>, Json(b): Json<NewSlot>) -> Response {
    let name = b.name.trim().to_string();
    let key = b.key.trim().to_string();
    if name.is_empty() || key.is_empty() {
        return err(StatusCode::BAD_REQUEST, "name and key are required");
    }
    let enc = match st.crypto.seal(&key) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let store = st.store.clone();
    let tail = key_tail(&key);
    let note = b.note.trim().to_string();
    let enabled = b.enabled;
    let id = match store
        .run(move |s| s.insert_slot(&name, &enc, &tail, enabled, &note))
        .await
    {
        Ok(id) => id,
        Err(e) => return err(StatusCode::CONFLICT, &e.to_string()),
    };
    match reload_slots(&st).await {
        Ok(()) => http::json_response(StatusCode::OK, &Created { ok: true, id }),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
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
    if st.slots.by_id(id).is_none() {
        return err(StatusCode::NOT_FOUND, "no such slot");
    }
    let name = b.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (enc, tail) = match b.key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => match st.crypto.seal(k) {
            Ok(v) => (Some(v), Some(key_tail(k))),
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        },
        None => (None, None),
    };
    let note = b.note.as_deref().map(str::trim);
    let store = st.store.clone();
    let name = name.map(str::to_string);
    let note = note.map(str::to_string);
    let enabled = b.enabled;
    let result = store
        .run(move |s| {
            s.update_slot(
                id,
                name.as_deref(),
                enc.as_deref(),
                tail.as_deref(),
                enabled,
                note.as_deref(),
            )
        })
        .await;
    match result {
        Ok(()) => match reload_slots(&st).await {
            Ok(()) => http::json_response(StatusCode::OK, &OkBody { ok: true }),
            Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        },
        Err(e) => err(StatusCode::CONFLICT, &e.to_string()),
    }
}

#[derive(Serialize)]
struct OkBody {
    ok: bool,
}

async fn delete_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    let store = st.store.clone();
    if let Err(e) = store.run(move |s| s.delete_slot(id)).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    match reload_slots(&st).await {
        Ok(()) => http::json_response(StatusCode::OK, &OkBody { ok: true }),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn reset_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.slots.by_id(id) {
        Some(s) => {
            s.reset();
            http::json_response(StatusCode::OK, &OkBody { ok: true })
        }
        None => err(StatusCode::NOT_FOUND, "no such slot"),
    }
}

async fn reload_slots(st: &AppState) -> Result<(), String> {
    let store = st.store.clone();
    let slots = st.slots.clone();
    let crypto = st.crypto.clone();
    let max_inflight = st.cfg.slot_max_inflight;
    tokio::task::spawn_blocking(move || {
        slots
            .reload(&store, &crypto, max_inflight)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Deserialize)]
struct Models {
    #[serde(default)]
    data: Vec<Box<RawValue>>,
}

#[derive(Serialize)]
struct ProbeResult {
    ok: bool,
    status: u16,
    latency_ms: u64,
    models: usize,
    detail: String,
}

/// Live connectivity probe: `GET /v1/models` with this slot's key. Costs no
/// tokens and never touches the slot's quota.
async fn probe_slot(st: &AppState, slot: &Slot) -> ProbeResult {
    let url = format!("{}/v1/models", st.cfg.upstream);
    let t0 = Instant::now();
    let res = st
        .client
        .get(&url)
        .header(axum::http::header::AUTHORIZATION, slot.auth.clone())
        .timeout(Duration::from_secs(20))
        .send()
        .await;
    match res {
        Ok(r) => {
            let status = r.status().as_u16();
            let body = r.text().await.unwrap_or_default();
            let models = serde_json::from_str::<Models>(&body)
                .map(|m| m.data.len())
                .unwrap_or(0);
            if status == 200 {
                slot.mark_ok();
            }
            ProbeResult {
                ok: status == 200,
                status,
                latency_ms: t0.elapsed().as_millis() as u64,
                models,
                detail: if status == 200 {
                    String::new()
                } else {
                    body.chars().take(200).collect()
                },
            }
        }
        Err(e) => ProbeResult {
            ok: false,
            status: 0,
            latency_ms: t0.elapsed().as_millis() as u64,
            models: 0,
            detail: e.to_string(),
        },
    }
}

async fn test_slot(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.slots.by_id(id) {
        Some(s) => http::json_response(StatusCode::OK, &probe_slot(&st, &s).await),
        None => err(StatusCode::NOT_FOUND, "no such slot"),
    }
}

#[derive(Serialize)]
struct SlotProbe {
    id: i64,
    name: String,
    result: ProbeResult,
}

#[derive(Serialize)]
struct AllProbes {
    ok: bool,
    results: Vec<SlotProbe>,
}

async fn test_all_slots(State(st): State<AppState>) -> Response {
    let slots = st.slots.snapshot();
    let mut set = tokio::task::JoinSet::new();
    for slot in slots {
        let st2 = st.clone();
        set.spawn(async move {
            let result = probe_slot(&st2, &slot).await;
            (slot, result)
        });
    }
    let mut results = Vec::with_capacity(set.len());
    while let Some(Ok((slot, result))) = set.join_next().await {
        results.push(SlotProbe {
            id: slot.id,
            name: slot.name.clone(),
            result,
        });
    }
    http::json_response(StatusCode::OK, &AllProbes { ok: true, results })
}

// ---------------------------------------------------------------------------
// Gateway keys
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct UserView<'a> {
    id: i64,
    name: &'a str,
    key_prefix: &'a str,
    enabled: bool,
    created_at: i64,
    note: &'a str,
    rpm_limit: u32,
    rpm_used: u32,
}

#[derive(Serialize)]
struct UsersBody<'a> {
    users: Vec<UserView<'a>>,
}

async fn list_users(State(st): State<AppState>) -> Response {
    let store = st.store.clone();
    let rows = match store.run(|s| s.list_users()).await {
        Ok(rows) => rows,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let mem = st.users.snapshot();
    let used = |id: i64| {
        mem.iter()
            .find(|u| u.id == id)
            .map(|u| u.rpm.used_this_minute())
            .unwrap_or(0)
    };
    let users = rows
        .iter()
        .map(|r: &UserRow| UserView {
            id: r.id,
            name: &r.name,
            key_prefix: &r.key_prefix,
            enabled: r.enabled,
            created_at: r.created_at,
            note: &r.note,
            rpm_limit: r.rpm_limit,
            rpm_used: used(r.id),
        })
        .collect();
    http::json_response(StatusCode::OK, &UsersBody { users })
}

#[derive(Deserialize)]
struct NewUser {
    name: String,
    #[serde(default)]
    note: String,
    /// 0 = unlimited.
    #[serde(default)]
    rpm_limit: u32,
}

#[derive(Serialize)]
struct NewUserBody {
    ok: bool,
    id: i64,
    key: String,
}

async fn create_user(State(st): State<AppState>, Json(b): Json<NewUser>) -> Response {
    let name = b.name.trim().to_string();
    if name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "name required");
    }
    let key = gen_local_key();
    let hash = hex_hash(&sha256(&key));
    let db_key = key.clone();
    let note = b.note.trim().to_string();
    let rpm = b.rpm_limit;
    let store = st.store.clone();
    let id = match store
        .run(move |s| s.create_user(&name, &db_key, &hash, &note, rpm))
        .await
    {
        Ok(id) => id,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if let Err(e) = reload_users(&st).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    http::json_response(StatusCode::OK, &NewUserBody { ok: true, id, key })
}

async fn delete_user(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    let store = st.store.clone();
    if let Err(e) = store.run(move |s| s.delete_user(id)).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    match reload_users(&st).await {
        Ok(()) => http::json_response(StatusCode::OK, &OkBody { ok: true }),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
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
    let store = st.store.clone();
    let note = b.note.as_deref().map(str::trim).map(str::to_string);
    let result = store
        .run(move |s| {
            if let Some(enabled) = b.enabled {
                s.set_user_enabled(id, enabled)?;
            }
            if let Some(rpm) = b.rpm_limit {
                s.set_user_rpm(id, rpm)?;
            }
            if let Some(note) = note.as_deref() {
                s.set_user_note(id, note)?;
            }
            Ok(())
        })
        .await;
    if let Err(e) = result {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    match reload_users(&st).await {
        Ok(()) => http::json_response(StatusCode::OK, &OkBody { ok: true }),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn reload_users(st: &AppState) -> Result<(), String> {
    let store = st.store.clone();
    let users = st.users.clone();
    store
        .run(move |s| users.reload(s))
        .await
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct UserTest<'a> {
    ok: bool,
    enabled: bool,
    name: &'a str,
    key_prefix: &'a str,
    rpm_limit: u32,
    rpm_used: u32,
}

async fn test_user(State(st): State<AppState>, Path(id): Path<i64>) -> Response {
    match st.users.by_id(id) {
        Some(u) => http::json_response(
            StatusCode::OK,
            &UserTest {
                ok: u.enabled,
                enabled: u.enabled,
                name: &u.name,
                key_prefix: &u.key_prefix,
                rpm_limit: u.rpm_limit,
                rpm_used: u.rpm.used_this_minute(),
            },
        ),
        None => err(StatusCode::NOT_FOUND, "no such key"),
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

#[derive(Serialize)]
struct LogView<'a> {
    ts: i64,
    user: &'a str,
    path: &'a str,
    model: &'a str,
    slot: &'a str,
    probe: u32,
    status: u16,
    latency_ms: u64,
    err: &'a str,
}

#[derive(Serialize)]
struct LogsBody<'a> {
    logs: Vec<LogView<'a>>,
}

async fn logs(State(st): State<AppState>, Query(q): Query<LogQuery>) -> Response {
    let store = st.store.clone();
    let rows = match store.run(move |s| s.recent_logs(q.limit)).await {
        Ok(rows) => rows,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let views = rows
        .iter()
        .map(|r: &LogRow| LogView {
            ts: r.ts,
            user: &r.user,
            path: &r.path,
            model: &r.model,
            slot: &r.slot,
            probe: r.probe,
            status: r.status,
            latency_ms: r.latency_ms,
            err: &r.err,
        })
        .collect();
    http::json_response(StatusCode::OK, &LogsBody { logs: views })
}

// ---------------------------------------------------------------------------
// Console page
// ---------------------------------------------------------------------------

pub async fn index() -> Html<&'static str> {
    Html(assets::INDEX)
}

pub async fn asset(Path(file): Path<String>) -> Response {
    match assets::asset(&file) {
        Some((body, ct)) => http::with_content_type((StatusCode::OK, body).into_response(), ct),
        None => err(StatusCode::NOT_FOUND, "not found"),
    }
}

fn key_tail(key: &str) -> String {
    if key.len() > 8 {
        format!("…{}", &key[key.len() - 4..])
    } else {
        "…".into()
    }
}
