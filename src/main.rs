//! AgnesProxy — multi-tenant proxy for Agnes AI with deterministic
//! prompt-hash slot balancing.

mod admin;
mod auth_web;
mod blobs;
mod bloom;
mod config;
mod crypto;
mod ipguard;
mod lb;
mod peek;
mod proxy;
mod responses;
mod sse;
mod state;
mod store;
mod time_buckets;

use axum::Router;
use axum::routing::{any, get, post};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "agnes_proxy=info,info".into()),
        )
        .with_target(false)
        .init();

    let cfg = config::Config::load()?;
    let guard_window = cfg.guard_window_secs;
    let guard_ban = cfg.guard_ban_secs;
    let crypto = Arc::new(crypto::Crypto::load(&cfg.data_dir)?);
    let store = store::Store::open_with(
        &cfg.db_path,
        cfg.log_keep_rows,
        cfg.history_keep_rows,
        cfg.history_ttl_secs,
    )?;
    let history_cache_size = cfg.history_cache_size;
    let blobs = Arc::new(blobs::BlobStore::new(
        std::path::PathBuf::from(&cfg.data_dir).join("blobs"),
        cfg.blob_cache_bytes,
    )?);
    blobs.gc(Duration::from_secs(cfg.history_ttl_secs.max(0) as u64));

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(64)
        .tcp_nodelay(true)
        .build()
        .map_err(|e| e.to_string())?;

    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<store::LogRow>();

    let st = state::AppState {
        cfg: Arc::new(cfg),
        crypto,
        slots: Arc::new(RwLock::new(Vec::new())),
        client,
        store: store.clone(),
        users: Arc::new(RwLock::new(HashMap::new())),
        log_tx,
        started_at: state::now_secs(),
        video_slots: Arc::new(Mutex::new(HashMap::new())),
        resp_cache: Arc::new(Mutex::new(responses::RespCache::new(history_cache_size))),
        blobs,
        admin: Arc::new(state::AdminAccount {
            username: RwLock::new(String::new()),
            pw_tag: RwLock::new(String::new()),
        }),
        ipguard: Arc::new(ipguard::IpGuard::new(guard_window, guard_ban)),
    };

    auth_web::ensure_admin(&st)?;
    st.reload_users()?;
    let imported = st.seed_slots_from_config()?;
    if imported == 0 {
        st.reload_slots()?;
    } else {
        tracing::info!(
            count = imported,
            "imported config slots into encrypted store"
        );
    }
    if st.slots.read().is_empty() {
        tracing::warn!("no upstream slots configured — add them in the console");
    }

    // Batched log writer — keeps the hot path free of SQLite calls.
    {
        let store = store.clone();
        tokio::spawn(async move {
            let mut buf: Vec<store::LogRow> = Vec::with_capacity(256);
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    Some(row) = log_rx.recv() => {
                        buf.push(row);
                        if buf.len() >= 256 {
                            let batch = std::mem::take(&mut buf);
                            let s = store.clone();
                            let _ = tokio::task::spawn_blocking(move || s.insert_logs(&batch)).await;
                        }
                    }
                    _ = tick.tick() => {
                        if !buf.is_empty() {
                            let batch = std::mem::take(&mut buf);
                            let s = store.clone();
                            let _ = tokio::task::spawn_blocking(move || s.insert_logs(&batch)).await;
                        }
                    }
                }
            }
        });
    }

    let protected = admin::api_router().route_layer(axum::middleware::from_fn_with_state(
        st.clone(),
        auth_web::require_admin,
    ));
    let admin_routes = admin::public_router().merge(protected);

    // Every API surface sits behind the ban gate. Static console assets do not:
    // a banned IP can still load the page, but cannot talk to any endpoint.
    let api = Router::new()
        // Responses API: translated to chat/completions, conversation state
        // (`previous_response_id`) kept in our own SQLite.
        .route("/v1/responses", post(responses::create))
        .route(
            "/v1/responses/{id}",
            get(responses::get).delete(responses::delete),
        )
        .route(
            "/v1/responses/{id}/input_items",
            get(responses::input_items),
        )
        .route("/v1/{*path}", any(proxy::proxy))
        .route("/v1", any(proxy::proxy))
        .route("/agnesapi", any(proxy::proxy))
        .route("/agnesapi/{*path}", any(proxy::proxy))
        .nest("/admin/api", admin_routes)
        .layer(axum::middleware::from_fn_with_state(
            st.clone(),
            auth_web::ip_gate,
        ));

    let app = Router::new()
        .route("/", get(admin::index))
        .route("/assets/{file}", get(admin::assets))
        // Liveness probe for container orchestrators: outside the ban gate and
        // outside the admin auth layer, no state, no allocation.
        .route("/healthz", get(|| async { "ok" }))
        .merge(api)
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind(&st.cfg.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", st.cfg.listen))?;
    tracing::info!(
        listen = %st.cfg.listen,
        upstream = %st.cfg.upstream,
        slots = st.slots.read().len(),
        "agnes-proxy up"
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    // `docker stop` sends SIGTERM; without a handler the container would sit
    // through the 10s grace period and then get SIGKILLed mid-request.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "sigterm handler unavailable");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
