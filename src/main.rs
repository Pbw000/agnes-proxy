//! AgnesProxy — multi-tenant proxy for Agnes AI with deterministic
//! prompt-hash slot balancing.

mod admin;
mod config;
mod lb;
mod proxy;
mod state;
mod store;

use axum::Router;
use axum::routing::{any, get};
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
    let store = store::Store::open(&cfg.db_path, cfg.log_keep_rows)?;

    let slots: Vec<Arc<state::Slot>> = cfg
        .slots
        .iter()
        .map(|s| {
            Arc::new(state::Slot::new(
                s.name.clone(),
                s.key.clone(),
                cfg.slot_max_inflight,
            ))
        })
        .collect();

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
        slots: Arc::new(slots),
        client,
        store: store.clone(),
        users: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
        log_tx,
        started_at: state::now_secs(),
        video_slots: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
    };
    st.reload_users()?;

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

    let admin_api = admin::api_router().route_layer(axum::middleware::from_fn_with_state(
        st.clone(),
        admin::require_admin,
    ));

    let app = Router::new()
        // Upstream surface, pure pass-through.
        .route("/v1/{*path}", any(proxy::proxy))
        .route("/v1", any(proxy::proxy))
        .route("/agnesapi", any(proxy::proxy))
        .route("/agnesapi/{*path}", any(proxy::proxy))
        // Console.
        .route("/", get(admin::index))
        .route("/assets/{file}", get(admin::assets))
        .nest("/admin/api", admin_api)
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind(&st.cfg.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", st.cfg.listen))?;
    tracing::info!(
        listen = %st.cfg.listen,
        upstream = %st.cfg.upstream,
        slots = st.slots.len(),
        "agnes-proxy up"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
