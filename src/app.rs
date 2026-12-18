//! Runtime composition: state, router, bootstrap and shutdown.
//!
//! [`AppState`] is a bundle of subsystem handles (config, crypto, slot ring,
//! key registry, store, writer, caches). Each subsystem owns its own data and
//! locks; nothing here is shared mutable state across unrelated code paths.

use crate::admin;
use crate::blobs::BlobStore;
use crate::config::Config;
use crate::crypto::Crypto;
use crate::error::StartupError;
use crate::gateway;
use crate::gateway::video::VideoPins;
use crate::guard::IpGuard;
use crate::responses;
use crate::responses::history::RespCache;
use crate::slots::SlotTable;
use crate::store::{Store, Writer};
use crate::users::Users;
use axum::Router;
use axum::middleware;
use axum::routing::{any, get, post};
use parking_lot::RwLock;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// Single administrator account. Brute-force state lives in the IP guard.
pub struct AdminAccount {
    pub username: RwLock<String>,
    pub pw_tag: RwLock<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub crypto: Arc<Crypto>,
    pub slots: Arc<SlotTable>,
    pub users: Arc<Users>,
    pub client: reqwest::Client,
    pub store: Arc<Store>,
    pub writer: Writer,
    pub started_at: u64,
    pub videos: Arc<VideoPins>,
    pub history_cache: Arc<RespCache>,
    pub blobs: Arc<BlobStore>,
    pub admin: Arc<AdminAccount>,
    pub guard: Arc<IpGuard>,
}

impl AppState {
    /// Open every subsystem, run migrations and seed the first-run state.
    pub async fn bootstrap(cfg: Config) -> Result<Self, StartupError> {
        let cfg = Arc::new(cfg);
        let crypto = Arc::new(Crypto::load(Path::new(&cfg.data_dir))?);
        let store = Store::open(
            &cfg.db_path,
            cfg.log_keep_rows,
            cfg.history_keep_rows,
            cfg.history_ttl_secs,
        )?;
        let blobs = Arc::new(BlobStore::new(
            PathBuf::from(&cfg.data_dir).join("blobs"),
            cfg.blob_cache_bytes,
        )?);
        blobs.gc(Duration::from_secs(cfg.history_ttl_secs.max(0) as u64));

        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(64)
            .tcp_nodelay(true)
            .build()
            .map_err(StartupError::Client)?;

        let st = Self {
            crypto,
            slots: Arc::new(SlotTable::new()),
            users: Arc::new(Users::new()),
            client,
            store: store.clone(),
            writer: Writer::spawn(store),
            started_at: crate::time::now_secs(),
            videos: Arc::new(VideoPins::new()),
            history_cache: Arc::new(responses::new_cache(cfg.history_cache_size)),
            blobs,
            admin: Arc::new(AdminAccount {
                username: RwLock::new(String::new()),
                pw_tag: RwLock::new(String::new()),
            }),
            guard: Arc::new(IpGuard::new(cfg.guard_window_secs, cfg.guard_ban_secs)),
            cfg,
        };

        let st2 = st.clone();
        let imported = tokio::task::spawn_blocking(move || -> Result<usize, StartupError> {
            admin::auth::ensure_admin(&st2.store, &st2.crypto, &st2.cfg, &st2.admin)?;
            st2.users.reload(&st2.store)?;
            let imported = st2
                .slots
                .seed_from_config(&st2.store, &st2.crypto, &st2.cfg.slots)?;
            st2.slots
                .reload(&st2.store, &st2.crypto, st2.cfg.slot_max_inflight)?;
            Ok(imported)
        })
        .await
        .map_err(|_| StartupError::Join)??;

        if imported > 0 {
            tracing::info!(
                count = imported,
                "imported config slots into encrypted store"
            );
        }
        if st.slots.is_empty() {
            tracing::warn!("no upstream slots configured — add them in the console");
        }
        Ok(st)
    }
}

/// Build the full route table.
pub fn router(st: AppState) -> Router {
    let protected = admin::api_router().route_layer(middleware::from_fn_with_state(
        st.clone(),
        admin::auth::require_admin,
    ));
    let admin_routes = admin::public_router().merge(protected);

    // Every API surface sits behind the ban gate. Static console assets do
    // not: a banned IP can load the page but cannot talk to any endpoint.
    let api = Router::new()
        .route("/v1/responses", post(responses::create))
        .route(
            "/v1/responses/{id}",
            get(responses::get).delete(responses::delete),
        )
        .route(
            "/v1/responses/{id}/input_items",
            get(responses::input_items),
        )
        .route("/v1/{*path}", any(gateway::proxy))
        .route("/v1", any(gateway::proxy))
        .route("/agnesapi", any(gateway::proxy))
        .route("/agnesapi/{*path}", any(gateway::proxy))
        .nest("/admin/api", admin_routes)
        .layer(middleware::from_fn_with_state(
            st.clone(),
            admin::auth::ip_gate,
        ));

    Router::new()
        .route("/", get(admin::index))
        .route("/assets/{file}", get(admin::asset))
        // Liveness probe for orchestrators: outside the ban gate, no state.
        .route("/healthz", get(|| async { "ok" }))
        .merge(api)
        .with_state(st)
}

/// Bind and serve until a shutdown signal arrives.
pub async fn serve(st: AppState) -> Result<(), StartupError> {
    let listener =
        TcpListener::bind(&st.cfg.listen)
            .await
            .map_err(|source| StartupError::Bind {
                addr: st.cfg.listen.clone(),
                source,
            })?;
    tracing::info!(
        listen = %st.cfg.listen,
        upstream = %st.cfg.upstream,
        slots = st.slots.len(),
        "agnes-proxy up"
    );
    serve_on(listener, st).await
}

async fn serve_on(listener: TcpListener, st: AppState) -> Result<(), StartupError> {
    axum::serve(
        listener,
        router(st).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(StartupError::Serve)
}

async fn shutdown_signal() {
    // `docker stop` sends SIGTERM; without a handler the container would sit
    // through the grace period and then be SIGKILLed mid-request.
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
