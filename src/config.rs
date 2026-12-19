//! Configuration: TOML file plus `AGNES_PROXY_*` environment overrides.
//!
//! Upstream keys are deliberately *not* part of the steady-state
//! configuration — they live sealed in SQLite and are managed from the
//! console. `[[slots]]` (or `AGNES_PROXY_SLOTS`) is only a first-run seed that
//! is imported once while the slot table is empty.

use serde::Deserialize;
use std::path::{Path, PathBuf};

/// One upstream key offered as a first-run seed.
#[derive(Debug, Clone, Deserialize)]
pub struct SlotSeed {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub listen: String,
    /// Initial console password (user `admin`) and the legacy `x-admin-token`
    /// value for scripts. May be omitted from the file and supplied via
    /// `AGNES_PROXY_ADMIN_TOKEN` / `AGNES_PROXY_ADMIN_PASSWORD`.
    #[serde(default)]
    pub admin_token: String,
    /// Upstream base URL, without a trailing slash.
    pub upstream: String,
    /// Re-selection attempts on 402/429/401/403 before giving up.
    #[serde(default = "d_max_retries")]
    pub max_retries: usize,
    /// Base cooldown for a 429, doubled per consecutive hit, capped.
    #[serde(default = "d_cooldown")]
    pub rate_limit_cooldown_secs: u64,
    #[serde(default = "d_cooldown_max")]
    pub rate_limit_cooldown_max_secs: u64,
    /// Per-slot concurrent request cap; 0 = unlimited.
    #[serde(default)]
    pub slot_max_inflight: usize,
    #[serde(default = "d_max_body")]
    pub max_body_bytes: usize,
    #[serde(default = "d_log_keep")]
    pub log_keep_rows: i64,
    #[serde(default = "d_db")]
    pub db_path: String,
    #[serde(default = "d_data_dir")]
    pub data_dir: String,
    /// Length of one brute-force failure window.
    #[serde(default = "d_guard_window")]
    pub guard_window_secs: u64,
    /// One ban epoch; bans survive 1–2 epochs.
    #[serde(default = "d_guard_ban")]
    pub guard_ban_secs: u64,
    #[serde(default = "d_hist_keep")]
    pub history_keep_rows: i64,
    /// Max age of a stored response; 0 = keep by count only.
    #[serde(default = "d_hist_ttl")]
    pub history_ttl_secs: i64,
    #[serde(default = "d_hist_cache")]
    pub history_cache_size: usize,
    #[serde(default = "d_blob_cache")]
    pub blob_cache_bytes: usize,
    #[serde(default)]
    pub slots: Vec<SlotSeed>,
}

fn d_max_retries() -> usize {
    3
}
fn d_cooldown() -> u64 {
    30
}
fn d_cooldown_max() -> u64 {
    600
}
fn d_max_body() -> usize {
    128 * 1024 * 1024 // bytes — 4 MiB base64 images plus a long video prompt
}
fn d_log_keep() -> i64 {
    20_000
}
fn d_db() -> String {
    "agnes_proxy.db".into()
}
fn d_data_dir() -> String {
    "data".into()
}
fn d_guard_window() -> u64 {
    120
}
fn d_guard_ban() -> u64 {
    1800
}
fn d_hist_keep() -> i64 {
    20_000
}
fn d_hist_ttl() -> i64 {
    7 * 86_400
}
fn d_hist_cache() -> usize {
    4096
}
fn d_blob_cache() -> usize {
    64 << 20
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8090".into(),
            admin_token: "change-me-please".into(),
            upstream: "https://api.agnes-ai.cn".into(),
            max_retries: d_max_retries(),
            rate_limit_cooldown_secs: d_cooldown(),
            rate_limit_cooldown_max_secs: d_cooldown_max(),
            slot_max_inflight: 0,
            max_body_bytes: d_max_body(),
            log_keep_rows: d_log_keep(),
            db_path: d_db(),
            data_dir: d_data_dir(),
            guard_window_secs: d_guard_window(),
            guard_ban_secs: d_guard_ban(),
            history_keep_rows: d_hist_keep(),
            history_ttl_secs: d_hist_ttl(),
            history_cache_size: d_hist_cache(),
            blob_cache_bytes: d_blob_cache(),
            slots: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("read config {path}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parse config {path}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("environment variable {name} is not a valid {kind}")]
    Env {
        name: &'static str,
        kind: &'static str,
    },
}

impl Config {
    /// Load `$AGNES_PROXY_CONFIG` (default `config.toml`) and overlay the
    /// environment. A missing file is not an error: defaults + env apply.
    #[allow(clippy::result_large_err)]
    pub fn load() -> Result<Self, ConfigError> {
        let path = std::env::var("AGNES_PROXY_CONFIG").unwrap_or_else(|_| "config.toml".into());
        let mut cfg = if Path::new(&path).exists() {
            let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                path: PathBuf::from(&path),
                source,
            })?;
            toml::from_str::<Config>(&text).map_err(|source| ConfigError::Parse {
                path: PathBuf::from(&path),
                source,
            })?
        } else {
            eprintln!("[config] {path} not found, using defaults + environment");
            Self::default()
        };

        cfg.apply_env()?;
        cfg.upstream = cfg.upstream.trim_end_matches('/').to_string();
        if cfg.slots.is_empty() {
            eprintln!("[config] no [[slots]] seed; slots come from the encrypted store");
        }
        if cfg.admin_token == "change-me-please" {
            eprintln!("[config] WARNING: default admin_token in use");
        } else if cfg.admin_token.is_empty() {
            eprintln!(
                "[config] WARNING: no admin_token configured (set AGNES_PROXY_ADMIN_TOKEN or admin_token in the config file)"
            );
        }
        Ok(cfg)
    }

    #[allow(clippy::result_large_err)]
    fn apply_env(&mut self) -> Result<(), ConfigError> {
        if let Ok(v) = std::env::var("AGNES_PROXY_LISTEN") {
            self.listen = v;
        } else if let Ok(port) = std::env::var("PORT") {
            // PaaS convention (Render, Heroku, Fly): listen on all interfaces
            // at the injected port. `AGNES_PROXY_LISTEN` still wins.
            let port = port.trim();
            if !port.is_empty() {
                self.listen = format!("0.0.0.0:{port}");
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_ADMIN_TOKEN") {
            if !v.is_empty() {
                self.admin_token = v;
            }
        } else if let Ok(v) = std::env::var("AGNES_PROXY_ADMIN_PASSWORD") {
            if !v.is_empty() {
                self.admin_token = v;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_UPSTREAM") {
            self.upstream = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_DB") {
            self.db_path = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_DATA_DIR") {
            self.data_dir = v;
        }
        if let Some(n) = env_num("AGNES_PROXY_GUARD_WINDOW")? {
            self.guard_window_secs = n;
        }
        if let Some(n) = env_num("AGNES_PROXY_GUARD_BAN")? {
            self.guard_ban_secs = n;
        }
        if let Some(n) = env_num("AGNES_PROXY_HISTORY_KEEP")? {
            self.history_keep_rows = n;
        }
        if let Some(n) = env_num("AGNES_PROXY_HISTORY_TTL")? {
            self.history_ttl_secs = n;
        }
        if let Some(n) = env_num("AGNES_PROXY_BLOB_CACHE")? {
            self.blob_cache_bytes = n;
        }
        if let Some(n) = env_num("AGNES_PROXY_HISTORY_CACHE")? {
            self.history_cache_size = n;
        }
        // `AGNES_PROXY_SLOTS="sk-a,sk-b"` wins over the file.
        if let Ok(v) = std::env::var("AGNES_PROXY_SLOTS") {
            let slots: Vec<SlotSeed> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .enumerate()
                .map(|(i, key)| SlotSeed {
                    name: format!("env-{i}"),
                    key: key.to_string(),
                })
                .collect();
            if !slots.is_empty() {
                self.slots = slots;
            }
        }
        Ok(())
    }
}

#[allow(clippy::result_large_err)]
fn env_num<T: std::str::FromStr>(name: &'static str) -> Result<Option<T>, ConfigError> {
    let Ok(raw) = std::env::var(name) else {
        return Ok(None);
    };
    raw.trim()
        .parse::<T>()
        .map(Some)
        .map_err(|_| ConfigError::Env {
            name,
            kind: std::any::type_name::<T>(),
        })
}
