//! Configuration loading: TOML file + environment overrides.

use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct SlotCfg {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub listen: String,
    pub admin_token: String,
    pub upstream: String,
    #[serde(default = "d_max_retries")]
    pub max_retries: usize,
    #[serde(default = "d_cooldown")]
    pub rate_limit_cooldown_secs: u64,
    #[serde(default = "d_cooldown_max")]
    pub rate_limit_cooldown_max_secs: u64,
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
    /// Length of one brute-force failure window (seconds).
    #[serde(default = "d_guard_window")]
    pub guard_window_secs: u64,
    /// One ban epoch (seconds); bans last 1–2 epochs.
    #[serde(default = "d_guard_ban")]
    pub guard_ban_secs: u64,
    /// Max Responses-API conversations kept in SQLite (oldest pruned).
    #[serde(default = "d_hist_keep")]
    pub history_keep_rows: i64,
    /// Max age (seconds) of a stored response; 0 = keep by count only.
    #[serde(default = "d_hist_ttl")]
    pub history_ttl_secs: i64,
    /// In-memory LRU-ish cache size for `previous_response_id` lookups.
    #[serde(default = "d_hist_cache")]
    pub history_cache_size: usize,
    /// Byte budget for the in-memory image-blob cache.
    #[serde(default = "d_blob_cache")]
    pub blob_cache_bytes: usize,
    #[serde(default)]
    pub slots: Vec<SlotCfg>,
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
    128 * 1024 * 1024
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

impl Config {
    pub fn load() -> anyhow_like::Result<Self> {
        let path = std::env::var("AGNES_PROXY_CONFIG").unwrap_or_else(|_| "config.toml".into());
        let mut cfg: Config = if Path::new(&path).exists() {
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("read config {path}: {e}"))?;
            toml::from_str(&text).map_err(|e| format!("parse config {path}: {e}"))?
        } else {
            eprintln!("[config] {path} not found, using defaults + env");
            Config {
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
        };

        if let Ok(v) = std::env::var("AGNES_PROXY_LISTEN") {
            cfg.listen = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_ADMIN_TOKEN") {
            cfg.admin_token = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_UPSTREAM") {
            cfg.upstream = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_DB") {
            cfg.db_path = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_DATA_DIR") {
            cfg.data_dir = v;
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_GUARD_WINDOW") {
            if let Ok(n) = v.parse() {
                cfg.guard_window_secs = n;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_HISTORY_KEEP") {
            if let Ok(n) = v.parse() {
                cfg.history_keep_rows = n;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_HISTORY_TTL") {
            if let Ok(n) = v.parse() {
                cfg.history_ttl_secs = n;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_BLOB_CACHE") {
            if let Ok(n) = v.parse() {
                cfg.blob_cache_bytes = n;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_HISTORY_CACHE") {
            if let Ok(n) = v.parse() {
                cfg.history_cache_size = n;
            }
        }
        if let Ok(v) = std::env::var("AGNES_PROXY_GUARD_BAN") {
            if let Ok(n) = v.parse() {
                cfg.guard_ban_secs = n;
            }
        }
        // AGNES_PROXY_SLOTS="sk-a,sk-b,sk-c" (env wins over file)
        if let Ok(v) = std::env::var("AGNES_PROXY_SLOTS") {
            let slots: Vec<SlotCfg> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .enumerate()
                .map(|(i, key)| SlotCfg {
                    name: format!("env-{i}"),
                    key: key.to_string(),
                })
                .collect();
            if !slots.is_empty() {
                cfg.slots = slots;
            }
        }

        cfg.upstream = cfg.upstream.trim_end_matches('/').to_string();
        if cfg.slots.is_empty() {
            // Not fatal: slots normally live in the encrypted DB and are
            // managed from the console. This list is only a first-run seed.
            eprintln!("[config] no [[slots]] seed; using the encrypted slot store");
        }
        if cfg.admin_token == "change-me-please" {
            eprintln!("[config] WARNING: default admin_token in use, set a real one");
        }
        Ok(cfg)
    }
}

/// Minimal error alias so we don't pull in anyhow just for config.
pub mod anyhow_like {
    pub type Result<T> = std::result::Result<T, String>;
}
