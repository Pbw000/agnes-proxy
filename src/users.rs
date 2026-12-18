//! Gateway keys (local tenants) and their per-minute request cap.
//!
//! Keys are never stored in plaintext: the database keeps `sha256(key)` and a
//! display prefix. Authentication is therefore a map lookup keyed by the
//! digest, which also makes the comparison independent of the secret bytes.
//!
//! The RPM window is one atomic `u64` — `(window, count)` packed — updated with
//! a CAS loop, so the hot path neither locks nor allocates.

use crate::store::{Store, StoreError, UserRow};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::time::now_secs;

pub struct User {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub enabled: bool,
    /// 0 = unlimited.
    pub rpm_limit: u32,
    pub rpm: Arc<RpmWindow>,
}

/// Fixed-window (60 s) request counter, lock-free.
#[derive(Default)]
pub struct RpmWindow {
    state: AtomicU64,
}

impl RpmWindow {
    /// Count one request. Returns `Err(retry_after_secs)` when the cap is hit.
    pub fn check(&self, limit: u32) -> Result<(), u64> {
        let now = now_secs();
        let window = (now / 60) as u32;
        loop {
            let cur = self.state.load(Ordering::Relaxed);
            let cur_window = (cur >> 32) as u32;
            let count = cur as u32;
            let (next_window, next_count) = if cur_window == window {
                (window, count.saturating_add(1))
            } else {
                (window, 1)
            };
            if limit > 0 && next_count > limit {
                return Err(60 - now % 60);
            }
            let packed = ((next_window as u64) << 32) | next_count as u64;
            if self
                .state
                .compare_exchange_weak(cur, packed, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    pub fn used_this_minute(&self) -> u32 {
        let cur = self.state.load(Ordering::Relaxed);
        if (cur >> 32) as u32 == (now_secs() / 60) as u32 {
            cur as u32
        } else {
            0
        }
    }
}

/// `sha256(key)` addressed registry of gateway keys.
#[derive(Default)]
pub struct Users {
    map: RwLock<HashMap<[u8; 32], Arc<User>>>,
}

impl Users {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn count(&self) -> usize {
        self.map.read().len()
    }

    /// Authenticate a plaintext gateway key. Disabled keys never resolve.
    pub fn auth(&self, key: &str) -> Option<Arc<User>> {
        let digest = sha256(key);
        let map = self.map.read();
        let user = map.get(&digest)?;
        user.enabled.then(|| user.clone())
    }

    pub fn by_id(&self, id: i64) -> Option<Arc<User>> {
        self.map.read().values().find(|u| u.id == id).cloned()
    }

    pub fn snapshot(&self) -> Vec<Arc<User>> {
        self.map.read().values().cloned().collect()
    }

    /// Rebuild from the DB, preserving each key's RPM counter.
    pub fn reload(&self, store: &Store) -> Result<(), StoreError> {
        let rows: Vec<UserRow> = store.list_users()?;
        let old = self.map.read();
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            let Some(digest) = parse_hash(&r.key_hash) else {
                continue;
            };
            let rpm = old.get(&digest).map(|u| u.rpm.clone()).unwrap_or_default();
            map.insert(
                digest,
                Arc::new(User {
                    id: r.id,
                    name: r.name,
                    key_prefix: r.key_prefix,
                    enabled: r.enabled,
                    rpm_limit: r.rpm_limit,
                    rpm,
                }),
            );
        }
        drop(old);
        *self.map.write() = map;
        Ok(())
    }
}

pub fn sha256(s: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    hasher.finalize().into()
}

pub fn hex_hash(h: &[u8; 32]) -> String {
    hex::encode(h)
}

fn parse_hash(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

/// Fresh gateway key: `sk-agnes-` + 40 hex chars (160 random bits).
pub fn gen_local_key() -> String {
    let raw: [u8; 20] = rand::random();
    let mut out = String::with_capacity(49);
    out.push_str("sk-agnes-");
    out.push_str(&hex::encode(raw));
    out
}
