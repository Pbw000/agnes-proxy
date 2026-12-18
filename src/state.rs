//! Shared runtime state: slots (upstream keys), local API keys, counters.

use crate::config::Config;
use crate::crypto::Crypto;
use crate::store::{LogRow, Store, UserRow};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

#[inline]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SlotStatus {
    Healthy = 0,
    /// 429: RPM / quota window exceeded. Temporary, auto-recovers.
    Cooling = 1,
    /// 402 / 403-quota: balance, credits or subscription exhausted. Sticky.
    Exhausted = 2,
    /// 401 / 403-auth: key invalid or revoked. Sticky.
    Invalid = 3,
}

impl SlotStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SlotStatus::Healthy => "healthy",
            SlotStatus::Cooling => "cooling",
            SlotStatus::Exhausted => "exhausted",
            SlotStatus::Invalid => "invalid",
        }
    }
    fn from_u8(v: u8) -> Self {
        match v {
            1 => SlotStatus::Cooling,
            2 => SlotStatus::Exhausted,
            3 => SlotStatus::Invalid,
            _ => SlotStatus::Healthy,
        }
    }
}

pub struct Slot {
    pub id: i64,
    pub name: String,
    /// Plaintext upstream key, only ever in memory.
    pub key: String,
    /// Sealed form, as stored in the DB (used to detect "key unchanged").
    pub key_enc: String,
    pub key_tail: String,
    pub enabled: AtomicBool,
    status: AtomicU8,
    cooldown_until: AtomicU64,
    pub consecutive_rl: AtomicU32,
    pub ok: AtomicU64,
    pub fail: AtomicU64,
    /// Times this slot was chosen as a forward probe (probe > 0).
    pub probe_hits: AtomicU64,
    pub last_status: AtomicU32,
    pub last_ok_at: AtomicU64,
    pub last_err_at: AtomicU64,
    last_error: Mutex<Option<String>>,
    pub inflight: AtomicU64,
    /// 0 = unlimited
    pub max_inflight: usize,
}

impl Slot {
    pub fn new(
        id: i64,
        name: String,
        key: String,
        key_enc: String,
        enabled: bool,
        max_inflight: usize,
    ) -> Self {
        let tail = key_tail(&key);
        Self {
            id,
            name,
            key,
            key_enc,
            key_tail: tail,
            enabled: AtomicBool::new(enabled),
            status: AtomicU8::new(SlotStatus::Healthy as u8),
            cooldown_until: AtomicU64::new(0),
            consecutive_rl: AtomicU32::new(0),
            ok: AtomicU64::new(0),
            fail: AtomicU64::new(0),
            probe_hits: AtomicU64::new(0),
            last_status: AtomicU32::new(0),
            last_ok_at: AtomicU64::new(0),
            last_err_at: AtomicU64::new(0),
            last_error: Mutex::new(None),
            inflight: AtomicU64::new(0),
            max_inflight: if max_inflight == 0 {
                usize::MAX
            } else {
                max_inflight
            },
        }
    }

    pub fn status(&self) -> SlotStatus {
        SlotStatus::from_u8(self.status.load(Ordering::Relaxed))
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Healthy, enabled, under the in-flight cap, or cooling whose window
    /// already elapsed (auto-promote).
    pub fn is_available(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if self.inflight.load(Ordering::Relaxed) >= self.max_inflight as u64 {
            return false;
        }
        match self.status() {
            SlotStatus::Healthy => true,
            SlotStatus::Cooling => {
                if self.cooldown_until.load(Ordering::Relaxed) <= now_secs() {
                    self.status
                        .compare_exchange(
                            SlotStatus::Cooling as u8,
                            SlotStatus::Healthy as u8,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    pub fn cooldown_remaining(&self) -> u64 {
        self.cooldown_until
            .load(Ordering::Relaxed)
            .saturating_sub(now_secs())
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }

    fn set_error(&self, msg: String, code: u32) {
        *self.last_error.lock() = Some(msg);
        self.last_status.store(code, Ordering::Relaxed);
        self.last_err_at.store(now_secs(), Ordering::Relaxed);
    }

    pub fn mark_ok(&self) {
        self.status
            .store(SlotStatus::Healthy as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.consecutive_rl.store(0, Ordering::Relaxed);
        self.ok.fetch_add(1, Ordering::Relaxed);
        self.last_ok_at.store(now_secs(), Ordering::Relaxed);
    }

    pub fn mark_429(&self, body: &str, base: u64, cap: u64) {
        let n = self.consecutive_rl.fetch_add(1, Ordering::AcqRel) + 1;
        let shift = (n - 1).min(16);
        let cool = base
            .saturating_mul(1u64 << shift.min(10))
            .min(cap)
            .max(base);
        self.cooldown_until
            .store(now_secs() + cool, Ordering::Relaxed);
        self.status
            .store(SlotStatus::Cooling as u8, Ordering::Release);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(
            format!("429 rate-limited, cooldown {cool}s: {}", trim(body)),
            429,
        );
    }

    pub fn mark_quota(&self, code: u16, body: &str) {
        self.status
            .store(SlotStatus::Exhausted as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(
            format!("{code} quota/credits exhausted: {}", trim(body)),
            code as u32,
        );
    }

    pub fn mark_invalid(&self, code: u16, body: &str) {
        self.status
            .store(SlotStatus::Invalid as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(format!("{code} key rejected: {}", trim(body)), code as u32);
    }

    pub fn mark_net_err(&self, body: &str) {
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(format!("upstream error: {}", trim(body)), 0);
    }

    /// Manual reset from the admin console.
    pub fn reset(&self) {
        self.status
            .store(SlotStatus::Healthy as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.consecutive_rl.store(0, Ordering::Relaxed);
    }
}

pub fn key_tail(key: &str) -> String {
    if key.len() > 8 {
        format!("…{}", &key[key.len() - 4..])
    } else {
        "…".into()
    }
}

fn trim(s: &str) -> String {
    let s = s.trim();
    let mut out: String = s.chars().take(300).collect();
    if s.chars().count() > 300 {
        out.push('…');
    }
    out
}

/// Fixed-window per-minute counter (60 s windows, cheap and good enough for
/// a client-facing RPM cap).
#[derive(Default)]
pub struct RpmWindow {
    window: AtomicU64,
    count: AtomicU32,
}

impl RpmWindow {
    /// Count one request. `limit == 0` means unlimited.
    /// Returns `Err(retry_after_secs)` when the cap is exceeded.
    pub fn check(&self, limit: u32) -> Result<(), u64> {
        let now = now_secs();
        let w = now / 60;
        let mut cur = self.window.load(Ordering::Relaxed);
        if cur != w {
            if self
                .window
                .compare_exchange(cur, w, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.count.store(0, Ordering::Relaxed);
            } else {
                cur = self.window.load(Ordering::Relaxed);
                if cur != w {
                    // Another thread just rotated; treat as a fresh window.
                    self.count.store(0, Ordering::Relaxed);
                }
            }
        }
        let n = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        if limit > 0 && n > limit {
            return Err(60 - now % 60);
        }
        Ok(())
    }

    pub fn used_this_minute(&self) -> u32 {
        if self.window.load(Ordering::Relaxed) == now_secs() / 60 {
            self.count.load(Ordering::Relaxed)
        } else {
            0
        }
    }
}

pub struct User {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub enabled: bool,
    /// 0 = unlimited
    pub rpm_limit: u32,
    pub rpm: Arc<RpmWindow>,
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub crypto: Arc<Crypto>,
    pub slots: Arc<RwLock<Vec<Arc<Slot>>>>,
    pub client: reqwest::Client,
    pub store: Arc<Store>,
    /// sha256(local key) -> user
    pub users: Arc<RwLock<HashMap<[u8; 32], Arc<User>>>>,
    pub log_tx: mpsc::UnboundedSender<LogRow>,
    pub started_at: u64,
    /// video_id -> (slot name, expiry). Video polling must hit the account
    /// that created the task, so we pin it at creation time.
    pub video_slots: Arc<Mutex<HashMap<String, (String, u64)>>>,
    pub admin: Arc<AdminAccount>,
}

/// Single administrator account (no multi-user admin system by design).
pub struct AdminAccount {
    pub username: RwLock<String>,
    pub pw_tag: RwLock<String>,
    /// Failed-login bookkeeping, keyed by `ip|username`.
    pub fails: Mutex<HashMap<String, (u32, u64)>>,
}

impl AdminAccount {
    /// Record a failed login; returns the lockout duration applied (0 = none).
    pub fn fail(&self, key: &str) -> u64 {
        let mut m = self.fails.lock();
        let now = now_secs();
        let e = m.entry(key.to_string()).or_insert((0, 0));
        e.0 = e.0.saturating_add(1);
        if e.0 >= 5 {
            let over = e.0 - 5;
            let lock = 300u64.saturating_mul(1u64 << over.min(4)).min(3600);
            e.1 = now + lock;
            return lock;
        }
        0
    }

    pub fn locked_for(&self, key: &str) -> u64 {
        let m = self.fails.lock();
        m.get(key)
            .map(|(_, until)| until.saturating_sub(now_secs()))
            .unwrap_or(0)
    }

    pub fn succeed(&self, key: &str) {
        self.fails.lock().remove(key);
    }
}

impl AppState {
    pub fn slot_by_id(&self, id: i64) -> Option<Arc<Slot>> {
        self.slots.read().iter().find(|s| s.id == id).cloned()
    }

    /// Constant-time-ish lookup: we hash then do a map lookup (map lookup is
    /// already keyed by the digest, so no timing leak on the secret itself).
    pub fn auth(&self, key: &str) -> Option<Arc<User>> {
        let h = sha256(key);
        let map = self.users.read();
        let u = map.get(&h)?;
        if !u.enabled {
            return None;
        }
        Some(u.clone())
    }

    pub fn reload_users(&self) -> Result<(), String> {
        let rows: Vec<UserRow> = self.store.list_users()?;
        let old = self.users.read();
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            if let Some(h) = parse_hash(&r.key_hash) {
                // Keep the RPM counter across reloads.
                let rpm = old
                    .get(&h)
                    .map(|u| u.rpm.clone())
                    .unwrap_or_else(|| Arc::new(RpmWindow::default()));
                map.insert(
                    h,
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
        }
        drop(old);
        *self.users.write() = map;
        Ok(())
    }

    /// Rebuild the in-memory slot ring from the DB. Slots whose name and
    /// sealed key are unchanged keep their runtime counters and status.
    pub fn reload_slots(&self) -> Result<(), String> {
        let rows = self.store.list_slots()?;
        let old = self.slots.read();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let keep = old
                .iter()
                .find(|s| s.id == r.id && s.key_enc == r.key_enc)
                .cloned();
            if let Some(s) = keep {
                s.enabled.store(r.enabled, Ordering::Relaxed);
                out.push(s);
                continue;
            }
            let plain = self.crypto.open(&r.key_enc)?;
            out.push(Arc::new(Slot::new(
                r.id,
                r.name,
                plain,
                r.key_enc,
                r.enabled,
                self.cfg.slot_max_inflight,
            )));
        }
        drop(old);
        *self.slots.write() = out;
        Ok(())
    }

    /// Import `[[slots]]` from the config file on first start (DB empty).
    pub fn seed_slots_from_config(&self) -> Result<usize, String> {
        if self.store.count_slots()? > 0 {
            return Ok(0);
        }
        let mut n = 0;
        for s in &self.cfg.slots {
            let enc = self.crypto.seal(&s.key)?;
            self.store.insert_slot(
                &s.name,
                &enc,
                &key_tail(&s.key),
                true,
                "imported from config.toml",
            )?;
            n += 1;
        }
        if n > 0 {
            self.reload_slots()?;
        }
        Ok(n)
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
    let v = hex::decode(s).ok()?;
    v.try_into().ok()
}

/// Generate a local proxy key: `sk-agnes-<40 hex>`.
pub fn gen_local_key() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::with_capacity(40);
    for round in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(now_secs());
        h.write_u32(std::process::id());
        h.write_u32(round);
        h.write_u128(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        out.push_str(&format!("{:016x}", h.finish()));
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(h.finish());
        out.push_str(&format!("{:04x}", (h2.finish() >> 32) as u32));
    }
    format!("sk-agnes-{}", &out[..40])
}
