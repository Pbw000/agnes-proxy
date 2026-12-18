//! The upstream slot ring: state machine, deterministic selection and reload
//! from the encrypted store.
//!
//! Selection is `fnv1a64(seed) % n` followed by a forward probe over the ring,
//! skipping slots that are disabled, cooling, exhausted, invalid or at their
//! in-flight cap. Every runtime field is atomic, so the read path never takes a
//! write lock; only a reload (console CRUD, startup) replaces the ring.

use crate::config::SlotSeed;
use crate::crypto::{Crypto, CryptoError};
use crate::peek;
use crate::store::{Store, StoreError};
use axum::http::HeaderValue;
use parking_lot::{Mutex, RwLock};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use crate::time::now_secs;

/// Slot health. `Cooling` recovers on its own, the other two are sticky until
/// an operator resets them (or the key is replaced).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SlotStatus {
    Healthy = 0,
    Cooling = 1,
    Exhausted = 2,
    Invalid = 3,
}

impl SlotStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Cooling => "cooling",
            Self::Exhausted => "exhausted",
            Self::Invalid => "invalid",
        }
    }

    #[inline]
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Cooling,
            2 => Self::Exhausted,
            3 => Self::Invalid,
            _ => Self::Healthy,
        }
    }
}

pub struct Slot {
    pub id: i64,
    pub name: String,
    /// Plaintext upstream key: memory only, never persisted.
    pub key: String,
    /// Sealed form from the DB, used to detect "key unchanged" on reload.
    pub key_enc: String,
    pub key_tail: String,
    /// `Bearer <key>`, built once at load time.
    pub auth: HeaderValue,
    /// 0 (unlimited) was already normalised to `usize::MAX`.
    pub max_inflight: usize,
    pub enabled: AtomicBool,
    status: AtomicU8,
    cooldown_until: AtomicU64,
    pub consecutive_rl: AtomicU32,
    pub ok: AtomicU64,
    pub fail: AtomicU64,
    /// Times this slot was reached by a forward probe (`probe > 0`).
    pub probe_hits: AtomicU64,
    pub last_status: AtomicU32,
    pub last_ok_at: AtomicU64,
    pub last_err_at: AtomicU64,
    pub inflight: AtomicU64,
    last_error: Mutex<Option<Box<str>>>,
}

/// RAII in-flight token: every path out of the forward loop releases the slot.
pub struct InFlight<'a>(&'a Slot);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Slot {
    pub fn new(
        id: i64,
        name: String,
        key: String,
        key_enc: String,
        enabled: bool,
        max_inflight: usize,
    ) -> Result<Self, SlotError> {
        let auth = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| SlotError::InvalidKey { name: name.clone() })?;
        Ok(Self {
            id,
            key_tail: key_tail(&key),
            name,
            key,
            key_enc,
            auth,
            max_inflight: if max_inflight == 0 {
                usize::MAX
            } else {
                max_inflight
            },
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
            inflight: AtomicU64::new(0),
            last_error: Mutex::new(None),
        })
    }

    pub fn status(&self) -> SlotStatus {
        SlotStatus::from_u8(self.status.load(Ordering::Relaxed))
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Healthy (or a cooling window that just elapsed), enabled and under the
    /// in-flight cap.
    pub fn is_available(&self) -> bool {
        if !self.is_enabled() || self.inflight.load(Ordering::Relaxed) >= self.max_inflight as u64 {
            return false;
        }
        match self.status() {
            SlotStatus::Healthy => true,
            SlotStatus::Cooling => {
                if self.cooldown_until.load(Ordering::Relaxed) <= now_secs() {
                    // Exactly one racer wins the promotion; the rest see the
                    // updated status on their next load.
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
            SlotStatus::Exhausted | SlotStatus::Invalid => false,
        }
    }

    pub fn cooldown_remaining(&self) -> u64 {
        self.cooldown_until
            .load(Ordering::Relaxed)
            .saturating_sub(now_secs())
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().as_ref().map(|s| s.to_string())
    }

    #[inline]
    pub fn begin(&self) -> InFlight<'_> {
        self.inflight.fetch_add(1, Ordering::Relaxed);
        InFlight(self)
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
        let shift = (n - 1).min(10);
        let cool = base.saturating_mul(1u64 << shift).min(cap).max(base);
        self.cooldown_until
            .store(now_secs() + cool, Ordering::Relaxed);
        self.status
            .store(SlotStatus::Cooling as u8, Ordering::Release);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(body, 429);
    }

    pub fn mark_quota(&self, code: u16, body: &str) {
        self.status
            .store(SlotStatus::Exhausted as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(body, code as u32);
    }

    pub fn mark_invalid(&self, code: u16, body: &str) {
        self.status
            .store(SlotStatus::Invalid as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(body, code as u32);
    }

    pub fn mark_net_err(&self, detail: &str) {
        self.fail.fetch_add(1, Ordering::Relaxed);
        self.set_error(detail, 0);
    }

    /// Manual reset from the console.
    pub fn reset(&self) {
        self.status
            .store(SlotStatus::Healthy as u8, Ordering::Release);
        self.cooldown_until.store(0, Ordering::Relaxed);
        self.consecutive_rl.store(0, Ordering::Relaxed);
    }

    fn set_error(&self, body: &str, code: u32) {
        *self.last_error.lock() = Some(truncate(body, 300));
        self.last_status.store(code, Ordering::Relaxed);
        self.last_err_at.store(now_secs(), Ordering::Relaxed);
    }
}

fn key_tail(key: &str) -> String {
    if key.len() > 8 {
        format!("…{}", &key[key.len() - 4..])
    } else {
        "…".into()
    }
}

/// First `max` chars of `s`, with an ellipsis when truncated.
fn truncate(s: &str, max: usize) -> Box<str> {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.into();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out.into_boxed_str()
}

#[derive(Debug, thiserror::Error)]
pub enum SlotError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("upstream key of slot '{name}' is not a valid header value")]
    InvalidKey { name: String },
}

/// The slot ring. Reads clone an `Arc`; writes replace the whole vector.
#[derive(Default)]
pub struct SlotTable {
    ring: RwLock<Vec<Arc<Slot>>>,
}

impl SlotTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.ring.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copy of the ring handles (console views, probes).
    pub fn snapshot(&self) -> Vec<Arc<Slot>> {
        self.ring.read().clone()
    }

    pub fn by_id(&self, id: i64) -> Option<Arc<Slot>> {
        self.ring.read().iter().find(|s| s.id == id).cloned()
    }

    pub fn by_name(&self, name: &str) -> Option<Arc<Slot>> {
        self.ring.read().iter().find(|s| s.name == name).cloned()
    }

    /// Deterministic selection: pinned slot first (video polling), then the
    /// hash home and a forward probe. Returns the probe distance for logging.
    pub fn pick(&self, seed: u64, pinned: Option<&str>) -> Option<(Arc<Slot>, usize)> {
        let ring = self.ring.read();
        if let Some(name) = pinned
            && let Some(s) = ring.iter().find(|s| s.name == name)
            && s.is_available()
        {
            return Some((s.clone(), 0));
        }
        let n = ring.len();
        if n == 0 {
            return None;
        }
        let start = (seed % n as u64) as usize;
        for i in 0..n {
            let slot = &ring[(start + i) % n];
            if slot.is_available() {
                return Some((slot.clone(), i));
            }
        }
        None
    }

    /// Rebuild the ring from the DB. A slot whose id *and* sealed key are
    /// unchanged keeps its runtime counters and status.
    pub fn reload(
        &self,
        store: &Store,
        crypto: &Crypto,
        max_inflight: usize,
    ) -> Result<(), SlotError> {
        let rows = store.list_slots()?;
        let old = self.ring.read();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(kept) = old
                .iter()
                .find(|s| s.id == r.id && s.key_enc == r.key_enc)
                .cloned()
            {
                kept.enabled.store(r.enabled, Ordering::Relaxed);
                out.push(kept);
                continue;
            }
            let plain = crypto.open(&r.key_enc)?;
            out.push(Arc::new(Slot::new(
                r.id,
                r.name,
                plain,
                r.key_enc,
                r.enabled,
                max_inflight,
            )?));
        }
        drop(old);
        *self.ring.write() = out;
        Ok(())
    }

    /// Import `[[slots]]` seeds when the slot table is still empty.
    pub fn seed_from_config(
        &self,
        store: &Store,
        crypto: &Crypto,
        seeds: &[SlotSeed],
    ) -> Result<usize, SlotError> {
        if store.count_slots()? > 0 {
            return Ok(0);
        }
        let mut n = 0;
        for seed in seeds {
            let enc = crypto.seal(&seed.key)?;
            store.insert_slot(
                &seed.name,
                &enc,
                &key_tail(&seed.key),
                true,
                "imported from config",
            )?;
            n += 1;
        }
        Ok(n)
    }
}

/// FNV-1a 64: zero dependency, deterministic across releases.
#[inline]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

/// Slot seed of a forwarded request body: hash of the first user message text.
///
/// Bodies above the parse cap (or without a user turn) fall back to hashing the
/// first 64 KiB of the raw buffer, which stays deterministic for a given
/// payload without ever building a JSON tree for multi-megabyte images.
pub fn seed_from_body(body: &[u8]) -> u64 {
    const PARSE_CAP: usize = 1 << 20; // bytes — 1 MiB
    if body.len() <= PARSE_CAP
        && let Some(text) = peek::first_user_text(body)
    {
        return fnv1a64(text.as_bytes());
    }
    let cap = body.len().min(64 * 1024);
    fnv1a64(&body[..cap])
}

/// Used by the video-pin path to keep request timestamps monotonic in logs.
#[inline]
pub fn elapsed_ms(t0: Instant) -> u64 {
    t0.elapsed().as_millis() as u64
}
