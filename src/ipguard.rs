//! Per-IP brute-force guard: a short failure ring plus a long flip blacklist.
//!
//! Two independent locks, both `RwLock` because the hot path is a read:
//!
//! | state | structure | access pattern |
//! |---|---|---|
//! | failures | `BloomRing<8, 256>`, one window per `window_secs` (default 120 s) | read on every login attempt, written only on a failure |
//! | bans | 2-slot flip blacklist, one epoch per `ban_secs` (default 1800 s) | **read on every API request** by the middleware, written only when an IP escalates |
//!
//! Keeping the two apart means the per-request ban check takes a read lock and
//! never waits behind a login failure write.
//!
//! Escalation: 3 filled windows → 12-bit proof of work, 4–7 → 16 bits, all 8
//! windows → long ban (1–2 epochs, i.e. 30–60 minutes).
//!
//! Challenges are stateless (`HMAC(secret, ip_hash ‖ difficulty ‖ minute)`), so
//! the guard holds no per-IP records at all.

use crate::bloom::Bloom;
use crate::time_buckets::BloomRing;
use llm_auth::mac::Mac;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};

/// Windows of failure history. Filling every one escalates to a ban.
const SEEN_WINDOWS: usize = 8;
const SEEN_WORDS: usize = 256;
const BAN_WORDS: usize = 512;

/// Failing windows before a challenge is required.
pub const FAIL_CHALLENGE: usize = 3;
/// All windows filled ⇒ long ban.
pub const FAIL_BAN: usize = SEEN_WINDOWS;

pub enum Verdict {
    Ok,
    Challenge { difficulty: u8 },
    Banned { retry_after: u64 },
}

#[derive(Clone, Debug)]
pub struct Challenge {
    pub id: String,
    pub difficulty: u8,
}

// ---------------------------------------------------------------------------
// Failure ring (short history)
// ---------------------------------------------------------------------------

struct Fails {
    window: u64,
    ring: BloomRing<SEEN_WINDOWS, SEEN_WORDS>,
}

impl Fails {
    const fn const_new() -> Self {
        Self {
            window: 0,
            ring: BloomRing::new(),
        }
    }

    fn needs_tick(&self, now: u64, period: u64) -> bool {
        self.window == 0 || now / period > self.window
    }

    fn tick(&mut self, now: u64, period: u64) {
        let w = now / period;
        if self.window == 0 {
            self.window = w;
            return;
        }
        while self.window < w {
            self.ring.step();
            self.window += 1;
        }
    }

    fn count(&self, key: u64) -> usize {
        self.ring.hits(key).count()
    }

    fn insert(&mut self, key: u64) {
        self.ring.insert(key);
    }
}

// ---------------------------------------------------------------------------
// Flip blacklist (long bans)
// ---------------------------------------------------------------------------

struct FlipBan {
    slots: [Bloom<BAN_WORDS>; 2],
    active: usize,
    epoch_start: u64,
}

impl FlipBan {
    const fn const_new() -> Self {
        Self {
            slots: [const { Bloom::new() }; 2],
            active: 0,
            epoch_start: 0,
        }
    }

    fn needs_tick(&self, now: u64, period: u64) -> bool {
        self.epoch_start == 0 || now >= self.epoch_start + period
    }

    fn tick(&mut self, now: u64, period: u64) {
        if self.epoch_start == 0 {
            self.epoch_start = now - now % period;
            return;
        }
        while now >= self.epoch_start + period {
            self.active = 1 - self.active;
            self.epoch_start += period;
            // Wipe the demoted slot: its bans already served two epochs and it
            // is promoted again next flip.
            self.slots[1 - self.active].clear();
        }
    }

    fn contains(&self, key: u64) -> bool {
        self.slots[self.active].contains(key)
    }

    /// Write into both slots: the active one serves now, the standby one keeps
    /// the ban alive across the next flip.
    fn ban(&mut self, key: u64) {
        self.slots[self.active].insert(key);
        self.slots[1 - self.active].insert(key);
    }

    fn remaining(&self, now: u64, period: u64) -> u64 {
        (self.epoch_start + period).saturating_sub(now)
    }
}

// All three live in `.bss` — constructing them on the stack would overflow.
static FAILS: RwLock<Fails> = RwLock::new(Fails::const_new());
static BAN: RwLock<FlipBan> = RwLock::new(FlipBan::const_new());

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

pub struct IpGuard {
    salt: u64,
    /// HMAC key for stateless challenges.
    secret: Mac,
    /// Length of one failure window (seconds).
    window_secs: u64,
    /// One ban epoch (seconds).
    ban_secs: u64,
}

impl IpGuard {
    pub fn new(window_secs: u64, ban_secs: u64) -> Self {
        Self {
            salt: rand::random(),
            secret: Mac::new(&rand::random::<[u8; 32]>()),
            window_secs: window_secs.max(1),
            ban_secs: ban_secs.max(1),
        }
    }

    /// Salted hash so no raw address is ever held.
    pub fn hash(&self, ip: &str) -> u64 {
        let mut h = Sha256::new();
        h.update(self.salt.to_le_bytes());
        h.update(ip.as_bytes());
        let d = h.finalize();
        u64::from_le_bytes(d[..8].try_into().expect("8 bytes"))
    }

    fn window(&self) -> u64 {
        crate::state::now_secs()
    }

    /// Cheap gate for every request: `Some(remaining_secs)` when banned.
    /// Read-locked on the hot path.
    pub fn is_banned(&self, ip: &str) -> Option<u64> {
        let key = self.hash(ip);
        let now = self.window();
        {
            let b = BAN.read();
            if !b.needs_tick(now, self.ban_secs) {
                return b.contains(key).then(|| b.remaining(now, self.ban_secs));
            }
        }
        let mut b = BAN.write();
        b.tick(now, self.ban_secs);
        b.contains(key).then(|| b.remaining(now, self.ban_secs))
    }

    /// Failing windows observed for this IP (0..=SEEN_WINDOWS).
    pub fn failures(&self, ip: &str) -> usize {
        let key = self.hash(ip);
        let now = self.window();
        {
            let f = FAILS.read();
            if !f.needs_tick(now, self.window_secs) {
                return f.count(key);
            }
        }
        let mut f = FAILS.write();
        f.tick(now, self.window_secs);
        f.count(key)
    }

    /// What the next login attempt from this IP must do.
    pub fn check(&self, ip: &str) -> Verdict {
        if let Some(wait) = self.is_banned(ip) {
            return Verdict::Banned { retry_after: wait };
        }
        let n = self.failures(ip);
        if n >= FAIL_BAN {
            return self.ban(ip);
        }
        match difficulty_for(n) {
            Some(d) => Verdict::Challenge { difficulty: d },
            None => Verdict::Ok,
        }
    }

    /// Record a failed attempt and report the new escalation level.
    pub fn on_fail(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = self.window();
        let n = {
            let mut f = FAILS.write();
            f.tick(now, self.window_secs);
            f.insert(key);
            f.count(key)
        };
        if n >= FAIL_BAN {
            return self.ban(ip);
        }
        match difficulty_for(n) {
            Some(d) => Verdict::Challenge { difficulty: d },
            None => Verdict::Ok,
        }
    }

    /// Bloom filters cannot forget a key, so a successful login does not
    /// reset anything: the history ages out of the ring on its own.
    pub fn on_success(&self, _ip: &str) {}

    fn ban(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = self.window();
        let mut b = BAN.write();
        b.tick(now, self.ban_secs);
        b.ban(key);
        Verdict::Banned {
            retry_after: self.ban_secs,
        }
    }

    /// Stateless challenge: the id commits to (ip, difficulty, minute).
    pub fn issue_challenge(&self, ip: &str, difficulty: u8) -> Challenge {
        let id = self.challenge_id(ip, difficulty, crate::state::now_secs() / 60);
        Challenge { id, difficulty }
    }

    fn challenge_id(&self, ip: &str, difficulty: u8, minute: u64) -> String {
        let ip_hash = self.hash(ip);
        let mut buf = [0u8; 17];
        buf[..8].copy_from_slice(&ip_hash.to_le_bytes());
        buf[8] = difficulty;
        buf[9..].copy_from_slice(&minute.to_le_bytes());
        hex::encode(&self.secret.sign(&buf).as_bytes()[..12])
    }

    /// Verify a proof-of-work answer against the current and previous minute.
    /// The difficulty is re-derived from the live failure count, so an answer
    /// minted at a lower level stops working once the level rises.
    pub fn verify_challenge(&self, ip: &str, id: &str, nonce: u64) -> bool {
        let n = self.failures(ip);
        let Some(difficulty) = difficulty_for(n) else {
            return false;
        };
        let now = crate::state::now_secs();
        let minute = now / 60;
        let ok = [minute, minute.saturating_sub(1)]
            .iter()
            .any(|m| self.challenge_id(ip, difficulty, *m) == id);
        ok && pow_ok(id, nonce, difficulty)
    }
}

/// 3 → 12 bits, 4–7 → 16 bits, 8 (every window) → ban.
fn difficulty_for(failures: usize) -> Option<u8> {
    match failures {
        n if n >= FAIL_BAN => None,
        n if n >= 4 => Some(16),
        n if n >= FAIL_CHALLENGE => Some(12),
        _ => None,
    }
}

/// `sha256(challenge || nonce_le)` must start with `difficulty` zero bits.
pub fn pow_ok(challenge: &str, nonce: u64, difficulty: u8) -> bool {
    let mut h = Sha256::new();
    h.update(challenge.as_bytes());
    h.update(nonce.to_le_bytes());
    let d = h.finalize();
    leading_zero_bits(&d) >= difficulty as u32
}

fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut n = 0;
    for &b in d {
        if b == 0 {
            n += 8;
            continue;
        }
        n += b.leading_zeros();
        break;
    }
    n
}
