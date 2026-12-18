//! Per-IP brute-force guard: a short failure ring plus a long flip blacklist.
//!
//! Two independent locks, both `RwLock` because the hot path is a read:
//!
//! | state | structure | access pattern |
//! |---|---|---|
//! | failures | `BloomRing<8, 256>`, one window per `window_secs` | read on every login attempt, written only on a failure |
//! | bans | 2-slot flip blacklist, one epoch per `ban_secs` | **read on every API request**, written only when an IP escalates |
//!
//! Escalation: 3 filled windows → 12-bit proof of work, 4–7 → 16 bits, all 8
//! windows → long ban (1–2 epochs, 30–60 minutes by default).
//!
//! Challenges are stateless — `HMAC(secret, ip_hash ‖ difficulty ‖ minute)` —
//! so the guard keeps no per-IP records at all.

pub mod bloom;
pub mod ring;

use bloom::Bloom;
use llm_auth::mac::Mac;
use parking_lot::RwLock;
use ring::BloomRing;
use sha2::{Digest, Sha256};

/// Windows of failure history; filling every one escalates to a ban.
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

struct Fails {
    window: u64,
    ring: BloomRing<SEEN_WINDOWS, SEEN_WORDS>,
}

impl Fails {
    fn new() -> Box<Self> {
        Box::new(Self {
            window: 0,
            ring: BloomRing::new(),
        })
    }

    fn tick(&mut self, now: u64, period: u64) {
        let w = now / period;
        if self.window == 0 {
            self.window = w;
            return;
        }
        if w <= self.window {
            return;
        }
        // A long idle period only needs to clear the whole ring; stepping the
        // exact number of missed windows would be unbounded work.
        let steps = (w - self.window).min(SEEN_WINDOWS as u64);
        for _ in 0..steps {
            self.ring.step();
        }
        self.window = w;
    }

    fn needs_tick(&self, now: u64, period: u64) -> bool {
        self.window == 0 || now / period > self.window
    }

    fn count(&self, key: u64) -> usize {
        self.ring.hits(key).count()
    }
}

struct FlipBan {
    slots: [Bloom<BAN_WORDS>; 2],
    active: usize,
    /// Index of the epoch the current active slot belongs to.
    epoch: u64,
}

impl FlipBan {
    fn new() -> Box<Self> {
        Box::new(Self {
            slots: [const { Bloom::new() }; 2],
            active: 0,
            epoch: 0,
        })
    }

    fn needs_tick(&self, now: u64, period: u64) -> bool {
        self.epoch == 0 || now / period > self.epoch
    }

    fn tick(&mut self, now: u64, period: u64) {
        let epoch = now / period;
        if self.epoch == 0 {
            self.epoch = epoch;
            return;
        }
        if epoch <= self.epoch {
            return;
        }
        if epoch - self.epoch >= 2 {
            // Everything served its full life; both slots are stale.
            self.slots[0].clear();
            self.slots[1].clear();
            self.active = 0;
        } else {
            self.active = 1 - self.active;
            self.slots[1 - self.active].clear();
        }
        self.epoch = epoch;
    }

    fn contains(&self, key: u64) -> bool {
        self.slots[self.active].contains(key)
    }

    /// Write both slots: the active one serves now, the standby one keeps the
    /// ban alive across the next flip.
    fn ban(&mut self, key: u64) {
        self.slots[self.active].insert(key);
        self.slots[1 - self.active].insert(key);
    }

    fn remaining(&self, now: u64, period: u64) -> u64 {
        ((self.epoch + 1) * period).saturating_sub(now)
    }
}

pub struct IpGuard {
    salt: u64,
    /// HMAC key for stateless challenges.
    secret: Mac,
    /// Length of one failure window (seconds).
    window_secs: u64,
    /// One ban epoch (seconds).
    ban_secs: u64,
    fails: RwLock<Box<Fails>>,
    bans: RwLock<Box<FlipBan>>,
}

impl IpGuard {
    pub fn new(window_secs: u64, ban_secs: u64) -> Self {
        Self {
            salt: rand::random(),
            secret: Mac::new(&rand::random::<[u8; 32]>()),
            window_secs: window_secs.max(1),
            ban_secs: ban_secs.max(1),
            fails: RwLock::new(Fails::new()),
            bans: RwLock::new(FlipBan::new()),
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

    /// Cheap gate for every request: `Some(remaining_secs)` when banned.
    pub fn is_banned(&self, ip: &str) -> Option<u64> {
        let key = self.hash(ip);
        let now = crate::time::now_secs();
        {
            let b = self.bans.read();
            if !b.needs_tick(now, self.ban_secs) {
                return b.contains(key).then(|| b.remaining(now, self.ban_secs));
            }
        }
        let mut b = self.bans.write();
        b.tick(now, self.ban_secs);
        b.contains(key).then(|| b.remaining(now, self.ban_secs))
    }

    /// Failing windows observed for this IP (0..=SEEN_WINDOWS).
    pub fn failures(&self, ip: &str) -> usize {
        let key = self.hash(ip);
        let now = crate::time::now_secs();
        {
            let f = self.fails.read();
            if !f.needs_tick(now, self.window_secs) {
                return f.count(key);
            }
        }
        let mut f = self.fails.write();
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
            Some(difficulty) => Verdict::Challenge { difficulty },
            None => Verdict::Ok,
        }
    }

    /// Record a failed attempt and report the new escalation level.
    pub fn on_fail(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = crate::time::now_secs();
        let n = {
            let mut f = self.fails.write();
            f.tick(now, self.window_secs);
            f.ring.insert(key);
            f.count(key)
        };
        if n >= FAIL_BAN {
            return self.ban(ip);
        }
        match difficulty_for(n) {
            Some(difficulty) => Verdict::Challenge { difficulty },
            None => Verdict::Ok,
        }
    }

    /// Bloom filters cannot forget a key, so success resets nothing: the
    /// history ages out of the ring on its own.
    pub fn on_success(&self, _ip: &str) {}

    fn ban(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = crate::time::now_secs();
        let mut b = self.bans.write();
        b.tick(now, self.ban_secs);
        b.ban(key);
        Verdict::Banned {
            retry_after: self.ban_secs,
        }
    }

    /// Stateless challenge: the id commits to (ip, difficulty, minute).
    pub fn issue_challenge(&self, ip: &str, difficulty: u8) -> Challenge {
        let id = self.challenge_id(ip, difficulty, crate::time::now_secs() / 60);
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
    /// Difficulty is re-derived from the live failure count, so an answer
    /// minted at a lower level stops working once the level rises.
    pub fn verify_challenge(&self, ip: &str, id: &str, nonce: u64) -> bool {
        let Some(difficulty) = difficulty_for(self.failures(ip)) else {
            return false;
        };
        let minute = crate::time::now_secs() / 60;
        let fresh = [minute, minute.saturating_sub(1)]
            .iter()
            .any(|m| self.challenge_id(ip, difficulty, *m) == id);
        fresh && pow_ok(id, nonce, difficulty)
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

/// `sha256(challenge ‖ nonce_le)` must start with `difficulty` zero bits.
pub fn pow_ok(challenge: &str, nonce: u64, difficulty: u8) -> bool {
    let mut h = Sha256::new();
    h.update(challenge.as_bytes());
    h.update(nonce.to_le_bytes());
    leading_zero_bits(&h.finalize()) >= difficulty as u32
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
