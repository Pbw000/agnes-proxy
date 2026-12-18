//! Per-IP brute-force guard: one time-bucketed Bloom filter for failures plus
//! a two-slot flip blacklist.
//!
//! No hash maps. State is three fixed-size bit arrays:
//!
//! * **Failure ring** — [`BloomRing`] of 128 ten-second windows (≈21 minutes of
//!   history). The failure count of an IP is `hits(ip).count()`, i.e. *in how
//!   many recent windows did this IP fail*. Repeated failures inside one window
//!   collapse into one, which is exactly the desired behaviour for a slow-down
//!   ladder (no attacker can burn 5 guesses in 3 seconds to skip a level).
//! * **Flip blacklist** — `[Bloom; 2]` with an epoch pointer. A ban is written
//!   into the active slot (and into the standby slot when more than half the
//!   period has already elapsed, so a ban always lasts at least half a period).
//!   On each epoch flip the incoming slot is cleared; the outgoing one keeps
//!   its bans for one more period. Fixed memory, no expiry bookkeeping.
//!
//! Escalation: 3 failing windows → proof-of-work challenge (12 bits), 4 → 16
//! bits, 5 → ban for one epoch.
//!
//! Challenges are stateless: `id = HMAC(secret, ip_hash ‖ difficulty ‖ minute)`,
//! valid for the current and previous minute, and bound to the difficulty — so
//! raising the difficulty automatically invalidates older answers.

use crate::bloom::Bloom;
use crate::time_buckets::BloomRing;
use llm_auth::mac::Mac;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

/// Failure history window.
pub const WINDOW_SECS: u64 = 10;
const SEEN_WINDOWS: usize = 64;
const SEEN_WORDS: usize = 256;

/// Ban period (one flip epoch).
pub const BAN_SECS: u64 = 900;
const BAN_WORDS: usize = 512;

/// Failing windows before a challenge is required.
pub const FAIL_CHALLENGE: usize = 3;
/// Failing windows before the IP is banned.
pub const FAIL_BAN: usize = 5;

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

/// Two Bloom slots with an epoch pointer.
struct FlipBan {
    slots: [Bloom<BAN_WORDS>; 2],
    active: usize,
    epoch_start: u64,
}

impl FlipBan {
    /// Const constructor: the whole guard lives in `.bss`, so no large value
    /// is ever built on the stack (a 128 KiB array on a 1 MiB thread stack
    /// overflows in debug builds).
    const fn const_new() -> Self {
        Self {
            slots: [const { Bloom::new() }; 2],
            active: 0,
            epoch_start: 0,
        }
    }

    fn tick(&mut self, now: u64) {
        while now >= self.epoch_start + BAN_SECS {
            self.active = 1 - self.active;
            self.epoch_start += BAN_SECS;
            // Wipe the slot that was just demoted: its bans have already
            // served two full periods and it will be promoted next flip.
            self.slots[1 - self.active].clear();
        }
    }

    fn contains(&self, key: u64) -> bool {
        self.slots[self.active].contains(key)
    }

    /// Write into both slots: the active one serves now, the standby one
    /// keeps the ban alive across the next flip.
    fn ban(&mut self, key: u64, _now: u64) {
        self.slots[self.active].insert(key);
        self.slots[1 - self.active].insert(key);
    }

    fn remaining(&self, now: u64) -> u64 {
        (self.epoch_start + BAN_SECS).saturating_sub(now)
    }
}

struct Inner {
    window: u64,
    fails: BloomRing<SEEN_WINDOWS, SEEN_WORDS>,
    ban: FlipBan,
}

impl Inner {
    const fn const_new() -> Self {
        Self {
            window: 0,
            fails: BloomRing::new(),
            ban: FlipBan::const_new(),
        }
    }
}

/// Global guard state. `Mutex::new` and the whole `Inner` initialiser are
/// `const`, so the arrays are placed in `.bss` instead of being constructed
/// on the stack.
static INNER: Mutex<Inner> = Mutex::new(Inner::const_new());

pub struct IpGuard {
    salt: u64,
    /// HMAC key for stateless challenges.
    secret: Mac,
}

impl Default for IpGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl IpGuard {
    pub fn new() -> Self {
        Self {
            salt: rand::random(),
            secret: Mac::new(&rand::random::<[u8; 32]>()),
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

    fn tick(g: &mut Inner, now: u64) {
        if g.window == 0 {
            g.window = now / WINDOW_SECS;
        }
        if g.ban.epoch_start == 0 {
            g.ban.epoch_start = now - now % BAN_SECS;
        }
        let w = now / WINDOW_SECS;
        while g.window < w {
            g.fails.step();
            g.window += 1;
        }
        g.ban.tick(now);
    }

    /// Cheap gate for every request: `Some(remaining_secs)` when banned.
    pub fn is_banned(&self, ip: &str) -> Option<u64> {
        let key = self.hash(ip);
        let now = crate::state::now_secs();
        let mut g = INNER.lock();
        Self::tick(&mut g, now);
        g.ban.contains(key).then(|| g.ban.remaining(now))
    }

    /// Failing windows observed for this IP (0..=SEEN_WINDOWS).
    pub fn failures(&self, ip: &str) -> usize {
        let key = self.hash(ip);
        let now = crate::state::now_secs();
        let mut g = INNER.lock();
        Self::tick(&mut g, now);
        g.fails.hits(key).count()
    }

    /// What the next login attempt from this IP must do.
    pub fn check(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = crate::state::now_secs();
        let mut g = INNER.lock();
        Self::tick(&mut g, now);

        if g.ban.contains(key) {
            return Verdict::Banned {
                retry_after: g.ban.remaining(now),
            };
        }
        let n = g.fails.hits(key).count();
        if n >= FAIL_BAN {
            g.ban.ban(key, now);
            return Verdict::Banned {
                retry_after: BAN_SECS,
            };
        }
        match difficulty_for(n) {
            Some(d) => Verdict::Challenge { difficulty: d },
            None => Verdict::Ok,
        }
    }

    /// Record a failed attempt and report the new escalation level.
    pub fn on_fail(&self, ip: &str) -> Verdict {
        let key = self.hash(ip);
        let now = crate::state::now_secs();
        let mut g = INNER.lock();
        Self::tick(&mut g, now);

        g.fails.insert(key);
        let n = g.fails.hits(key).count();
        if n >= FAIL_BAN {
            g.ban.ban(key, now);
            Verdict::Banned {
                retry_after: BAN_SECS,
            }
        } else {
            match difficulty_for(n) {
                Some(d) => Verdict::Challenge { difficulty: d },
                None => Verdict::Ok,
            }
        }
    }

    pub fn on_success(&self, _ip: &str) {
        // Bloom filters cannot forget a key; a successful login simply resets
        // nothing. The IP's history ages out of the ring on its own.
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
        hex::encode(&self.secret.sign(&buf).as_bytes()[..16])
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

/// 3 → 12 bits, 4 → 16 bits, 5+ → ban.
fn difficulty_for(failures: usize) -> Option<u8> {
    match failures {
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
