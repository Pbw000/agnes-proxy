#![allow(dead_code)]
// vendored from llm-utils; some ring helpers are unused here
// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Time-bucketed dedupe: a ring of [`Bloom`] buckets answering "in
//! which recent windows was this key seen?".
//!
//! The ring holds `N` buckets, one per window. A key inserted in window `w`
//! is reported for windows `w` to `w + N - 1`; the [`step`](BloomRing::step)
//! into window `w + N` wipes the bucket it reuses. Nothing expires per key:
//! rotation is one `clear` per window.
//!
//! Time is the caller's. The ring never reads a clock, it only counts steps,
//! so a window is whatever the caller decides: a timer tick, a wall-clock
//! boundary, a number of requests. Locking and policy (blacklists, rate
//! limits, unlock-on-expiry) stay with the caller as well.

use crate::bloom::Bloom;

/// `N` buckets, each a [`Bloom`] of `WORDS` words; one bucket per window.
///
/// `N` must be a power of two (`1 << n`) so that wrapping the bucket
/// index is a mask. `0` is rejected by the same check.
#[derive(Clone, Debug)]
pub struct BloomRing<const N: usize, const WORDS: usize> {
    slots: [Bloom<WORDS>; N],
    /// Index of the bucket for the current window.
    head: usize,
    /// Windows started so far.
    window: u64,
}

impl<const N: usize, const WORDS: usize> Default for BloomRing<N, WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

/// A bucket that may hold a key, and how far back that bucket is.
///
/// A Bloom filter only says "maybe", so a `Hit` is a candidate for the
/// caller to weigh by [`age`](Hit::age), not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// Index of the bucket in `0..N`. A key keeps its bucket while it ages.
    pub slot: usize,
    /// Windows since the bucket was current: `0` is the current window,
    /// `N - 1` the oldest one still held.
    pub age: u64,
}

impl<const N: usize, const WORDS: usize> BloomRing<N, WORDS> {
    const O: () = {
        if N == 0 || N & (N - 1) != 0 {
            panic!("BloomRing: N must be a power of two")
        }
    };

    /// An empty ring at window `0`.
    pub const fn new() -> Self {
        let () = Self::O;
        Self {
            slots: [const { Bloom::new() }; N],
            head: 0,
            window: 0,
        }
    }

    /// Record `key` in the current window.
    pub fn insert(&mut self, key: u64) {
        self.slots[self.head].insert(key);
    }

    /// The buckets that may hold `key`, newest window first.
    ///
    /// A key written in several windows yields one [`Hit`] per bucket. Age
    /// is the caller's to interpret: "seen within two windows" is
    /// `hits(key).any(|hit| hit.age <= 2)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use llm_utils::time_buckets::BloomRing;
    ///
    /// let mut seen = BloomRing::<4, 64>::new();
    /// for _ in 0..3 {
    ///     seen.insert(1);
    ///     seen.step();
    /// }
    /// let ages: Vec<u64> = seen.hits(1).map(|hit| hit.age).collect();
    /// assert_eq!(ages, [1, 2, 3]);
    /// ```
    pub fn hits(&self, key: u64) -> impl Iterator<Item = Hit> + '_ {
        let head = self.head;
        (0..N).filter_map(move |age| {
            let slot = (head + N - age) & (N - 1);
            self.slots[slot].contains(key).then_some(Hit {
                slot,
                age: age as u64,
            })
        })
    }

    /// Start the next window: the oldest bucket is wiped and becomes the
    /// current one.
    ///
    /// Only a real window boundary should trigger this. Stepping without a
    /// window having passed ages every key and drops the oldest early.
    ///
    /// # Examples
    ///
    /// Windows are often derived from a timestamp rather than a timer:
    ///
    /// ```
    /// use llm_utils::time_buckets::BloomRing;
    ///
    /// const WINDOW_SECS: u64 = 30;
    /// let mut seen = BloomRing::<4, 64>::new();
    ///
    /// let now_secs = 100;
    /// while seen.window() < now_secs / WINDOW_SECS {
    ///     seen.step();
    /// }
    /// assert_eq!(seen.window(), 3);
    /// ```
    pub fn step(&mut self) {
        self.head = (self.head + 1) & (N - 1);
        self.window = self.window.wrapping_add(1);
        self.slots[self.head].clear();
    }

    /// Forget every key. The window counter keeps running.
    pub fn clear(&mut self) {
        for bucket in &mut self.slots {
            bucket.clear();
        }
    }

    /// Windows started so far, i.e. the number of [`step`](Self::step) calls.
    #[must_use]
    pub const fn window(&self) -> u64 {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Number of windows a key stays reported: inserted in window `w`, gone
    /// once the ring is in window `w + N`.
    const RETENTION: u64 = 4;

    #[test]
    fn empty_ring_reports_nothing() {
        assert_eq!(BloomRing::<4, 8>::new().hits(1).count(), 0);
    }

    #[test]
    fn key_is_reported_from_its_own_window() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        assert_eq!(ring.hits(1).collect::<Vec<_>>(), [Hit { slot: 0, age: 0 }]);
    }

    #[test]
    fn age_advances_one_per_step() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        for age in 1..RETENTION {
            ring.step();
            assert_eq!(ring.hits(1).next().map(|hit| hit.age), Some(age));
        }
    }

    #[test]
    fn key_expires_after_n_windows() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        for _ in 0..RETENTION {
            ring.step();
        }
        assert_eq!(ring.hits(1).count(), 0);
    }

    #[test]
    fn slot_stays_put_while_age_advances() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        ring.step();
        ring.insert(2);
        ring.step();
        assert_eq!(ring.hits(1).collect::<Vec<_>>(), [Hit { slot: 0, age: 2 }]);
        assert_eq!(ring.hits(2).collect::<Vec<_>>(), [Hit { slot: 1, age: 1 }]);
    }

    #[test]
    fn a_key_written_in_several_windows_yields_one_hit_per_bucket() {
        let mut ring = BloomRing::<4, 8>::new();
        for _ in 0..3 {
            ring.insert(7);
            ring.step();
        }
        assert_eq!(
            ring.hits(7).collect::<Vec<_>>(),
            [
                Hit { slot: 2, age: 1 },
                Hit { slot: 1, age: 2 },
                Hit { slot: 0, age: 3 },
            ],
        );
    }

    #[test]
    fn new_window_reuses_the_expired_bucket() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        for _ in 0..RETENTION {
            ring.step();
        }
        // Window 4 is back on the bucket that held `1`; it must be empty.
        assert_eq!(ring.window(), RETENTION);
        assert!(!ring.hits(1).any(|hit| hit.slot == 0));
        ring.insert(2);
        assert_eq!(ring.hits(2).next().map(|hit| hit.slot), Some(0));
    }
}
