//! Time-bucketed dedupe: a ring of [`Bloom`] buckets answering "in which recent
//! windows was this key seen?".
//!
//! The ring holds `N` buckets, one per window. A key inserted in window `w` is
//! reported for windows `w .. w + N - 1`; the step into `w + N` wipes the
//! bucket it reuses. Time is the caller's: the ring never reads a clock.

use super::bloom::Bloom;

/// `N` buckets of `WORDS` words each; `N` must be a power of two.
#[derive(Clone, Debug)]
pub struct BloomRing<const N: usize, const WORDS: usize> {
    slots: [Bloom<WORDS>; N],
    head: usize,
    window: u64,
}

/// A bucket that may hold a key, and how many windows back it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub slot: usize,
    pub age: u64,
}

impl<const N: usize, const WORDS: usize> Default for BloomRing<N, WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const WORDS: usize> BloomRing<N, WORDS> {
    const _POW2: () = assert!(N.is_power_of_two(), "BloomRing: N must be a power of two");

    pub const fn new() -> Self {
        let () = Self::_POW2;
        Self {
            slots: [const { Bloom::new() }; N],
            head: 0,
            window: 0,
        }
    }

    pub fn insert(&mut self, key: u64) {
        self.slots[self.head].insert(key);
    }

    /// Buckets that may hold `key`, newest window first.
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

    /// Start the next window: the oldest bucket is wiped and becomes current.
    pub fn step(&mut self) {
        self.head = (self.head + 1) & (N - 1);
        self.window = self.window.wrapping_add(1);
        self.slots[self.head].clear();
    }

    pub fn window(&self) -> u64 {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETENTION: u64 = 4;

    #[test]
    fn age_advances_one_per_step_and_expires() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        assert_eq!(ring.hits(1).next().map(|h| h.age), Some(0));
        for age in 1..RETENTION {
            ring.step();
            assert_eq!(ring.hits(1).next().map(|h| h.age), Some(age));
        }
        ring.step();
        assert_eq!(ring.hits(1).count(), 0);
    }

    #[test]
    fn new_window_reuses_the_expired_bucket() {
        let mut ring = BloomRing::<4, 8>::new();
        ring.insert(1);
        for _ in 0..RETENTION {
            ring.step();
        }
        assert_eq!(ring.window(), RETENTION);
        assert!(!ring.hits(1).any(|h| h.slot == 0));
        ring.insert(2);
        assert_eq!(ring.hits(2).next().map(|h| h.slot), Some(0));
    }
}
