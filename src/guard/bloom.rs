//! A tiny dependency-free Bloom filter backed by an inline bit array.
//!
//! The bits live inline as `[u64; WORDS]`, so a filter costs no heap
//! allocation and no pointer indirection. Two probes per key are derived from
//! one 64-bit hash; false positives are possible by design, false negatives
//! are not.

#[derive(Clone, Debug)]
pub struct Bloom<const WORDS: usize> {
    bits: [u64; WORDS],
}

impl<const WORDS: usize> Bloom<WORDS> {
    pub const fn new() -> Self {
        Self { bits: [0; WORDS] }
    }

    /// Insert `key`; returns `true` when it was (probably) already present.
    pub fn insert(&mut self, key: u64) -> bool {
        let present = self.contains(key);
        let (a, b) = self.positions(key);
        self.set(a);
        self.set(b);
        present
    }

    /// `false` is definitive, `true` means "maybe".
    pub fn contains(&self, key: u64) -> bool {
        let (a, b) = self.positions(key);
        self.get(a) && self.get(b)
    }

    pub fn clear(&mut self) {
        self.bits.fill(0);
    }

    /// Two bit indices; `%` keeps `WORDS` arbitrary instead of demanding a
    /// power of two.
    #[inline]
    fn positions(&self, key: u64) -> (usize, usize) {
        let bits = WORDS * 64;
        if bits == 0 {
            return (0, 0);
        }
        let step = key.rotate_left(31).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        ((key as usize) % bits, (step as usize) % bits)
    }

    #[inline]
    fn get(&self, i: usize) -> bool {
        self.bits
            .get(i >> 6)
            .is_some_and(|word| word & (1u64 << (i & 63)) != 0)
    }

    #[inline]
    fn set(&mut self, i: usize) {
        if let Some(word) = self.bits.get_mut(i >> 6) {
            *word |= 1u64 << (i & 63);
        }
    }
}

impl<const WORDS: usize> Default for Bloom<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_before_insert_and_present_after() {
        let mut bloom = Bloom::<64>::new();
        assert!(!bloom.contains(42));
        assert!(!bloom.insert(7));
        assert!(bloom.contains(7));
        assert!(bloom.insert(7));
    }

    #[test]
    fn clear_forgets_everything() {
        let mut bloom = Bloom::<64>::new();
        bloom.insert(9);
        bloom.clear();
        assert!(!bloom.contains(9));
    }
}
