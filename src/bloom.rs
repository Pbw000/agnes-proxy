// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A tiny dependency-free Bloom filter backed by an inline bit array.

/// A Bloom filter with `WORDS` 64-bit words of bit storage.
///
/// The bits live inline as `[u64; WORDS]`, so a small filter costs no heap
/// allocation and no pointer indirection — it is a `Copy`-sized array value.
/// Two probes per key are derived from one 64-bit hash: false positives are
/// possible by design ("maybe present"), false negatives are not.
///
/// The filter tracks nothing but bits: no insertion count, no rotation policy.
/// A saturated filter answers "present" for everything, so a caller deduping an
/// unbounded work stream must wrap [`Bloom`] with its own threshold and call
/// [`clear`](Self::clear) once enough distinct keys have gone in.
#[derive(Clone, Debug)]
pub struct Bloom<const WORDS: usize> {
    bits: [u64; WORDS],
}

impl<const WORDS: usize> Bloom<WORDS> {
    /// An empty filter. Use when the caller drives [`clear`](Self::clear) itself
    /// or the key set is bounded.
    pub const fn new() -> Self {
        Self { bits: [0; WORDS] }
    }

    /// Insert `key`; return `true` if it was already (probably) present.
    ///
    /// Inserting the same key twice is free — it sets the same bits and the
    /// second call returns `true`.
    pub fn insert(&mut self, key: u64) -> bool {
        let present = self.contains(key);
        let (a, b) = self.positions(key);
        self.set(a);
        self.set(b);
        present
    }

    /// Whether `key` may have been inserted. `false` is definitive.
    pub fn contains(&self, key: u64) -> bool {
        let (a, b) = self.positions(key);
        self.get(a) && self.get(b)
    }

    /// Drop every bit.
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }

    /// The two bit indices of `key`. `%` rather than `& mask` keeps `WORDS`
    /// arbitrary instead of demanding a power of two.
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
    fn absent_before_any_insert() {
        let bloom = Bloom::<64>::new();
        assert!(!bloom.contains(42));
    }

    #[test]
    fn inserted_key_is_present_and_first_insert_reports_absent() {
        let mut bloom = Bloom::<64>::new();
        assert!(!bloom.insert(7));
        assert!(bloom.contains(7));
        // A duplicate sets the same bits and reports present.
        assert!(bloom.insert(7));
    }

    #[test]
    fn inserting_other_keys_leaves_the_first_present() {
        let mut bloom = Bloom::<256>::new();
        bloom.insert(1);
        bloom.insert(2);
        bloom.insert(3);
        assert!(bloom.contains(1));
        assert!(bloom.contains(2));
        assert!(bloom.contains(3));
    }

    #[test]
    fn clear_forgets_everything() {
        let mut bloom = Bloom::<64>::new();
        bloom.insert(9);
        assert!(bloom.contains(9));
        bloom.clear();
        assert!(!bloom.contains(9));
    }

    /// The rotation policy lives with the caller: this is the wrapping shape
    /// [`Bloom`] expects for an unbounded work stream.
    #[test]
    fn caller_wraps_the_filter_with_its_own_rotation() {
        struct Rotating {
            bloom: Bloom<64>,
            inserted: u32,
        }
        impl Rotating {
            fn insert(&mut self, key: u64) -> bool {
                let present = self.bloom.insert(key);
                self.inserted += 1;
                if self.inserted >= 2 {
                    self.bloom.clear();
                    self.inserted = 0;
                }
                present
            }
        }

        let mut dedupe = Rotating {
            bloom: Bloom::new(),
            inserted: 0,
        };
        dedupe.insert(100);
        assert!(dedupe.bloom.contains(100));
        // Second insert reaches the caller's threshold, which clears the filter.
        dedupe.insert(200);
        assert!(!dedupe.bloom.contains(100));
        assert!(!dedupe.bloom.contains(200));
    }
}
