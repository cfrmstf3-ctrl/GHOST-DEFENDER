/// Lightweight, zero-dependency Bloom Filter for O(1) SHA-256 hash pre-filtering.
/// Eliminates unnecessary HashSet / DB lookups on clean files.
pub struct BloomFilter {
    bits: Vec<u64>,
    bit_count: usize,
    hash_count: u32,
}

impl BloomFilter {
    pub fn with_capacity(expected_items: usize, bits_per_item: usize) -> Self {
        let bit_count = (expected_items.max(64) * bits_per_item.max(10)).next_power_of_two();
        let word_count = (bit_count + 63) / 64;
        Self {
            bits: vec![0u64; word_count],
            bit_count,
            hash_count: 5,
        }
    }

    fn hash_pair(data: &[u8]) -> (u64, u64) {
        // FNV-1a 64-bit + rotated DJB2 for fast double-hashing
        let mut h1: u64 = 0xcbf29ce484222325;
        let mut h2: u64 = 5381;
        for &b in data {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x100000001b3);
            h2 = ((h2 << 5).wrapping_add(h2)) ^ (b as u64);
        }
        (h1, h2 | 1)
    }

    pub fn insert(&mut self, item: &str) {
        let (h1, h2) = Self::hash_pair(item.as_bytes());
        let mask = (self.bit_count - 1) as u64;
        for i in 0..self.hash_count as u64 {
            let idx = (h1.wrapping_add(i.wrapping_mul(h2)) & mask) as usize;
            self.bits[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn might_contain(&self, item: &str) -> bool {
        let (h1, h2) = Self::hash_pair(item.as_bytes());
        let mask = (self.bit_count - 1) as u64;
        for i in 0..self.hash_count as u64 {
            let idx = (h1.wrapping_add(i.wrapping_mul(h2)) & mask) as usize;
            if (self.bits[idx / 64] & (1u64 << (idx % 64))) == 0 {
                return false;
            }
        }
        true
    }
}
