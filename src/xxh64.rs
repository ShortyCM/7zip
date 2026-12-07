// XXH64 hash calculation.
// Original code: Copyright (c) Yann Collet.
// Modified by Igor Pavlov.
// Licensed under the BSD 2-Clause License.

const PRIME_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME_5: u64 = 0x27D4_EB2F_1656_67C5;

pub const BLOCK_SIZE: usize = 4 * 8;

fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME_2))
        .rotate_left(31)
        .wrapping_mul(PRIME_1)
}

fn merge(acc: u64, value: u64) -> u64 {
    (acc ^ round(0, value))
        .wrapping_mul(PRIME_1)
        .wrapping_add(PRIME_4)
}

#[repr(C)]
pub struct Xxh64State {
    v: [u64; 4],
}

impl Xxh64State {
    pub const fn new() -> Self {
        Self {
            v: [
                PRIME_1.wrapping_add(PRIME_2),
                PRIME_2,
                0,
                0u64.wrapping_sub(PRIME_1),
            ],
        }
    }

    /// Updates the state with one or more complete 32-byte blocks.
    #[inline(never)]
    pub fn update_blocks(&mut self, data: &[u8]) {
        assert!(!data.is_empty() && data.len() % BLOCK_SIZE == 0);

        for block in data.chunks_exact(BLOCK_SIZE) {
            for (acc, word) in self.v.iter_mut().zip(block.chunks_exact(8)) {
                *acc = round(*acc, u64::from_le_bytes(word.try_into().unwrap()));
            }
        }
    }

    /// Hashes the trailing bytes after the complete blocks already in the state.
    /// The count includes both the complete blocks and the trailing bytes.
    pub fn digest(&self, data: &[u8], count: u64) -> u64 {
        let [v0, v1, v2, v3] = self.v;
        let mut hash = if count >= BLOCK_SIZE as u64 {
            let hash = v0
                .rotate_left(1)
                .wrapping_add(v1.rotate_left(7))
                .wrapping_add(v2.rotate_left(12))
                .wrapping_add(v3.rotate_left(18));
            let hash = merge(hash, v0);
            let hash = merge(hash, v1);
            let hash = merge(hash, v2);
            merge(hash, v3)
        } else {
            v2.wrapping_add(PRIME_5)
        };
        hash = hash.wrapping_add(count);

        let tail_len = (count % BLOCK_SIZE as u64) as usize;
        let mut words = data[..tail_len].chunks_exact(8);
        for word in &mut words {
            hash ^= round(0, u64::from_le_bytes(word.try_into().unwrap()));
            hash = hash
                .rotate_left(27)
                .wrapping_mul(PRIME_1)
                .wrapping_add(PRIME_4);
        }

        let mut tail = words.remainder();
        if tail.len() >= 4 {
            let (word, rest) = tail.split_at(4);
            let value = u64::from(u32::from_le_bytes(word.try_into().unwrap()));
            hash ^= value.wrapping_mul(PRIME_1);
            hash = hash
                .rotate_left(23)
                .wrapping_mul(PRIME_2)
                .wrapping_add(PRIME_3);
            tail = rest;
        }
        for &byte in tail {
            hash ^= u64::from(byte).wrapping_mul(PRIME_5);
            hash = hash.rotate_left(11).wrapping_mul(PRIME_1);
        }

        hash ^= hash >> 33;
        hash = hash.wrapping_mul(PRIME_2);
        hash ^= hash >> 29;
        hash = hash.wrapping_mul(PRIME_3);
        hash ^ (hash >> 32)
    }
}

#[repr(C)]
pub struct Xxh64 {
    state: Xxh64State,
    count: u64,
    buffer: [u8; BLOCK_SIZE],
}

impl Xxh64 {
    pub const fn new() -> Self {
        Self {
            state: Xxh64State::new(),
            count: 0,
            buffer: [0; BLOCK_SIZE],
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let buffered = (self.count % BLOCK_SIZE as u64) as usize;
        self.count = self.count.wrapping_add(data.len() as u64);

        if buffered != 0 {
            let copied = (BLOCK_SIZE - buffered).min(data.len());
            let (prefix, rest) = data.split_at(copied);
            let end = buffered + copied;
            self.buffer[buffered..end].copy_from_slice(prefix);
            if end != BLOCK_SIZE {
                return;
            }
            self.state.update_blocks(&self.buffer);
            data = rest;
        }

        let tail_len = data.len() % BLOCK_SIZE;
        let (blocks, tail) = data.split_at(data.len() - tail_len);
        if !blocks.is_empty() {
            self.state.update_blocks(blocks);
        }
        self.buffer[..tail_len].copy_from_slice(tail);
    }

    pub fn digest(&self) -> u64 {
        self.state.digest(&self.buffer, self.count)
    }
}
