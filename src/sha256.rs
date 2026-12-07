// SHA-256, by Igor Pavlov. Public domain.
// Based on public-domain code from Wei Dai's Crypto++ library.

use std::sync::atomic::{AtomicBool, Ordering};

pub const NUM_BLOCK_WORDS: usize = 16;
pub const NUM_DIGEST_WORDS: usize = 8;
pub const BLOCK_SIZE: usize = NUM_BLOCK_WORDS * 4;
pub const DIGEST_SIZE: usize = NUM_DIGEST_WORDS * 4;

pub const ALGO_DEFAULT: u32 = 0;
pub const ALGO_SW: u32 = 1;
pub const ALGO_HW: u32 = 2;

const IV: [u32; NUM_DIGEST_WORDS] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

static HARDWARE_AVAILABLE: AtomicBool = AtomicBool::new(false);

pub fn prepare() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let supported = std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("ssse3");

    #[cfg(all(
        any(target_arch = "arm", target_arch = "aarch64"),
        target_endian = "little",
        not(all(target_arch = "arm", target_env = "msvc")),
    ))]
    let supported = crate::cpu_arch::is_supported_sha2();

    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(
            any(target_arch = "arm", target_arch = "aarch64"),
            target_endian = "little",
            not(all(target_arch = "arm", target_env = "msvc")),
        ),
    )))]
    let supported = false;

    HARDWARE_AVAILABLE.store(supported, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
pub struct Sha256 {
    count: u64,
    state: [u32; NUM_DIGEST_WORDS],
    buffer: [u8; BLOCK_SIZE],
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            count: 0,
            state: IV,
            buffer: [0; BLOCK_SIZE],
        }
    }

    pub fn set_function(&mut self, algo: u32) -> bool {
        match algo {
            ALGO_DEFAULT | ALGO_SW => true,
            ALGO_HW => HARDWARE_AVAILABLE.load(Ordering::Relaxed),
            _ => false,
        }
    }

    pub fn init_state(&mut self) {
        self.count = 0;
        self.state = IV;
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let pos = (self.count & (BLOCK_SIZE as u64 - 1)) as usize;
        let needed = BLOCK_SIZE - pos;
        self.count = self.count.wrapping_add(data.len() as u64);

        if needed > data.len() {
            self.buffer[pos..pos + data.len()].copy_from_slice(data);
            return;
        }
        if pos != 0 {
            let (prefix, remaining) = data.split_at(needed);
            self.buffer[pos..].copy_from_slice(prefix);
            data = remaining;
            sha256(&mut self.state, std::slice::from_ref(&self.buffer));
        }

        let (blocks, tail) = data.as_chunks::<BLOCK_SIZE>();
        sha256(&mut self.state, blocks);
        self.buffer[..tail.len()].copy_from_slice(tail);
    }

    pub fn finalize(&mut self) -> [u8; DIGEST_SIZE] {
        let mut pos = (self.count & (BLOCK_SIZE as u64 - 1)) as usize;
        self.buffer[pos] = 0x80;
        pos += 1;
        let length_pos = BLOCK_SIZE - 8;
        if pos > length_pos {
            self.buffer[pos..].fill(0);
            sha256(&mut self.state, std::slice::from_ref(&self.buffer));
            pos = 0;
        }
        self.buffer[pos..length_pos].fill(0);
        self.buffer[length_pos..].copy_from_slice(&(self.count << 3).to_be_bytes());
        sha256(&mut self.state, std::slice::from_ref(&self.buffer));

        let mut digest = [0; DIGEST_SIZE];
        for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *bytes = word.to_be_bytes();
        }
        self.init_state();
        digest
    }
}

#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sha", target_feature = "ssse3"),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        target_feature = "sha2",
    ),
)))]
#[inline]
fn round(state: &mut [u32; 8], constant: u32, word: u32) {
    let [a, b, c, d, e, f, g, h] = *state;
    let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let choose = g ^ (e & (f ^ g));
    let t1 = h
        .wrapping_add(s1)
        .wrapping_add(choose)
        .wrapping_add(constant)
        .wrapping_add(word);
    let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let majority = (a & b) | (c & (a | b));
    let t2 = s0.wrapping_add(majority);
    *state = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
}

#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sha", target_feature = "ssse3"),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        target_feature = "sha2",
    ),
)))]
#[inline(never)]
fn sha256(state: &mut [u32; 8], blocks: &[[u8; BLOCK_SIZE]]) {
    for block in blocks {
        let mut working = *state;
        let mut words = [0u32; 64];
        for (j, bytes) in block.as_chunks::<4>().0.iter().enumerate() {
            words[j] = u32::from_be_bytes(*bytes);
            round(&mut working, K[j], words[j]);
        }
        for j in NUM_BLOCK_WORDS..64 {
            let x = words[j - 15];
            let y = words[j - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[j] = words[j - 16]
                .wrapping_add(s1)
                .wrapping_add(words[j - 7])
                .wrapping_add(s0);
            round(&mut working, K[j], words[j]);
        }
        for (word, add) in state.iter_mut().zip(working) {
            *word = word.wrapping_add(add);
        }
    }
}

pub(crate) const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "ssse3"))]
mod sha_ni {
    use std::arch::x86_64::*;

    use super::K;

    #[inline]
    fn load(bytes: &[u8; 16]) -> __m128i {
        let [lo, hi] = bytes.as_chunks::<8>().0 else {
            unreachable!()
        };
        _mm_set_epi64x(i64::from_le_bytes(*hi), i64::from_le_bytes(*lo))
    }

    #[inline]
    fn store(value: __m128i) -> [u8; 16] {
        let lo = _mm_cvtsi128_si64(value).to_le_bytes();
        let hi = _mm_cvtsi128_si64(_mm_srli_si128::<8>(value)).to_le_bytes();
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&lo);
        bytes[8..].copy_from_slice(&hi);
        bytes
    }

    #[inline]
    fn load_words(words: &[u32; 4]) -> __m128i {
        let [a, b, c, d] = words.map(|word| word as i32);
        _mm_setr_epi32(a, b, c, d)
    }

    #[inline]
    fn store_words(value: __m128i) -> [u32; 4] {
        let bytes = store(value);
        let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
            unreachable!()
        };
        [*a, *b, *c, *d].map(u32::from_le_bytes)
    }

    /// Requires SHA-NI and SSSE3.
    #[inline(never)]
    pub fn sha256(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        let endian = _mm_set_epi32(0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
        let [low, high] = state.as_chunks::<4>().0 else {
            unreachable!()
        };
        let abcd = _mm_shuffle_epi32::<0x1b>(load_words(low));
        let efgh = _mm_shuffle_epi32::<0x1b>(load_words(high));
        let mut cdgh = _mm_unpacklo_epi64(efgh, abcd);
        let mut abef = _mm_unpackhi_epi64(efgh, abcd);
        for block in blocks {
            let saved_cdgh = cdgh;
            let saved_abef = abef;
            let [a, b, c, d] = block.as_chunks::<16>().0 else {
                unreachable!()
            };
            let mut words = [
                _mm_shuffle_epi8(load(a), endian),
                _mm_shuffle_epi8(load(b), endian),
                _mm_shuffle_epi8(load(c), endian),
                _mm_shuffle_epi8(load(d), endian),
            ];
            macro_rules! rounds {
                ($group:literal) => {{
                    let constants = load_words(&K.as_chunks::<4>().0[$group]);
                    let message = _mm_add_epi32(words[$group % 4], constants);
                    cdgh = _mm_sha256rnds2_epu32(cdgh, abef, message);
                    if const { $group >= 1 && $group < 13 } {
                        let slot = ($group + 3) % 4;
                        words[slot] = _mm_sha256msg1_epu32(words[slot], words[$group % 4]);
                    }
                    abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(message));
                    if const { $group >= 2 && $group < 14 } {
                        let slot = ($group + 2) % 4;
                        let later = words[($group + 1) % 4];
                        let middle = _mm_alignr_epi8::<4>(later, words[$group % 4]);
                        words[slot] = _mm_sha256msg2_epu32(_mm_add_epi32(words[slot], middle), later);
                    }
                }};
            }
            rounds!(0);
            rounds!(1);
            rounds!(2);
            rounds!(3);
            rounds!(4);
            rounds!(5);
            rounds!(6);
            rounds!(7);
            rounds!(8);
            rounds!(9);
            rounds!(10);
            rounds!(11);
            rounds!(12);
            rounds!(13);
            rounds!(14);
            rounds!(15);
            cdgh = _mm_add_epi32(cdgh, saved_cdgh);
            abef = _mm_add_epi32(abef, saved_abef);
        }
        let cdgh = _mm_shuffle_epi32::<0x1b>(cdgh);
        let abef = _mm_shuffle_epi32::<0x1b>(abef);
        state[..4].copy_from_slice(&store_words(_mm_unpacklo_epi64(abef, cdgh)));
        state[4..].copy_from_slice(&store_words(_mm_unpackhi_epi64(abef, cdgh)));
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "ssse3"))]
use sha_ni::sha256;

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
    target_feature = "sha2",
))]
use crate::arm_sha256::sha256;
