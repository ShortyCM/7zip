#![forbid(unsafe_code)]

use std::arch::x86_64::*;

pub mod aes;
pub mod sha;

#[target_feature(enable = "sse2")]
#[inline]
fn load(bytes: &[u8; 16]) -> __m128i {
    let [lo, hi] = bytes.as_chunks::<8>().0 else {
        unreachable!()
    };
    _mm_set_epi64x(i64::from_le_bytes(*hi), i64::from_le_bytes(*lo))
}

#[target_feature(enable = "sse2")]
#[inline]
fn store(value: __m128i) -> [u8; 16] {
    let lo = _mm_cvtsi128_si64(value).to_le_bytes();
    let hi = _mm_cvtsi128_si64(_mm_srli_si128::<8>(value)).to_le_bytes();
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&lo);
    bytes[8..].copy_from_slice(&hi);
    bytes
}

#[target_feature(enable = "sse2")]
#[inline]
fn load_words(words: &[u32; 4]) -> __m128i {
    let [a, b, c, d] = words.map(|word| word as i32);
    _mm_setr_epi32(a, b, c, d)
}

#[target_feature(enable = "sse2")]
#[inline]
fn store_words(value: __m128i) -> [u32; 4] {
    let bytes = store(value);
    let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
        unreachable!()
    };
    [*a, *b, *c, *d].map(u32::from_le_bytes)
}
