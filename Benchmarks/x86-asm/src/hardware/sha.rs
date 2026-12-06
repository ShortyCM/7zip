// The round interleaving and state layout follow Asm/x86/Sha{1,256}Opt.asm
// (Igor Pavlov, public domain).
use std::arch::x86_64::*;

use super::{load, load_words, store_words};
use crate::portable::sha::K;

pub fn supported() -> bool {
    is_x86_feature_detected!("sha") && is_x86_feature_detected!("ssse3")
}

/// Requires SHA-NI and SSSE3.
#[target_feature(enable = "sha,ssse3")]
#[inline(never)]
pub fn sha1(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    let endian = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    let mut abcd = _mm_shuffle_epi32::<0x1b>(load_words(state.first_chunk::<4>().unwrap()));
    let mut e = _mm_set_epi32(state[4] as i32, 0, 0, 0);
    for block in blocks {
        let saved_abcd = abcd;
        let saved_e = e;
        let [a, b, c, d] = block.as_chunks::<16>().0 else {
            unreachable!()
        };
        let mut words = [
            _mm_shuffle_epi8(load(a), endian),
            _mm_shuffle_epi8(load(b), endian),
            _mm_shuffle_epi8(load(c), endian),
            _mm_shuffle_epi8(load(d), endian),
        ];
        e = _mm_add_epi32(e, words[0]);
        macro_rules! rounds {
            ($group:literal, $function:literal) => {{
                let previous_abcd = abcd;
                abcd = _mm_sha1rnds4_epu32::<$function>(abcd, e);
                e = _mm_sha1nexte_epu32(
                    previous_abcd,
                    if $group == 19 {
                        saved_e
                    } else {
                        words[($group + 1) % 4]
                    },
                );
                if const { $group >= 1 && $group < 17 } {
                    let slot = ($group + 3) % 4;
                    words[slot] = _mm_xor_si128(words[slot], words[($group + 1) % 4]);
                }
                if const { $group < 16 } {
                    let slot = $group % 4;
                    words[slot] = _mm_sha1msg1_epu32(words[slot], words[($group + 1) % 4]);
                }
                if const { $group >= 1 && $group < 17 } {
                    let slot = ($group + 3) % 4;
                    words[slot] = _mm_sha1msg2_epu32(words[slot], words[($group + 2) % 4]);
                }
            }};
        }
        rounds!(0, 0);
        rounds!(1, 0);
        rounds!(2, 0);
        rounds!(3, 0);
        rounds!(4, 0);
        rounds!(5, 1);
        rounds!(6, 1);
        rounds!(7, 1);
        rounds!(8, 1);
        rounds!(9, 1);
        rounds!(10, 2);
        rounds!(11, 2);
        rounds!(12, 2);
        rounds!(13, 2);
        rounds!(14, 2);
        rounds!(15, 3);
        rounds!(16, 3);
        rounds!(17, 3);
        rounds!(18, 3);
        rounds!(19, 3);
        abcd = _mm_add_epi32(abcd, saved_abcd);
    }
    state[..4].copy_from_slice(&store_words(_mm_shuffle_epi32::<0x1b>(abcd)));
    state[4] = _mm_cvtsi128_si32(_mm_shuffle_epi32::<0x1b>(e)) as u32;
}

/// Requires SHA-NI and SSSE3.
#[target_feature(enable = "sha,ssse3")]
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
