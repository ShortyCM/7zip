// ARM SHA-256 compression, by Igor Pavlov. Public domain.

#![cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
    target_feature = "sha2",
))]

use std::arch::aarch64::*;

use crate::sha256::{BLOCK_SIZE, K};

#[inline]
fn load_words(words: [u32; 4]) -> uint32x4_t {
    let value = vdupq_n_u32(words[0]);
    let value = vsetq_lane_u32::<1>(words[1], value);
    let value = vsetq_lane_u32::<2>(words[2], value);
    vsetq_lane_u32::<3>(words[3], value)
}

#[inline]
fn store_words(value: uint32x4_t) -> [u32; 4] {
    [
        vgetq_lane_u32::<0>(value),
        vgetq_lane_u32::<1>(value),
        vgetq_lane_u32::<2>(value),
        vgetq_lane_u32::<3>(value),
    ]
}

#[inline]
fn load_message(bytes: &[u8; 16]) -> uint32x4_t {
    let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
        unreachable!()
    };
    load_words([*a, *b, *c, *d].map(u32::from_be_bytes))
}

#[inline(never)]
pub(crate) fn sha256(state: &mut [u32; 8], blocks: &[[u8; BLOCK_SIZE]]) {
    let [left, right] = state.as_chunks::<4>().0 else {
        unreachable!()
    };
    let mut abcd = load_words(*left);
    let mut efgh = load_words(*right);
    let table = &K;
    let constants = table.as_chunks::<4>().0;

    for block in blocks {
        let saved_abcd = abcd;
        let saved_efgh = efgh;
        let [a, b, c, d] = block.as_chunks::<16>().0 else {
            unreachable!()
        };
        let mut words = [
            load_message(a),
            load_message(b),
            load_message(c),
            load_message(d),
        ];

        macro_rules! rounds {
            ($group:literal) => {{
                let current = $group % 4;
                let message = vaddq_u32(words[current], load_words(constants[$group]));
                let previous_abcd = abcd;
                abcd = vsha256hq_u32(abcd, efgh, message);
                efgh = vsha256h2q_u32(efgh, previous_abcd, message);

                if const { $group >= 1 && $group < 13 } {
                    let slot = ($group + 3) % 4;
                    words[slot] = vsha256su0q_u32(words[slot], words[current]);
                }
                if const { $group >= 2 && $group < 14 } {
                    let slot = ($group + 2) % 4;
                    let next = ($group + 1) % 4;
                    words[slot] = vsha256su1q_u32(words[slot], words[current], words[next]);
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
        abcd = vaddq_u32(abcd, saved_abcd);
        efgh = vaddq_u32(efgh, saved_efgh);
    }

    state[..4].copy_from_slice(&store_words(abcd));
    state[4..].copy_from_slice(&store_words(efgh));
}
