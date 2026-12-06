use std::arch::x86_64::*;

use super::{load, load_words, store, store_words};
use crate::native::AesSchedule;
use crate::portable::aes::{Block, Mode};

// The AES-NI loop uses the assembly's eleven independent states. Eight
// VAES lanes leave registers available during LLVM's round-loop unrolling.
const LANES: usize = 11;
const WIDE_LANES: usize = 8;
const WIDE_BLOCKS: usize = WIDE_LANES * 2;

type Kernel = unsafe fn(&mut AesSchedule, &mut [Block]);

pub fn kernel(mode: Mode, vaes: bool, key_len: usize) -> Kernel {
    macro_rules! specialize {
        ($kernel:ident $(, $arg:literal)*) => {
            match key_len {
                16 => $kernel::<10 $(, $arg)*>,
                24 => $kernel::<12 $(, $arg)*>,
                32 => $kernel::<14 $(, $arg)*>,
                _ => unreachable!("invalid AES key length"),
            }
        };
    }
    match (mode, vaes) {
        (Mode::CbcEncrypt, _) => specialize!(cbc_encrypt),
        (Mode::CbcDecrypt, false) => specialize!(parallel128, true),
        (Mode::Ctr, false) => specialize!(parallel128, false),
        (Mode::CbcDecrypt, true) => parallel256::<true>,
        (Mode::Ctr, true) => parallel256::<false>,
    }
}

#[target_feature(enable = "aes")]
#[inline]
fn rounds128<const ROUNDS: usize, const N: usize, const DECODE: bool>(
    mut values: [__m128i; N],
    keys: &[[u32; 4]; 15],
) -> [__m128i; N] {
    let first = load_words(&keys[if DECODE { ROUNDS } else { 0 }]);
    let last = load_words(&keys[if DECODE { 0 } else { ROUNDS }]);
    values = values.map(|value| _mm_xor_si128(value, first));
    for round in 1..ROUNDS {
        let key = load_words(&keys[if DECODE { ROUNDS - round } else { round }]);
        values = values.map(|value| {
            if DECODE {
                _mm_aesdec_si128(value, key)
            } else {
                _mm_aesenc_si128(value, key)
            }
        });
    }
    values.map(|value| {
        if DECODE {
            _mm_aesdeclast_si128(value, last)
        } else {
            _mm_aesenclast_si128(value, last)
        }
    })
}

#[target_feature(enable = "aes")]
#[inline(never)]
fn cbc_encrypt<const ROUNDS: usize>(schedule: &mut AesSchedule, data: &mut [Block]) {
    let keys = schedule.round_keys();
    let mut chain = load_words(&schedule.iv);
    for Block(block) in data {
        let input = _mm_xor_si128(load(block), chain);
        [chain] = rounds128::<ROUNDS, 1, false>([input], keys);
        *block = store(chain);
    }
    schedule.iv = store_words(chain);
}

#[target_feature(enable = "aes")]
#[inline(never)]
fn parallel128<const ROUNDS: usize, const DECODE: bool>(
    schedule: &mut AesSchedule,
    data: &mut [Block],
) {
    let keys = schedule.round_keys();
    let mut chain = load_words(&schedule.iv);
    let (batches, tail) = data.as_chunks_mut::<LANES>();
    let one = _mm_set_epi64x(0, 1);
    for batch in batches {
        let input = std::array::from_fn(|i| {
            if DECODE {
                load(&batch[i].0)
            } else {
                chain = _mm_add_epi64(chain, one);
                chain
            }
        });
        let mut output = rounds128::<ROUNDS, LANES, DECODE>(input, keys);
        if DECODE {
            let last = load(&batch[LANES - 1].0);
            for (plain, Block(previous)) in output[1..].iter_mut().zip(batch.iter()) {
                *plain = _mm_xor_si128(*plain, load(previous));
            }
            output[0] = _mm_xor_si128(output[0], chain);
            for (dest, value) in batch.iter_mut().zip(output) {
                dest.0 = store(value);
            }
            chain = last;
        } else {
            for (Block(block), stream) in batch.iter_mut().zip(output) {
                *block = store(_mm_xor_si128(load(block), stream));
            }
        }
    }
    for Block(block) in tail {
        let original = load(block);
        if DECODE {
            let [value] = rounds128::<ROUNDS, 1, true>([original], keys);
            *block = store(_mm_xor_si128(value, chain));
            chain = original;
        } else {
            chain = _mm_add_epi64(chain, one);
            let [stream] = rounds128::<ROUNDS, 1, false>([chain], keys);
            *block = store(_mm_xor_si128(original, stream));
        }
    }
    schedule.iv = store_words(chain);
}

#[target_feature(enable = "aes,avx2,vaes")]
#[inline]
fn load_pair(pair: &[Block; 2]) -> __m256i {
    _mm256_set_m128i(load(&pair[1].0), load(&pair[0].0))
}

#[target_feature(enable = "aes,avx2,vaes")]
#[inline]
fn store_pair(pair: &mut [Block; 2], value: __m256i) {
    pair[0].0 = store(_mm256_castsi256_si128(value));
    pair[1].0 = store(_mm256_extracti128_si256::<1>(value));
}

#[target_feature(enable = "aes,avx2,vaes")]
#[inline(never)]
fn parallel256<const DECODE: bool>(schedule: &mut AesSchedule, data: &mut [Block]) {
    let rounds = schedule.rounds();
    let (batches, tail) = data.as_chunks_mut::<WIDE_BLOCKS>();
    if !batches.is_empty() {
        // Broadcast round keys once per call, as in the assembly wide loop.
        let mut keys = [_mm256_setzero_si256(); 15];
        for (round, to) in keys[..=rounds].iter_mut().enumerate() {
            let index = if DECODE { rounds - round } else { round };
            *to = _mm256_broadcastsi128_si256(load_words(&schedule.round_keys()[index]));
        }
        let first = keys[0];
        let last = keys[rounds];
        let middle = &keys[1..rounds];
        let mut chain = _mm256_broadcastsi128_si256(load_words(&schedule.iv));
        let two = _mm256_set_epi64x(0, 2, 0, 2);
        if !DECODE {
            chain = _mm256_sub_epi64(chain, _mm256_set_epi64x(0, 0, 0, 1));
        }
        for batch in batches {
            let pairs = batch.as_chunks::<2>().0;
            let mut values: [__m256i; WIDE_LANES] = std::array::from_fn(|i| {
                if DECODE {
                    load_pair(&pairs[i])
                } else {
                    chain = _mm256_add_epi64(chain, two);
                    chain
                }
            });
            // Keep the independent states live across the loop. The round keys
            // are scheduled in processing order, with one key for every lane.
            macro_rules! apply_rounds {
                ($($lane:ident),+) => {{
                    let [$(mut $lane),+] = values;
                    $($lane = _mm256_xor_si256($lane, first);)+
                    for &key in middle {
                        $($lane = if DECODE {
                            _mm256_aesdec_epi128($lane, key)
                        } else {
                            _mm256_aesenc_epi128($lane, key)
                        };)+
                    }
                    [$(if DECODE {
                        _mm256_aesdeclast_epi128($lane, last)
                    } else {
                        _mm256_aesenclast_epi128($lane, last)
                    }),+]
                }};
            }
            values = apply_rounds!(a, b, c, d, e, f, g, h);
            if DECODE {
                let last_block = load(&pairs[WIDE_LANES - 1][1].0);
                let iv = _mm256_set_m128i(load(&batch[0].0), _mm256_castsi256_si128(chain));
                values[0] = _mm256_xor_si256(values[0], iv);
                for (value, window) in values[1..]
                    .iter_mut()
                    .zip(batch.windows(2).skip(1).step_by(2))
                {
                    let neighbor = window.first_chunk::<2>().unwrap();
                    *value = _mm256_xor_si256(*value, load_pair(neighbor));
                }
                chain = _mm256_broadcastsi128_si256(last_block);
            } else {
                for (pair, stream) in pairs.iter().zip(&mut values) {
                    *stream = _mm256_xor_si256(load_pair(pair), *stream);
                }
            }
            for (dest, value) in batch.as_chunks_mut::<2>().0.iter_mut().zip(values) {
                store_pair(dest, value);
            }
        }
        schedule.iv = store_words(_mm256_extracti128_si256::<1>(chain));
    }
    if !tail.is_empty() {
        match rounds {
            10 => parallel128::<10, DECODE>(schedule, tail),
            12 => parallel128::<12, DECODE>(schedule, tail),
            14 => parallel128::<14, DECODE>(schedule, tail),
            _ => unreachable!("invalid AES round count"),
        }
    }
}
