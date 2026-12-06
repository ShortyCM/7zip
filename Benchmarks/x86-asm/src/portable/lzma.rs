// Probability layout and transitions from C/LzmaDec.c (Igor Pavlov, public domain).
const SPEC_POS: usize = 0;
const IS_REP0_LONG: usize = 128;
const REP_LEN: usize = IS_REP0_LONG + 256;
const LEN: usize = REP_LEN + 512;
const IS_MATCH: usize = LEN + 512;
const ALIGN: usize = IS_MATCH + 256;
const IS_REP: usize = ALIGN + 16;
const IS_REP_G0: usize = IS_REP + 12;
const IS_REP_G1: usize = IS_REP_G0 + 12;
const IS_REP_G2: usize = IS_REP_G1 + 12;
const POS_SLOT: usize = IS_REP_G2 + 12;
const LITERAL: usize = POS_SLOT + 4 * 64;

#[derive(Clone, Copy)]
pub struct Properties {
    lc: usize,
    lp: usize,
    pb: usize,
}

impl Properties {
    pub fn from_byte(encoded: u8) -> Self {
        assert!(encoded < 9 * 5 * 5);
        let encoded = usize::from(encoded);
        Self {
            lc: encoded % 9,
            lp: (encoded / 9) % 5,
            pb: encoded / 45,
        }
    }

    pub fn num_probs(self) -> usize {
        LITERAL + (0x300 << (self.lc + self.lp))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct State {
    pub input_pos: usize,
    pub output_pos: usize,
    pub range: u32,
    pub code: u32,
    pub processed: u32,
    pub reps: [u32; 4],
    pub state: u32,
    pub remaining: u32,
}

impl State {
    pub fn new(input: &[u8]) -> Self {
        assert_eq!(input[0], 0);
        Self {
            input_pos: 5,
            output_pos: 0,
            range: u32::MAX,
            code: u32::from_be_bytes(input[1..5].try_into().unwrap()),
            processed: 0,
            reps: [1; 4],
            state: 0,
            remaining: 0,
        }
    }
}

struct RangeDecoder<'a> {
    input: &'a [u8],
    probs: &'a mut [u16],
    cursor: usize,
    range: u32,
    code: u32,
}

impl RangeDecoder<'_> {
    #[inline]
    fn normalize(&mut self) {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.input[self.cursor]);
            self.cursor += 1;
        }
    }

    #[inline]
    fn bit(&mut self, index: usize) -> usize {
        self.normalize();
        let prob = &mut self.probs[index];
        let bound = (self.range >> 11) * u32::from(*prob);
        if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            1
        }
    }

    #[inline]
    fn literal_tree(&mut self, base: usize) -> u8 {
        use std::hint::select_unpredictable;

        // Each of the eight bits can consume at most one input byte. Check
        // the lookahead once and advance the cursor by only the bytes used.
        let Some(bytes) = self.input[self.cursor..].first_chunk::<8>() else {
            return self.tree::<8>(base) as u8;
        };
        let mut consumed = 0;
        let model = self.probs[base..].first_chunk_mut::<256>().unwrap();
        let mut range = self.range;
        let mut code = self.code;
        let mut node = 1;
        macro_rules! step {
            () => {
                if range < 1 << 24 {
                    range <<= 8;
                    code = (code << 8) | u32::from(bytes[consumed]);
                    consumed += 1;
                }
                let p = model[node];
                let bound = (range >> 11) * u32::from(p);
                let (difference, lower) = code.overflowing_sub(bound);
                range = select_unpredictable(lower, bound, range - bound);
                code = select_unpredictable(lower, code, difference);
                model[node] = select_unpredictable(lower, p + ((2048 - p) >> 5), p - (p >> 5));
                node = (node << 1) | usize::from(!lower);
            };
        }
        step!();
        step!();
        step!();
        step!();
        step!();
        step!();
        step!();
        step!();
        self.cursor += consumed;
        self.range = range;
        self.code = code;
        node as u8
    }

    #[inline]
    fn tree<const BITS: usize>(&mut self, base: usize) -> usize {
        let mut node = 1;
        for _ in 0..BITS {
            node = (node << 1) | self.bit(base + node);
        }
        node - (1 << BITS)
    }

    fn reverse_tree(&mut self, base: usize, bits: usize) -> u32 {
        let mut result = 0;
        for shift in 0..bits {
            // The upstream layout indexes each level by the low bits decoded so far.
            let bit = self.bit(base + (1 << shift) + result as usize);
            result |= (bit as u32) << shift;
        }
        result
    }

    fn literal(&mut self, base: usize, previous_match: u8) -> u8 {
        let mut matched = usize::from(previous_match);
        let mut offset = 0x100;
        let mut symbol = 1;
        for _ in 0..8 {
            matched <<= 1;
            let bit = offset;
            offset &= matched;
            let decoded = self.bit(base + offset + bit + symbol);
            symbol = (symbol << 1) | decoded;
            offset ^= bit & 0usize.wrapping_sub(decoded ^ 1);
        }
        symbol as u8
    }

    fn length(&mut self, base: usize, pos_state: usize) -> usize {
        if self.bit(base) == 0 {
            self.tree::<3>(base + pos_state)
        } else if self.bit(base + 8) == 0 {
            8 + self.tree::<3>(base + pos_state + 8)
        } else {
            16 + self.tree::<8>(base + 256)
        }
    }

    fn distance(&mut self, len: usize) -> u32 {
        let slot = self.tree::<6>(POS_SLOT + 64 * len.min(3));
        if slot < 4 {
            return slot as u32;
        }
        let bits = (slot >> 1) - 1;
        let mut distance = (2 | (slot & 1)) as u32;
        if slot < 14 {
            distance <<= bits;
            return distance + self.reverse_tree(SPEC_POS + distance as usize, bits);
        }
        for _ in 0..bits - 4 {
            self.normalize();
            self.range >>= 1;
            distance <<= 1;
            if self.code >= self.range {
                self.code -= self.range;
                distance |= 1;
            }
        }
        (distance << 4) | self.reverse_tree(ALIGN, 4)
    }
}

// Fixtures use a contiguous output dictionary and start at a normalized range state.
#[inline(never)]
pub fn decode(
    input: &[u8],
    input_limit: usize,
    output: &mut [u8],
    probs: &mut [u16],
    props: Properties,
    result: &mut State,
) -> i32 {
    // The smaller loop has lower overhead for short dictionary requests.
    if output.len() < 16 * 1024 {
        decode_kernel::<false>(input, input_limit, output, probs, props, result)
    } else {
        decode_kernel::<true>(input, input_limit, output, probs, props, result)
    }
}

fn decode_kernel<const UNROLLED: bool>(
    input: &[u8],
    input_limit: usize,
    output: &mut [u8],
    probs: &mut [u16],
    props: Properties,
    result: &mut State,
) -> i32 {
    let mut rc = RangeDecoder {
        input,
        probs,
        cursor: result.input_pos,
        range: result.range,
        code: result.code,
    };
    let mut state = result.state as usize;
    let mut pos = result.output_pos;
    let mut processed = result.processed;
    let mut reps = result.reps;
    let mut remaining = 0;
    let pb_mask = (1 << props.pb) - 1;
    let lp_mask = ((0x100 << props.lp) - (0x100 >> props.lc)) as u32;

    loop {
        let mut match_pending = false;
        if UNROLLED && state == 0 && pos < output.len() {
            // A literal in state zero leaves the state at zero. Walk the
            // output slice directly and carry the previous byte in a local.
            let mut previous = if processed == 0 { 0 } else { output[pos - 1] };
            for dest in &mut output[pos..] {
                let pos_state = ((processed as usize) & pb_mask) << 4;
                if rc.bit(IS_MATCH + pos_state) != 0 {
                    match_pending = true;
                    break;
                }
                let context =
                    ((((processed << 8) + u32::from(previous)) & lp_mask) as usize) << props.lc;
                previous = rc.literal_tree(LITERAL + 3 * context);
                *dest = previous;
                pos += 1;
                processed += 1;
                if rc.cursor >= input_limit {
                    break;
                }
            }
            if !match_pending {
                break;
            }
        }
        let pos_state = ((processed as usize) & pb_mask) << 4;
        if !match_pending && rc.bit(IS_MATCH + pos_state + state) == 0 {
            let context = if processed == 0 {
                0
            } else {
                ((((processed << 8) + u32::from(output[pos - 1])) & lp_mask) as usize) << props.lc
            };
            let base = LITERAL + 3 * context;
            output[pos] = if state < 7 {
                state = state.saturating_sub(3);
                if UNROLLED {
                    rc.literal_tree(base)
                } else {
                    rc.tree::<8>(base) as u8
                }
            } else {
                state -= if state < 10 { 3 } else { 6 };
                rc.literal(base, output[pos - reps[0] as usize])
            };
            pos += 1;
            processed += 1;
        } else {
            let length;
            if rc.bit(IS_REP + state) == 0 {
                length = rc.length(LEN, pos_state);
                let distance = rc.distance(length);
                if distance == u32::MAX {
                    remaining = 274;
                    break;
                }
                reps = [distance + 1, reps[0], reps[1], reps[2]];
                state = if state < 7 { 7 } else { 10 };
                if distance >= processed {
                    remaining = (length + 514) as u32;
                    break;
                }
            } else {
                if rc.bit(IS_REP_G0 + state) == 0 {
                    if rc.bit(IS_REP0_LONG + pos_state + state) == 0 {
                        output[pos] = output[pos - reps[0] as usize];
                        pos += 1;
                        processed += 1;
                        state = if state < 7 { 9 } else { 11 };
                        if pos >= output.len() || rc.cursor >= input_limit {
                            break;
                        }
                        continue;
                    }
                } else {
                    let index = if rc.bit(IS_REP_G1 + state) == 0 {
                        1
                    } else {
                        2 + rc.bit(IS_REP_G2 + state)
                    };
                    reps[..=index].rotate_right(1);
                }
                length = rc.length(REP_LEN, pos_state);
                state = if state < 7 { 8 } else { 11 };
            }
            let length = length + 2;
            let count = length.min(output.len() - pos);
            let distance = reps[0] as usize;
            // A match can refer back into bytes it is currently expanding.
            if count != 0 {
                let start = pos - distance;
                let initial = count.min(distance);
                output.copy_within(start..start + initial, pos);
                let mut copied = initial;
                while copied < count {
                    let run = copied.min(count - copied);
                    output.copy_within(pos..pos + run, pos + copied);
                    copied += run;
                }
            }
            pos += count;
            processed += count as u32;
            remaining = (length - count) as u32;
        }
        if pos >= output.len() || rc.cursor >= input_limit {
            break;
        }
    }
    rc.normalize();
    *result = State {
        input_pos: rc.cursor,
        output_pos: pos,
        range: rc.range,
        code: rc.code,
        processed,
        reps,
        state: state as u32,
        remaining,
    };
    i32::from(remaining >= 512)
}
