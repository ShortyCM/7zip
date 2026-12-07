// LZMA decoder, by Igor Pavlov. Public domain.
// Probability layout and range-decoder kernel from the safe Rust benchmarks.

use crate::{
    sz_alloc::SzAllocator,
    sz_types::{SRes, SZ_ERROR_DATA, SZ_ERROR_FAIL, SZ_ERROR_INPUT_EOF, SZ_ERROR_MEM,
        SZ_ERROR_UNSUPPORTED, SZ_OK},
};

#[cfg(feature = "lzma-prob32")]
pub type Prob = u32;
#[cfg(not(feature = "lzma-prob32"))]
pub type Prob = u16;

pub const PROPS_SIZE: usize = 5;
pub const REQUIRED_INPUT_MAX: usize = 20;
pub const DIC_MIN: u32 = 1 << 12;
const RC_INIT_SIZE: usize = 5;
const END_MARK: u32 = 274;
const INIT_RANGE: u32 = END_MARK + 1;
const INIT_STATE: u32 = END_MARK + 2;
const ERROR_DATA: u32 = 1 << 9;
const ERROR_FAIL: u32 = ERROR_DATA - 1;
const BAD_REP_CODE: u32 = 0xc000_0000 - 0x400;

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

#[derive(Clone, Copy, Default)]
pub struct Properties {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dic_size: u32,
}

impl Properties {
    pub fn decode(&mut self, data: &[u8]) -> SRes {
        let Some(bytes) = data.first_chunk::<PROPS_SIZE>() else {
            return SZ_ERROR_UNSUPPORTED;
        };
        self.dic_size = u32::from_le_bytes(bytes[1..].try_into().unwrap()).max(DIC_MIN);
        let encoded = bytes[0];
        if encoded >= 9 * 5 * 5 {
            return SZ_ERROR_UNSUPPORTED;
        }
        self.lc = encoded % 9;
        self.lp = (encoded / 9) % 5;
        self.pb = encoded / 45;
        SZ_OK
    }

    pub const fn num_probs(self) -> usize {
        LITERAL + (0x300 << (self.lc + self.lp))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FinishMode {
    Any,
    End,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NotSpecified,
    FinishedWithMark,
    NotFinished,
    NeedsMoreInput,
    MaybeFinishedWithoutMark,
}

#[derive(Default)]
struct State {
    range: u32,
    code: u32,
    reps: [u32; 4],
    state: u32,
    remaining: u32,
}

pub struct Decoder<D = Vec<u8>> {
    pub props: Properties,
    pub dictionary: D,
    pub dic_pos: usize,
    pub processed_pos: u32,
    pub check_dic_size: u32,
    probs: Vec<Prob>,
    state: State,
    temp_buf: [u8; REQUIRED_INPUT_MAX],
    temp_size: usize,
}

struct RangeDecoder<'a> {
    input: &'a [u8],
    probs: &'a mut [Prob],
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

#[inline]
fn history_index(size: usize, pos: usize, distance: usize) -> usize {
    if pos >= distance {
        pos - distance
    } else {
        size - (distance - pos)
    }
}

fn copy_match(output: &mut [u8], pos: usize, distance: usize, count: usize) {
    if count == 0 {
        return;
    }
    let mut source = history_index(output.len(), pos, distance);
    if distance > pos {
        for dest in pos..pos + count {
            output[dest] = output[source];
            source += 1;
            if source == output.len() {
                source = 0;
            }
        }
        return;
    }

    // A match can refer back into bytes it is currently expanding.
    let initial = count.min(distance);
    output.copy_within(source..source + initial, pos);
    let mut copied = initial;
    while copied < count {
        let run = copied.min(count - copied);
        output.copy_within(pos..pos + run, pos + copied);
        copied += run;
    }
}

impl<D: AsRef<[u8]> + AsMut<[u8]>> Decoder<D> {
    fn decode_real(&mut self, mut limit: usize, input: &[u8], input_limit: usize) -> (SRes, usize) {
        if self.check_dic_size == 0 {
            let rem = self.props.dic_size.wrapping_sub(self.processed_pos) as usize;
            if limit - self.dic_pos > rem {
                limit = self.dic_pos + rem;
            }
        }

        let result = if cfg!(feature = "lzma-size-opt") || limit - self.dic_pos < 16 * 1024 {
            self.decode_kernel::<false>(input, input_limit, limit)
        } else {
            self.decode_kernel::<true>(input, input_limit, limit)
        };
        if self.check_dic_size == 0 && self.processed_pos >= self.props.dic_size {
            self.check_dic_size = self.props.dic_size;
        }
        result
    }

    fn decode_kernel<const UNROLLED: bool>(
        &mut self,
        input: &[u8],
        input_limit: usize,
        output_limit: usize,
    ) -> (SRes, usize) {
        let output = self.dictionary.as_mut();
        let mut rc = RangeDecoder {
            input,
            probs: &mut self.probs,
            cursor: 0,
            range: self.state.range,
            code: self.state.code,
        };
        let mut state = self.state.state as usize;
        let mut pos = self.dic_pos;
        let mut processed = self.processed_pos;
        let mut reps = self.state.reps;
        let mut remaining = 0;
        let check_dic_size = self.check_dic_size;
        let pb_mask = (1 << self.props.pb) - 1;
        let lp_mask = ((0x100 << self.props.lp) - (0x100 >> self.props.lc)) as u32;

        loop {
            let mut match_pending = false;
            if UNROLLED && state == 0 && pos < output_limit {
                let mut previous = if processed == 0 && check_dic_size == 0 {
                    0
                } else {
                    output[history_index(output.len(), pos, 1)]
                };
                for dest in &mut output[pos..output_limit] {
                    let pos_state = ((processed as usize) & pb_mask) << 4;
                    if rc.bit(IS_MATCH + pos_state) != 0 {
                        match_pending = true;
                        break;
                    }
                    let context = ((((processed << 8) + u32::from(previous)) & lp_mask) as usize)
                        << self.props.lc;
                    previous = rc.literal_tree(LITERAL + 3 * context);
                    *dest = previous;
                    pos += 1;
                    processed = processed.wrapping_add(1);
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
                let context = if processed == 0 && check_dic_size == 0 {
                    0
                } else {
                    let previous = output[history_index(output.len(), pos, 1)];
                    ((((processed << 8) + u32::from(previous)) & lp_mask) as usize)
                        << self.props.lc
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
                    rc.literal(base, output[history_index(output.len(), pos, reps[0] as usize)])
                };
                pos += 1;
                processed = processed.wrapping_add(1);
            } else {
                let length;
                if rc.bit(IS_REP + state) == 0 {
                    length = rc.length(LEN, pos_state);
                    let distance = rc.distance(length);
                    if distance == u32::MAX {
                        remaining = END_MARK;
                        break;
                    }
                    reps = [distance + 1, reps[0], reps[1], reps[2]];
                    state = if state < 7 { 7 } else { 10 };
                    let history = if check_dic_size == 0 { processed } else { check_dic_size };
                    if distance >= history {
                        remaining = ERROR_DATA + (length as u32) + 2;
                        break;
                    }
                } else {
                    if rc.bit(IS_REP_G0 + state) == 0 {
                        if rc.bit(IS_REP0_LONG + pos_state + state) == 0 {
                            output[pos] = output[history_index(output.len(), pos, reps[0] as usize)];
                            pos += 1;
                            processed = processed.wrapping_add(1);
                            state = if state < 7 { 9 } else { 11 };
                            if pos >= output_limit || rc.cursor >= input_limit {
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
                let count = length.min(output_limit - pos);
                copy_match(output, pos, reps[0] as usize, count);
                pos += count;
                processed = processed.wrapping_add(count as u32);
                remaining = (length - count) as u32;
            }
            if pos >= output_limit || rc.cursor >= input_limit {
                break;
            }
        }
        rc.normalize();
        self.state = State {
            range: rc.range,
            code: rc.code,
            reps,
            state: state as u32,
            remaining,
        };
        self.dic_pos = pos;
        self.processed_pos = processed;
        (if remaining >= ERROR_DATA { SZ_ERROR_DATA } else { SZ_OK }, rc.cursor)
    }

    fn write_remaining(&mut self, limit: usize) {
        let count = (self.state.remaining as usize).min(limit - self.dic_pos);
        if count == 0 {
            return;
        }
        if self.check_dic_size == 0
            && self.props.dic_size.wrapping_sub(self.processed_pos) <= count as u32
        {
            self.check_dic_size = self.props.dic_size;
        }
        self.processed_pos = self.processed_pos.wrapping_add(count as u32);
        self.state.remaining -= count as u32;
        copy_match(self.dictionary.as_mut(), self.dic_pos, self.state.reps[0] as usize, count);
        self.dic_pos += count;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dummy {
    Literal,
    Match,
    Rep,
}

struct Probe<'a> {
    input: &'a [u8],
    probs: &'a [Prob],
    cursor: usize,
    range: u32,
    code: u32,
}

impl Probe<'_> {
    fn normalize(&mut self) -> Option<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(*self.input.get(self.cursor)?);
            self.cursor += 1;
        }
        Some(())
    }

    fn bit(&mut self, index: usize) -> Option<usize> {
        self.normalize()?;
        let bound = (self.range >> 11) * u32::from(self.probs[index]);
        if self.code < bound {
            self.range = bound;
            Some(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            Some(1)
        }
    }

    fn tree<const BITS: usize>(&mut self, base: usize) -> Option<usize> {
        let mut node = 1;
        for _ in 0..BITS {
            node = (node << 1) | self.bit(base + node)?;
        }
        Some(node - (1 << BITS))
    }

    fn length(&mut self, base: usize, pos_state: usize) -> Option<usize> {
        if self.bit(base)? == 0 {
            self.tree::<3>(base + pos_state)
        } else if self.bit(base + 8)? == 0 {
            Some(8 + self.tree::<3>(base + pos_state + 8)?)
        } else {
            Some(16 + self.tree::<8>(base + 256)?)
        }
    }

    fn matched_literal(&mut self, base: usize, match_byte: u8) -> Option<()> {
        let mut matched = usize::from(match_byte);
        let mut offset = 0x100;
        let mut symbol = 1;
        for _ in 0..8 {
            matched <<= 1;
            let bit = offset;
            offset &= matched;
            let decoded = self.bit(base + offset + bit + symbol)?;
            symbol = (symbol << 1) | decoded;
            if decoded == 0 {
                offset ^= bit;
            }
        }
        Some(())
    }

    fn distance(&mut self, len: usize) -> Option<()> {
        let slot = self.tree::<6>(POS_SLOT + 64 * len.min(3))?;
        if slot < 4 {
            return Some(());
        }
        let mut bits = (slot >> 1) - 1;
        let base = if slot < 14 {
            SPEC_POS + ((2 | (slot & 1)) << bits)
        } else {
            for _ in 0..bits - 4 {
                self.normalize()?;
                self.range >>= 1;
                let difference = self.code.wrapping_sub(self.range);
                self.code = self.code.wrapping_sub(
                    self.range & (difference >> 31).wrapping_sub(1),
                );
            }
            bits = 4;
            ALIGN
        };

        let mut result = 0;
        for shift in 0..bits {
            result |= self.bit(base + (1 << shift) + result)? << shift;
        }
        Some(())
    }
}

impl<D: AsRef<[u8]>> Decoder<D> {
    fn try_dummy(&self, input: &[u8]) -> Option<(Dummy, usize)> {
        let mut probe = Probe {
            input,
            probs: &self.probs,
            cursor: 0,
            range: self.state.range,
            code: self.state.code,
        };
        let dictionary = self.dictionary.as_ref();
        let state = self.state.state as usize;
        let pos_state = ((self.processed_pos as usize) & ((1 << self.props.pb) - 1)) << 4;

        let kind = if probe.bit(IS_MATCH + pos_state + state)? == 0 {
            let mut base = LITERAL;
            if self.check_dic_size != 0 || self.processed_pos != 0 {
                let previous = dictionary[history_index(dictionary.len(), self.dic_pos, 1)];
                let context = ((self.processed_pos as usize & ((1 << self.props.lp) - 1))
                    << self.props.lc)
                    + (usize::from(previous) >> (8 - self.props.lc));
                base += 0x300 * context;
            }

            if state < 7 {
                probe.tree::<8>(base)?;
            } else {
                let previous = history_index(dictionary.len(), self.dic_pos, self.state.reps[0] as usize);
                probe.matched_literal(base, dictionary[previous])?;
            }
            Dummy::Literal
        } else if probe.bit(IS_REP + state)? == 0 {
            let len = probe.length(LEN, pos_state)?;
            probe.distance(len)?;
            Dummy::Match
        } else {
            if probe.bit(IS_REP_G0 + state)? == 0 {
                if probe.bit(IS_REP0_LONG + pos_state + state)? == 0 {
                    probe.normalize()?;
                    return Some((Dummy::Rep, probe.cursor));
                }
            } else if probe.bit(IS_REP_G1 + state)? != 0 {
                probe.bit(IS_REP_G2 + state)?;
            }
            probe.length(REP_LEN, pos_state)?;
            Dummy::Rep
        };
        probe.normalize()?;
        Some((kind, probe.cursor))
    }
}

impl<D> Decoder<D> {
    pub(crate) fn replace_dictionary<E>(self, dictionary: E) -> (Decoder<E>, D) {
        (
            Decoder {
                props: self.props,
                dictionary,
                dic_pos: self.dic_pos,
                processed_pos: self.processed_pos,
                check_dic_size: self.check_dic_size,
                probs: self.probs,
                state: self.state,
                temp_buf: self.temp_buf,
                temp_size: self.temp_size,
            },
            self.dictionary,
        )
    }

    pub fn with_dictionary(dictionary: D) -> Self {
        Self {
            props: Properties::default(),
            dictionary,
            dic_pos: 0,
            processed_pos: 0,
            check_dic_size: 0,
            probs: Vec::new(),
            state: State::default(),
            temp_buf: [0; REQUIRED_INPUT_MAX],
            temp_size: 0,
        }
    }

    pub fn init_dic_and_state(&mut self, init_dic: bool, init_state: bool) {
        self.state.remaining = INIT_RANGE;
        self.temp_size = 0;
        if init_dic {
            self.processed_pos = 0;
            self.check_dic_size = 0;
            self.state.remaining = INIT_STATE;
        }
        if init_state {
            self.state.remaining = INIT_STATE;
        }
    }

    pub fn init(&mut self) {
        self.dic_pos = 0;
        self.init_dic_and_state(true, true);
    }

    pub fn free_probs(&mut self, alloc: &impl SzAllocator) {
        let probs = std::mem::take(&mut self.probs);
        alloc.free((probs.capacity() != 0).then_some(probs));
    }

    fn allocate_probs_for(&mut self, props: Properties, alloc: &impl SzAllocator) -> SRes {
        let count = props.num_probs();
        if self.probs.len() != count {
            self.free_probs(alloc);
            let Some(mut probs) = alloc.alloc::<Prob>(count) else {
                return SZ_ERROR_MEM;
            };
            probs.resize(count, 0);
            self.probs = probs;
        }
        SZ_OK
    }

    pub fn allocate_probs(&mut self, props: &[u8], alloc: &impl SzAllocator) -> SRes {
        let mut new_props = Properties::default();
        let result = new_props.decode(props);
        if result != SZ_OK {
            return result;
        }
        let result = self.allocate_probs_for(new_props, alloc);
        if result != SZ_OK {
            return result;
        }
        self.props = new_props;
        SZ_OK
    }
}

impl Decoder<Vec<u8>> {
    pub fn new() -> Self {
        Self::with_dictionary(Vec::new())
    }

    fn free_dictionary(&mut self, alloc: &impl SzAllocator) {
        let dictionary = std::mem::take(&mut self.dictionary);
        alloc.free((dictionary.capacity() != 0).then_some(dictionary));
    }

    pub fn free(&mut self, alloc: &impl SzAllocator) {
        self.free_probs(alloc);
        self.free_dictionary(alloc);
    }

    pub fn allocate(&mut self, props: &[u8], alloc: &impl SzAllocator) -> SRes {
        let mut new_props = Properties::default();
        let result = new_props.decode(props);
        if result != SZ_OK {
            return result;
        }
        let result = self.allocate_probs_for(new_props, alloc);
        if result != SZ_OK {
            return result;
        }

        let dic_size = new_props.dic_size as usize;
        let mask = if dic_size >= 1 << 30 {
            (1 << 22) - 1
        } else if dic_size >= 1 << 22 {
            (1 << 20) - 1
        } else {
            (1 << 12) - 1
        };
        let buf_size = (dic_size.wrapping_add(mask) & !mask).max(dic_size);
        if buf_size != self.dictionary.len() {
            self.free_dictionary(alloc);
            let Some(mut dictionary) = alloc.alloc::<u8>(buf_size) else {
                self.free_probs(alloc);
                return SZ_ERROR_MEM;
            };
            dictionary.resize(buf_size, 0);
            self.dictionary = dictionary;
        }
        self.props = new_props;
        SZ_OK
    }
}

impl<D: AsRef<[u8]> + AsMut<[u8]>> Decoder<D> {
    pub fn decode_to_dic(
        &mut self,
        dic_limit: usize,
        src: &[u8],
        src_len: &mut usize,
        finish: FinishMode,
        status: &mut Status,
    ) -> SRes {
        let input = &src[..*src_len];
        *src_len = 0;
        *status = Status::NotSpecified;

        if self.state.remaining > END_MARK {
            if self.state.remaining > INIT_STATE {
                return if self.state.remaining == ERROR_FAIL {
                    SZ_ERROR_FAIL
                } else {
                    SZ_ERROR_DATA
                };
            }

            let count = (RC_INIT_SIZE - self.temp_size).min(input.len());
            self.temp_buf[self.temp_size..self.temp_size + count].copy_from_slice(&input[..count]);
            self.temp_size += count;
            *src_len = count;
            if self.temp_size != 0 && self.temp_buf[0] != 0 {
                return SZ_ERROR_DATA;
            }
            if self.temp_size < RC_INIT_SIZE {
                *status = Status::NeedsMoreInput;
                return SZ_OK;
            }

            self.state.code = u32::from_be_bytes(self.temp_buf[1..5].try_into().unwrap());
            if self.check_dic_size == 0 && self.processed_pos == 0 && self.state.code >= BAD_REP_CODE {
                return SZ_ERROR_DATA;
            }
            self.state.range = u32::MAX;
            self.temp_size = 0;
            if self.state.remaining == INIT_STATE {
                let count = self.props.num_probs();
                self.probs[..count].fill(1024);
                self.state.reps = [1; 4];
                self.state.state = 0;
            }
            self.state.remaining = 0;
        }

        loop {
            if self.state.remaining == END_MARK {
                if self.state.code != 0 {
                    return SZ_ERROR_DATA;
                }
                *status = Status::FinishedWithMark;
                return SZ_OK;
            }

            self.write_remaining(dic_limit);
            let check_end = self.dic_pos >= dic_limit;
            if check_end {
                if self.state.remaining == 0 && self.state.code == 0 {
                    *status = Status::MaybeFinishedWithoutMark;
                    return SZ_OK;
                }
                if finish == FinishMode::Any {
                    *status = Status::NotFinished;
                    return SZ_OK;
                }
                if self.state.remaining != 0 {
                    *status = Status::NotFinished;
                    return SZ_ERROR_DATA;
                }
            }

            let input = &input[*src_len..];
            if self.temp_size == 0 {
                let dummy_processed = if input.len() < REQUIRED_INPUT_MAX || check_end {
                    let Some((kind, count)) = self.try_dummy(input) else {
                        if input.len() >= REQUIRED_INPUT_MAX {
                            break;
                        }
                        *src_len += input.len();
                        self.temp_size = input.len();
                        self.temp_buf[..input.len()].copy_from_slice(input);
                        *status = Status::NeedsMoreInput;
                        return SZ_OK;
                    };
                    if count > REQUIRED_INPUT_MAX {
                        break;
                    }
                    if check_end && kind != Dummy::Match {
                        *src_len += count;
                        self.temp_size = count;
                        self.temp_buf[..count].copy_from_slice(&input[..count]);
                        *status = Status::NotFinished;
                        return SZ_ERROR_DATA;
                    }
                    Some(count)
                } else {
                    None
                };

                let limit = if dummy_processed.is_some() { 0 } else { input.len() - REQUIRED_INPUT_MAX };
                let (result, processed) = self.decode_real(dic_limit, input, limit);
                if let Some(expected) = dummy_processed {
                    if expected != processed {
                        break;
                    }
                } else if processed > input.len() {
                    break;
                }

                *src_len += processed;
                if result != SZ_OK {
                    self.state.remaining = ERROR_DATA;
                    return SZ_ERROR_DATA;
                }
                continue;
            }

            let old_size = self.temp_size;
            let ahead = (REQUIRED_INPUT_MAX - old_size).min(input.len());
            let size = old_size + ahead;
            self.temp_buf[old_size..size].copy_from_slice(&input[..ahead]);
            let temp_buf = self.temp_buf;
            let buffered = &temp_buf[..size];
            let dummy_processed = if size < REQUIRED_INPUT_MAX || check_end {
                let Some((kind, count)) = self.try_dummy(buffered) else {
                    if size >= REQUIRED_INPUT_MAX {
                        break;
                    }
                    self.temp_size = size;
                    *src_len += ahead;
                    *status = Status::NeedsMoreInput;
                    return SZ_OK;
                };
                if count < old_size {
                    break;
                }
                if check_end && kind != Dummy::Match {
                    *src_len += count - old_size;
                    self.temp_size = count;
                    *status = Status::NotFinished;
                    return SZ_ERROR_DATA;
                }
                Some(count)
            } else {
                None
            };

            let (result, processed) = self.decode_real(dic_limit, buffered, 0);
            if let Some(expected) = dummy_processed {
                if expected != processed {
                    break;
                }
            } else if processed > REQUIRED_INPUT_MAX || processed < old_size {
                break;
            }
            *src_len += processed - old_size;
            self.temp_size = 0;
            if result != SZ_OK {
                self.state.remaining = ERROR_DATA;
                return SZ_ERROR_DATA;
            }
        }

        self.state.remaining = ERROR_FAIL;
        SZ_ERROR_FAIL
    }

    pub fn decode_to_buf(
        &mut self,
        dest: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        finish: FinishMode,
        status: &mut Status,
    ) -> SRes {
        let output_size = *dest_len;
        let input_size = *src_len;
        *src_len = 0;
        *dest_len = 0;
        loop {
            let dic_size = self.dictionary.as_ref().len();
            if self.dic_pos == dic_size {
                self.dic_pos = 0;
            }
            let pos = self.dic_pos;
            let rem = output_size - *dest_len;
            let (limit, current_finish) = if rem > dic_size - pos {
                (dic_size, FinishMode::Any)
            } else {
                (pos + rem, finish)
            };
            let mut consumed = input_size - *src_len;
            let result = self.decode_to_dic(limit, &src[*src_len..], &mut consumed, current_finish, status);
            *src_len += consumed;
            let produced = self.dic_pos - pos;
            dest[*dest_len..*dest_len + produced]
                .copy_from_slice(&self.dictionary.as_ref()[pos..self.dic_pos]);
            *dest_len += produced;
            if result != SZ_OK {
                return result;
            }
            if produced == 0 || *dest_len == output_size {
                return SZ_OK;
            }
        }
    }
}

pub fn decode(
    dest: &mut [u8],
    dest_len: &mut usize,
    src: &[u8],
    src_len: &mut usize,
    props: &[u8],
    finish: FinishMode,
    status: &mut Status,
    alloc: &impl SzAllocator,
) -> SRes {
    let out_size = *dest_len;
    let in_size = *src_len;
    *dest_len = 0;
    *src_len = 0;
    *status = Status::NotSpecified;
    if in_size < RC_INIT_SIZE {
        return SZ_ERROR_INPUT_EOF;
    }

    let mut decoder = Decoder::with_dictionary(&mut dest[..out_size]);
    let result = decoder.allocate_probs(props, alloc);
    if result != SZ_OK {
        return result;
    }
    decoder.init();
    *src_len = in_size;
    let mut result = decoder.decode_to_dic(out_size, src, src_len, finish, status);
    *dest_len = decoder.dic_pos;
    if result == SZ_OK && *status == Status::NeedsMoreInput {
        result = SZ_ERROR_INPUT_EOF;
    }
    decoder.free_probs(alloc);
    result
}
