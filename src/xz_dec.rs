// XZ decoder, by Igor Pavlov. Public domain.

#[cfg(not(feature = "single-thread"))]
use std::sync::Mutex;

#[cfg(not(feature = "single-thread"))]
use crate::mt_dec::{Callbacks, Decoder as MtDecoder, ParseInfo, ParseState, WriteContext};

use crate::{
    bra, bra86, crc32, delta,
    lzma2_dec::Decoder2,
    lzma_dec::{FinishMode, Status},
    sha256::{Sha256, DIGEST_SIZE},
    streams::{CompressProgress, SeqInStream, SeqOutStream},
    sz_alloc::SzAllocator,
    sz_types::{
        SRes, SZ_ERROR_ARCHIVE, SZ_ERROR_CRC, SZ_ERROR_DATA, SZ_ERROR_FAIL, SZ_ERROR_MEM,
        SZ_ERROR_INPUT_EOF, SZ_ERROR_NO_ARCHIVE, SZ_ERROR_PROGRESS, SZ_ERROR_READ,
        SZ_ERROR_UNSUPPORTED, SZ_ERROR_WRITE, SZ_OK,
    },
    xz::{
        check_size, check_type, flags_supported, write_var_int, Block, Check, StreamFlags,
        BLOCK_HEADER_SIZE_MAX, FILTER_PROPS_SIZE_MAX, FOOTER_SIGNATURE, NUM_FILTERS_MAX,
        SIGNATURE, SIZE_OVERFLOW, STREAM_FLAGS_SIZE, STREAM_FOOTER_SIZE, STREAM_HEADER_SIZE,
    },
};

pub const ID_DELTA: u64 = 3;
pub const ID_X86: u64 = 4;
pub const ID_PPC: u64 = 5;
pub const ID_IA64: u64 = 6;
pub const ID_ARM: u64 = 7;
pub const ID_ARMT: u64 = 8;
pub const ID_SPARC: u64 = 9;
pub const ID_ARM64: u64 = 10;
pub const ID_RISCV: u64 = 11;
pub const ID_LZMA2: u64 = 0x21;

const CHECK_SIZE_MAX: usize = 64;
const CODER_BUF_SIZE: usize = 1 << 17;
const BRA_BUF_SIZE: usize = 1 << 14;

macro_rules! xz_trace {
    ($message:literal) => {
        #[cfg(feature = "xz-dec-debug-info")]
        {
            use std::io::Write;
            let _ = write!(std::io::stdout().lock(), "\n{}\n", $message);
        }
    };
    ($message:literal, $value:expr) => {
        #[cfg(feature = "xz-dec-debug-info")]
        {
            use std::io::Write;
            let _ = write!(std::io::stdout().lock(), "\n{} {}\n", $message, $value as u32 as i32);
        }
    };
}

pub fn read_var_int(input: &[u8], value: &mut u64) -> usize {
    *value = 0;
    for (i, &byte) in input.iter().take(9).enumerate() {
        *value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return if byte == 0 && i != 0 { 0 } else { i + 1 };
        }
    }
    0
}

fn read_le32(input: &[u8]) -> u32 {
    u32::from_le_bytes(input[..4].try_into().unwrap())
}

fn read_be16(input: &[u8]) -> u16 {
    u16::from_be_bytes(input[..2].try_into().unwrap())
}

pub fn parse_stream_header(flags: &mut StreamFlags, header: &[u8]) -> SRes {
    let start = SIGNATURE.len();
    let end = start + STREAM_FLAGS_SIZE;
    *flags = read_be16(&header[start..]);
    if crc32::calculate(&header[start..end]) != read_le32(&header[end..]) {
        return SZ_ERROR_NO_ARCHIVE;
    }
    if flags_supported(*flags) { SZ_OK } else { SZ_ERROR_UNSUPPORTED }
}

fn check_footer(flags: StreamFlags, index_size: u64, footer: &[u8]) -> bool {
    index_size == (u64::from(read_le32(&footer[4..])) + 1) << 2
        && read_le32(footer) == crc32::calculate(&footer[4..10])
        && flags == read_be16(&footer[8..])
        && footer[10..12] == FOOTER_SIGNATURE
}

fn supported_filter(id: u64) -> bool {
    (ID_DELTA..=ID_RISCV).contains(&id)
}

fn supported_block_filters(block: &Block) -> bool {
    let last = block.num_filters() - 1;
    let lzma2 = &block.filters[last];
    if lzma2.id != ID_LZMA2 || lzma2.props_size != 1 || lzma2.props[0] > 40 {
        return false;
    }
    for filter in &block.filters[..last] {
        if filter.id == ID_DELTA {
            if filter.props_size != 1 {
                return false;
            }
        } else if !supported_filter(filter.id) || !matches!(filter.props_size, 0 | 4) {
            return false;
        }
    }
    true
}

fn parse_var_int(header: &[u8], pos: &mut usize, value: &mut u64) -> bool {
    let consumed = read_var_int(&header[*pos..], value);
    *pos += consumed;
    consumed != 0
}

pub fn parse_block_header(block: &mut Block, header: &[u8]) -> SRes {
    let size = usize::from(header[0]) << 2;
    let data = &header[..size];
    if crc32::calculate(data) != read_le32(&header[size..]) {
        return SZ_ERROR_ARCHIVE;
    }

    block.flags = data[1];
    let mut pos = 2;
    block.pack_size = SIZE_OVERFLOW;
    if block.has_pack_size()
        && (!parse_var_int(data, &mut pos, &mut block.pack_size)
            || block.pack_size == 0
            || block.pack_size + size as u64 >= 1u64 << 63)
    {
        return SZ_ERROR_ARCHIVE;
    }

    block.unpack_size = SIZE_OVERFLOW;
    if block.has_unpack_size() && !parse_var_int(data, &mut pos, &mut block.unpack_size) {
        return SZ_ERROR_ARCHIVE;
    }

    let num_filters = block.num_filters();
    for (index, filter) in block.filters[..num_filters].iter_mut().enumerate() {
        let mut len = 0;
        if !parse_var_int(data, &mut pos, &mut filter.id)
            || !parse_var_int(data, &mut pos, &mut len)
            || len > (size - pos) as u64
            || len > FILTER_PROPS_SIZE_MAX as u64
        {
            return SZ_ERROR_ARCHIVE;
        }
        let len = len as usize;
        filter.props_size = len as u32;
        filter.props[..len].copy_from_slice(&data[pos..pos + len]);
        pos += len;

        #[cfg(feature = "xz-dump")]
        {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            let _ = write!(out, "\nf[{index}] = {:2X}: ", filter.id as u32);
            for byte in &filter.props[..len] {
                let _ = write!(out, " {byte:2X}");
            }
        }
        #[cfg(not(feature = "xz-dump"))]
        let _ = index;
    }

    if block.has_unsupported_flags() {
        return SZ_ERROR_UNSUPPORTED;
    }
    if data[pos..].iter().any(|&byte| byte != 0) {
        return SZ_ERROR_ARCHIVE;
    }
    SZ_OK
}

pub struct BcFilterBase {
    pub method_id: u64,
    pub distance: usize,
    pub ip: u32,
    pub x86_state: u32,
    pub delta_state: [u8; delta::STATE_SIZE],
}

pub type BcFilterFn = fn(&mut BcFilterBase, &mut [u8]) -> usize;

const RISC_DECODERS: [bra::Convert; 7] = [
    bra::ppc_decode, bra::ia64_decode, bra::arm_decode, bra::armt_decode,
    bra::sparc_decode, bra::arm64_decode, bra::riscv_decode,
];

fn decode_bc_filter(base: &mut BcFilterBase, data: &mut [u8]) -> usize {
    let size = match base.method_id {
        ID_DELTA => {
            delta::decode(&mut base.delta_state, base.distance, data);
            data.len()
        }
        ID_X86 => bra86::decode(data, base.ip, &mut base.x86_state),
        ID_PPC..=ID_RISCV => RISC_DECODERS[(base.method_id - ID_PPC) as usize](data, base.ip),
        _ => data.len(),
    };
    base.ip = base.ip.wrapping_add(size as u32);
    size
}

pub struct BcFilter {
    pos: usize,
    converted: usize,
    total: usize,
    buffer: Vec<u8>,
    filter_fn: BcFilterFn,
    base: BcFilterBase,
}

pub fn set_bc_filter(
    filter: &mut Option<Vec<BcFilter>>,
    method: u64,
    filter_fn: BcFilterFn,
    alloc: &impl SzAllocator,
) -> SRes {
    if !supported_filter(method) {
        return SZ_ERROR_UNSUPPORTED;
    }
    if let Some(storage) = filter {
        storage[0].base.method_id = method;
        return SZ_OK;
    }

    let Some(mut storage) = alloc.alloc::<BcFilter>(1) else {
        return SZ_ERROR_MEM;
    };
    let Some(mut buffer) = alloc.alloc::<u8>(BRA_BUF_SIZE) else {
        alloc.free(Some(storage));
        return SZ_ERROR_MEM;
    };
    buffer.resize(BRA_BUF_SIZE, 0);
    storage.push(BcFilter {
        pos: 0,
        converted: 0,
        total: 0,
        buffer,
        filter_fn,
        base: BcFilterBase {
            method_id: method,
            distance: 0,
            ip: 0,
            x86_state: bra86::STATE_INIT,
            delta_state: [0; delta::STATE_SIZE],
        },
    });
    *filter = Some(storage);
    SZ_OK
}

impl BcFilter {
    pub fn free(mut storage: Vec<Self>, alloc: &impl SzAllocator) {
        alloc.free(Some(std::mem::take(&mut storage[0].buffer)));
        alloc.free(Some(storage));
    }

    pub fn set_props(&mut self, props: &[u8]) -> SRes {
        self.base.ip = 0;
        if self.base.method_id == ID_DELTA {
            if props.len() != 1 {
                return SZ_ERROR_UNSUPPORTED;
            }
            self.base.distance = usize::from(props[0]) + 1;
        } else if props.len() == 4 {
            let ip = read_le32(props);
            let mask = match self.base.method_id {
                ID_PPC | ID_ARM | ID_SPARC | ID_ARM64 => 3,
                ID_ARMT | ID_RISCV => 1,
                ID_IA64 => 15,
                _ => 0,
            };
            if ip & mask != 0 {
                return SZ_ERROR_UNSUPPORTED;
            }
            self.base.ip = ip;
        } else if !props.is_empty() {
            return SZ_ERROR_UNSUPPORTED;
        }
        SZ_OK
    }

    pub fn init(&mut self) {
        self.pos = 0;
        self.converted = 0;
        self.total = 0;
        self.base.x86_state = bra86::STATE_INIT;
        if self.base.method_id == ID_DELTA {
            delta::init(&mut self.base.delta_state);
        }
    }

    pub fn filter(&mut self, data: &mut [u8]) -> usize {
        (self.filter_fn)(&mut self.base, data)
    }

    pub fn code(
        &mut self,
        dest: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        src_finished: bool,
        status: &mut Status,
    ) -> SRes {
        let output = &mut dest[..*dest_len];
        let input = &src[..*src_len];
        *dest_len = 0;
        *src_len = 0;
        *status = Status::NotFinished;

        while *dest_len < output.len() {
            let available = self.converted - self.pos;
            if available != 0 {
                let count = available.min(output.len() - *dest_len);
                output[*dest_len..*dest_len + count]
                    .copy_from_slice(&self.buffer[self.pos..self.pos + count]);
                self.pos += count;
                *dest_len += count;
                continue;
            }

            self.buffer.copy_within(self.pos..self.total, 0);
            self.total -= self.pos;
            self.pos = 0;
            self.converted = 0;

            let count = (BRA_BUF_SIZE - self.total).min(input.len() - *src_len);
            self.buffer[self.total..self.total + count]
                .copy_from_slice(&input[*src_len..*src_len + count]);
            *src_len += count;
            self.total += count;
            if self.total == 0 {
                break;
            }
            self.converted = (self.filter_fn)(&mut self.base, &mut self.buffer[..self.total]);
            if self.converted == 0 {
                if !src_finished {
                    break;
                }
                self.converted = self.total;
            }
        }

        if self.pos == self.total && *src_len == input.len() && src_finished {
            *status = Status::FinishedWithMark;
        }
        SZ_OK
    }
}

struct MixCoder {
    buffer: Option<Vec<u8>>,
    num_coders: usize,
    direct_size: Option<usize>,
    out_written: usize,
    was_finished: bool,
    result: SRes,
    status: Status,
    finished: [bool; NUM_FILTERS_MAX - 1],
    pos: [usize; NUM_FILTERS_MAX - 1],
    size: [usize; NUM_FILTERS_MAX - 1],
    ids: [u64; NUM_FILTERS_MAX],
    results: [SRes; NUM_FILTERS_MAX],
    lzma2: Option<Vec<Decoder2>>,
    filters: [Option<Vec<BcFilter>>; NUM_FILTERS_MAX - 1],
}

impl MixCoder {
    fn new() -> Self {
        Self {
            buffer: None,
            num_coders: 0,
            direct_size: None,
            out_written: 0,
            was_finished: false,
            result: SZ_OK,
            status: Status::NotSpecified,
            finished: [false; NUM_FILTERS_MAX - 1],
            pos: [0; NUM_FILTERS_MAX - 1],
            size: [0; NUM_FILTERS_MAX - 1],
            ids: [0; NUM_FILTERS_MAX],
            results: [SZ_OK; NUM_FILTERS_MAX],
            lzma2: None,
            filters: std::array::from_fn(|_| None),
        }
    }

    fn free(&mut self, alloc: &impl SzAllocator) {
        self.num_coders = 0;
        if let Some(mut storage) = self.lzma2.take() {
            if self.direct_size.is_some() {
                storage[0].free_probs(alloc);
            } else {
                storage[0].free(alloc);
            }
            alloc.free(Some(storage));
        }
        for entry in &mut self.filters {
            if let Some(storage) = entry.take() {
                BcFilter::free(storage, alloc);
            }
        }
        if let Some(buffer) = self.buffer.take() {
            alloc.free(Some(buffer));
        }
    }

    fn init(&mut self) {
        self.finished.fill(false);
        self.pos.fill(0);
        self.size.fill(0);
        self.results[..self.num_coders].fill(SZ_OK);
        if let Some(storage) = &mut self.lzma2 {
            storage[0].init();
        }
        for storage in self.filters[..self.num_coders - 1].iter_mut().flatten() {
            storage[0].init();
        }
        self.out_written = 0;
        self.was_finished = false;
        self.result = SZ_OK;
        self.status = Status::NotSpecified;
    }

    fn configure(
        &mut self,
        block: &Block,
        direct_size: Option<usize>,
        alloc: &impl SzAllocator,
    ) -> SRes {
        let count = block.num_filters();
        let same = self.num_coders == count
            && self.direct_size.is_some() == direct_size.is_some()
            && self.ids[..count].iter().copied().eq(
                block.filters[..count].iter().rev().map(|filter| filter.id),
            );
        if !same {
            self.free(alloc);
            self.direct_size = direct_size;

            let first = &block.filters[count - 1];
            self.ids[0] = first.id;
            if first.id != ID_LZMA2 {
                return SZ_ERROR_UNSUPPORTED;
            }
            let Some(mut storage) = alloc.alloc::<Decoder2>(1) else {
                return SZ_ERROR_MEM;
            };
            storage.push(Decoder2::new());
            self.lzma2 = Some(storage);
            for (i, filter) in block.filters[..count - 1].iter().rev().enumerate() {
                self.ids[i + 1] = filter.id;
                let result = set_bc_filter(&mut self.filters[i], filter.id, decode_bc_filter, alloc);
                if result != SZ_OK {
                    return result;
                }
            }
            self.num_coders = count;
        } else {
            self.direct_size = direct_size;
        }

        let first = &block.filters[count - 1];
        if first.props_size != 1 {
            return SZ_ERROR_UNSUPPORTED;
        }
        let decoder = &mut self.lzma2.as_mut().unwrap()[0];
        let result = if direct_size.is_some() {
            decoder.allocate_probs(first.props[0], alloc)
        } else {
            decoder.allocate(first.props[0], alloc)
        };
        if result != SZ_OK {
            return result;
        }
        for (i, filter) in block.filters[..count - 1].iter().rev().enumerate() {
            let result = self.filters[i].as_mut().unwrap()[0]
                .set_props(&filter.props[..filter.props_size as usize]);
            if result != SZ_OK {
                return result;
            }
        }
        self.init();
        SZ_OK
    }

    fn code(
        &mut self,
        dest: &mut [u8],
        direct: Option<&mut [u8]>,
        dest_len: &mut usize,
        dest_finish: bool,
        src: &[u8],
        src_len: &mut usize,
        src_finished: bool,
        mut finish: FinishMode,
        alloc: &impl SzAllocator,
    ) -> SRes {
        let dest_orig = *dest_len;
        let src = &src[..*src_len];
        *dest_len = 0;
        *src_len = 0;
        if self.was_finished {
            return self.result;
        }
        self.status = Status::NotFinished;

        if let Some(size) = self.direct_size {
            xz_trace!("------- MixCoder Single ----------");
            let Some(output) = direct else {
                return SZ_ERROR_FAIL;
            };
            let out_size = if self.num_coders == 1 {
                dest_orig
            } else {
                let Some(rem) = dest_orig.checked_sub(self.out_written) else {
                    return SZ_ERROR_FAIL;
                };
                rem
            };
            let lzma2 = &mut self.lzma2.as_mut().unwrap()[0];
            let saved = std::mem::replace(lzma2, Decoder2::new());
            let (mut bound, previous) = saved.replace_dictionary(&mut output[..size]);
            let pos = bound.decoder.dic_pos;
            *src_len = src.len();
            let result = bound.decode_to_dic(pos + out_size, src, src_len, finish, &mut self.status);
            let produced = bound.decoder.dic_pos - pos;
            *lzma2 = bound.replace_dictionary(previous).0;

            self.result = result;
            self.out_written += produced;
            let finished = self.status == Status::FinishedWithMark;
            if result != SZ_OK || src_finished || finished {
                self.was_finished = true;
            }
            if self.num_coders == 1 {
                *dest_len = produced;
            } else if self.was_finished {
                let mut processed = self.out_written;
                for (i, entry) in self.filters[..self.num_coders - 1].iter_mut().enumerate() {
                    processed = entry.as_mut().unwrap()[0].filter(&mut output[..processed]);
                    if finished || (dest_finish && self.out_written == dest_orig) {
                        processed = self.out_written;
                    }
                    xz_trace!("filter", i + 1);
                    #[cfg(not(feature = "xz-dec-debug-info"))]
                    let _ = i;
                }
                *dest_len = processed;
            }
            return result;
        }

        xz_trace!("standard mix");
        if self.num_coders != 1 {
            if self.buffer.is_none() {
                let size = CODER_BUF_SIZE * (NUM_FILTERS_MAX - 1);
                let Some(mut buffer) = alloc.alloc::<u8>(size) else {
                    return SZ_ERROR_MEM;
                };
                buffer.resize(size, 0);
                self.buffer = Some(buffer);
            }
            finish = FinishMode::Any;
        }

        let buffer = self.buffer.as_deref_mut().unwrap_or(&mut []);
        let dest = &mut dest[..dest_orig];
        loop {
            let mut processed = false;
            let mut all_finished = true;
            let mut result_main = SZ_OK;
            self.status = Status::NotFinished;

            for i in 0..self.num_coders {
                let last = i == self.num_coders - 1;
                if !last && self.pos[i] != self.size[i] {
                    continue;
                }
                if self.results[i] != SZ_OK {
                    if result_main == SZ_OK {
                        result_main = self.results[i];
                    }
                    continue;
                }

                let (before, after) = buffer.split_at_mut(CODER_BUF_SIZE * i);
                let (source, finished) = if i == 0 {
                    (&src[*src_len..], src_finished)
                } else {
                    let k = i - 1;
                    let origin = CODER_BUF_SIZE * k;
                    (&before[origin + self.pos[k]..origin + self.size[k]], self.finished[k])
                };
                let output = if last {
                    &mut dest[*dest_len..]
                } else {
                    &mut after[..CODER_BUF_SIZE]
                };

                let mut consumed = source.len();
                let mut produced = output.len();
                let mut status = Status::NotSpecified;
                let result = if i == 0 {
                    self.lzma2.as_mut().unwrap()[0]
                        .decode_to_buf(output, &mut produced, source, &mut consumed, finish, &mut status)
                } else {
                    self.filters[i - 1].as_mut().unwrap()[0]
                        .code(output, &mut produced, source, &mut consumed, finished, &mut status)
                };
                if result != SZ_OK {
                    self.results[i] = result;
                    if result_main == SZ_OK {
                        result_main = result;
                    }
                }

                let encoding_finished = status == Status::FinishedWithMark;
                if !encoding_finished {
                    all_finished = false;
                    if self.num_coders == 1 && result == SZ_OK {
                        self.status = status;
                    }
                }
                if i == 0 {
                    *src_len += consumed;
                } else {
                    self.pos[i - 1] += consumed;
                }
                if last {
                    *dest_len += produced;
                } else {
                    self.size[i] = produced;
                    self.pos[i] = 0;
                    self.finished[i] = encoding_finished;
                }
                processed |= produced != 0 || consumed != 0;
            }

            if !processed {
                if all_finished {
                    self.status = Status::FinishedWithMark;
                }
                return result_main;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum XzState {
    StreamHeader,
    StreamIndex,
    StreamIndexCrc,
    StreamFooter,
    StreamPadding,
    BlockHeader,
    Block,
    BlockFooter,
}

pub struct Unpacker {
    pub state: XzState,
    pub pos: usize,
    align_pos: u32,
    index_pre_size: usize,
    pub stream_flags: StreamFlags,
    pub block_header_size: usize,
    pub pack_size: u64,
    pub unpack_size: u64,
    pub num_blocks: u64,
    index_size: u64,
    index_pos: u64,
    pub pad_size: u64,
    pub num_started_streams: u64,
    pub num_finished_streams: u64,
    pub num_total_blocks: u64,
    crc: u32,
    decoder: MixCoder,
    pub block: Block,
    check: Check,
    sha: Sha256,
    pub parse_mode: bool,
    pub header_parsed_ok: bool,
    pub decode_to_stream_signature: bool,
    pub decode_only_one_block: u32,
    direct_size: Option<usize>,
    pub out_data_written: usize,
    sha_digest: [u8; DIGEST_SIZE],
    buffer: [u8; BLOCK_HEADER_SIZE_MAX],
}

impl Unpacker {
    pub fn new() -> Self {
        Self {
            state: XzState::StreamHeader,
            pos: 0,
            align_pos: 0,
            index_pre_size: 0,
            stream_flags: 0,
            block_header_size: 0,
            pack_size: 0,
            unpack_size: 0,
            num_blocks: 0,
            index_size: 0,
            index_pos: 0,
            pad_size: 0,
            num_started_streams: 0,
            num_finished_streams: 0,
            num_total_blocks: 0,
            crc: 0,
            decoder: MixCoder::new(),
            block: Block::default(),
            check: Check::new(),
            sha: Sha256::new(),
            parse_mode: false,
            header_parsed_ok: false,
            decode_to_stream_signature: false,
            decode_only_one_block: 0,
            direct_size: None,
            out_data_written: 0,
            sha_digest: [0; DIGEST_SIZE],
            buffer: [0; BLOCK_HEADER_SIZE_MAX],
        }
    }

    pub fn init(&mut self) {
        self.state = XzState::StreamHeader;
        self.pos = 0;
        self.num_started_streams = 0;
        self.num_finished_streams = 0;
        self.num_total_blocks = 0;
        self.pad_size = 0;
        self.decode_only_one_block = 0;
        self.parse_mode = false;
        self.decode_to_stream_signature = false;
        self.out_data_written = 0;
    }

    pub fn set_out_buf_size(&mut self, size: Option<usize>) {
        self.direct_size = size;
    }

    pub fn free(&mut self, alloc: &impl SzAllocator) {
        self.decoder.free(alloc);
    }

    pub fn prepare_to_random_block_decoding(&mut self) {
        self.index_size = 0;
        self.num_blocks = 0;
        self.sha.init_state();
        self.state = XzState::BlockHeader;
        self.pos = 0;
        self.decode_only_one_block = 1;
    }

    pub fn pack_size_for_index(&self) -> u64 {
        self.pack_size
            .wrapping_add(self.block_header_size as u64)
            .wrapping_add(check_size(self.stream_flags) as u64)
    }

    fn update_index(&mut self, pack_size: u64, unpack_size: u64) {
        let mut temp = [0u8; 32];
        let mut count = write_var_int(&mut temp, pack_size);
        count += write_var_int(&mut temp[count..], unpack_size);
        self.sha.update(&temp[..count]);
        self.index_size = self.index_size.wrapping_add(count as u64);
        self.num_blocks = self.num_blocks.wrapping_add(1);
    }

    pub fn code(
        &mut self,
        dest: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        src_finished: bool,
        finish: FinishMode,
        status: &mut Status,
        alloc: &impl SzAllocator,
    ) -> SRes {
        self.code_impl(dest, None, dest_len, src, src_len, src_finished, finish, status, alloc)
    }

    pub fn code_direct(
        &mut self,
        output: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        src_finished: bool,
        finish: FinishMode,
        status: &mut Status,
        alloc: &impl SzAllocator,
    ) -> SRes {
        self.code_impl(&mut [], Some(output), dest_len, src, src_len, src_finished, finish, status, alloc)
    }

    pub fn code_full(
        &mut self,
        dest: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        finish: FinishMode,
        status: &mut Status,
        alloc: &impl SzAllocator,
    ) -> SRes {
        self.init();
        self.set_out_buf_size(Some(*dest_len));
        self.code_direct(dest, dest_len, src, src_len, true, finish, status, alloc)
    }

    fn code_impl(
        &mut self,
        dest: &mut [u8],
        mut direct: Option<&mut [u8]>,
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        src_finished: bool,
        finish: FinishMode,
        status: &mut Status,
        alloc: &impl SzAllocator,
    ) -> SRes {
        let dest_orig = *dest_len;
        let src = &src[..*src_len];
        *dest_len = 0;
        *src_len = 0;
        *status = Status::NotSpecified;

        loop {
            if self.state == XzState::Block {
                let mut produced = dest_orig - *dest_len;
                let mut consumed = src.len() - *src_len;
                let mut current_finish = finish;
                let mut source_finished = src_finished;
                let mut dest_finish = false;

                if self.block.pack_size != SIZE_OVERFLOW {
                    let rem = self.block.pack_size.wrapping_sub(self.pack_size);
                    if consumed as u64 >= rem {
                        source_finished = true;
                        consumed = rem as usize;
                    }
                    if rem == 0 && self.block.unpack_size == self.unpack_size {
                        return SZ_ERROR_DATA;
                    }
                }
                if self.block.unpack_size != SIZE_OVERFLOW {
                    let rem = self.block.unpack_size.wrapping_sub(self.unpack_size);
                    if produced as u64 >= rem {
                        dest_finish = true;
                        current_finish = FinishMode::End;
                        produced = rem as usize;
                    }
                }

                let result = self.decoder.code(
                    if direct.is_some() { &mut [] } else { &mut dest[*dest_len..] },
                    direct.as_deref_mut(),
                    &mut produced,
                    dest_finish,
                    &src[*src_len..],
                    &mut consumed,
                    source_finished,
                    current_finish,
                    alloc,
                );
                *status = self.decoder.status;
                if let Some(output) = direct.as_deref() {
                    self.check.update(&output[self.out_data_written..self.out_data_written + produced]);
                } else {
                    self.check.update(&dest[*dest_len..*dest_len + produced]);
                }
                self.out_data_written += produced;
                *src_len += consumed;
                self.pack_size = self.pack_size.wrapping_add(consumed as u64);
                *dest_len += produced;
                self.unpack_size = self.unpack_size.wrapping_add(produced as u64);
                if result != SZ_OK {
                    return result;
                }

                if *status != Status::FinishedWithMark {
                    if self.block.pack_size == self.pack_size && *status == Status::NeedsMoreInput {
                        xz_trace!("CODER_STATUS_NEEDS_MORE_INPUT");
                        *status = Status::NotSpecified;
                        return SZ_ERROR_DATA;
                    }
                    return SZ_OK;
                }

                self.update_index(self.pack_size_for_index(), self.unpack_size);
                self.state = XzState::BlockFooter;
                self.pos = 0;
                self.align_pos = 0;
                *status = Status::NotSpecified;

                if (self.block.pack_size != SIZE_OVERFLOW && self.block.pack_size != self.pack_size)
                    || (self.block.unpack_size != SIZE_OVERFLOW && self.block.unpack_size != self.unpack_size)
                {
                    xz_trace!("ERROR: block.size mismatch");
                    return SZ_ERROR_DATA;
                }
            }

            let input = &src[*src_len..];
            if input.is_empty() && self.state != XzState::BlockFooter {
                *status = Status::NeedsMoreInput;
                return SZ_OK;
            }

            match self.state {
                XzState::StreamHeader => {
                    if self.pos < STREAM_HEADER_SIZE {
                        if self.pos < SIGNATURE.len() && input[0] != SIGNATURE[self.pos] {
                            return SZ_ERROR_NO_ARCHIVE;
                        }
                        if self.decode_to_stream_signature {
                            return SZ_OK;
                        }
                        self.buffer[self.pos] = input[0];
                        self.pos += 1;
                        *src_len += 1;
                    } else {
                        let result = parse_stream_header(&mut self.stream_flags, &self.buffer);
                        if result != SZ_OK {
                            return result;
                        }
                        self.num_started_streams = self.num_started_streams.wrapping_add(1);
                        self.index_size = 0;
                        self.num_blocks = 0;
                        self.sha.init_state();
                        self.state = XzState::BlockHeader;
                        self.pos = 0;
                    }
                }
                XzState::BlockHeader => {
                    if self.pos == 0 {
                        let byte = input[0];
                        self.buffer[0] = byte;
                        self.pos = 1;
                        *src_len += 1;
                        if byte == 0 {
                            if self.decode_only_one_block != 0 {
                                return SZ_ERROR_DATA;
                            }
                            self.index_pre_size = 1 + write_var_int(&mut self.buffer[1..], self.num_blocks);
                            self.index_pos = self.index_pre_size as u64;
                            self.index_size = self.index_size.wrapping_add(self.index_pos);
                            self.sha_digest = self.sha.finalize();
                            self.sha.init_state();
                            self.crc = crc32::crc32(crc32::INIT, &self.buffer[..self.index_pre_size]);
                            self.state = XzState::StreamIndex;
                        } else {
                            self.block_header_size = (usize::from(byte) << 2) + 4;
                        }
                    } else if self.pos != self.block_header_size {
                        let count = (self.block_header_size - self.pos).min(input.len());
                        self.buffer[self.pos..self.pos + count].copy_from_slice(&input[..count]);
                        self.pos += count;
                        *src_len += count;
                    } else {
                        let result = parse_block_header(&mut self.block, &self.buffer[..self.block_header_size]);
                        if result != SZ_OK {
                            return result;
                        }
                        if !supported_block_filters(&self.block) {
                            return SZ_ERROR_UNSUPPORTED;
                        }
                        self.num_total_blocks = self.num_total_blocks.wrapping_add(1);
                        self.state = XzState::Block;
                        self.pack_size = 0;
                        self.unpack_size = 0;
                        self.check.init(check_type(self.stream_flags));
                        if self.parse_mode {
                            self.header_parsed_ok = true;
                            return SZ_OK;
                        }
                        let result = self.decoder.configure(&self.block, self.direct_size, alloc);
                        if result != SZ_OK {
                            return result;
                        }
                    }
                }
                XzState::BlockFooter => {
                    if (self.pack_size as u32).wrapping_add(self.align_pos) & 3 != 0 {
                        if input.is_empty() {
                            *status = Status::NeedsMoreInput;
                            return SZ_OK;
                        }
                        *src_len += 1;
                        self.align_pos += 1;
                        if input[0] != 0 {
                            return SZ_ERROR_CRC;
                        }
                    } else {
                        let size = check_size(self.stream_flags);
                        let rem = size - self.pos;
                        if rem != 0 {
                            if input.is_empty() {
                                *status = Status::NeedsMoreInput;
                                return SZ_OK;
                            }
                            let count = rem.min(input.len());
                            self.buffer[self.pos..self.pos + count].copy_from_slice(&input[..count]);
                            self.pos += count;
                            *src_len += count;
                            if self.pos != size {
                                continue;
                            }
                        }
                        let mut digest = [0u8; CHECK_SIZE_MAX];
                        self.state = XzState::BlockHeader;
                        self.pos = 0;
                        if self.check.finalize(&mut digest) && digest[..size] != self.buffer[..size] {
                            return SZ_ERROR_CRC;
                        }
                        if self.decode_only_one_block != 0 {
                            *status = Status::FinishedWithMark;
                            return SZ_OK;
                        }
                    }
                }
                XzState::StreamIndex => {
                    if self.pos < self.index_pre_size {
                        let expected = self.buffer[self.pos];
                        self.pos += 1;
                        *src_len += 1;
                        if input[0] != expected {
                            return SZ_ERROR_CRC;
                        }
                    } else if self.index_pos < self.index_size {
                        let count = ((self.index_size - self.index_pos).min(input.len() as u64)) as usize;
                        self.crc = crc32::crc32(self.crc, &input[..count]);
                        self.sha.update(&input[..count]);
                        *src_len += count;
                        self.index_pos += count as u64;
                    } else if self.index_pos & 3 != 0 {
                        let byte = input[0];
                        self.crc = crc32::update_byte(self.crc, byte);
                        *src_len += 1;
                        self.index_pos += 1;
                        self.index_size += 1;
                        if byte != 0 {
                            return SZ_ERROR_CRC;
                        }
                    } else {
                        self.state = XzState::StreamIndexCrc;
                        self.index_size += 4;
                        self.pos = 0;
                        if self.sha.finalize() != self.sha_digest {
                            return SZ_ERROR_CRC;
                        }
                    }
                }
                XzState::StreamIndexCrc => {
                    if self.pos < 4 {
                        self.buffer[self.pos] = input[0];
                        self.pos += 1;
                        *src_len += 1;
                    } else {
                        self.state = XzState::StreamFooter;
                        self.pos = 0;
                        if crc32::digest(self.crc) != read_le32(&self.buffer) {
                            return SZ_ERROR_CRC;
                        }
                    }
                }
                XzState::StreamFooter => {
                    let count = (STREAM_FOOTER_SIZE - self.pos).min(input.len());
                    self.buffer[self.pos..self.pos + count].copy_from_slice(&input[..count]);
                    self.pos += count;
                    *src_len += count;
                    if self.pos == STREAM_FOOTER_SIZE {
                        self.state = XzState::StreamPadding;
                        self.num_finished_streams = self.num_finished_streams.wrapping_add(1);
                        self.pad_size = 0;
                        if !check_footer(self.stream_flags, self.index_size, &self.buffer) {
                            return SZ_ERROR_CRC;
                        }
                    }
                }
                XzState::StreamPadding => {
                    if input[0] != 0 {
                        if self.pad_size & 3 != 0 {
                            return SZ_ERROR_NO_ARCHIVE;
                        }
                        self.pos = 0;
                        self.state = XzState::StreamHeader;
                    } else {
                        *src_len += 1;
                        self.pad_size = self.pad_size.wrapping_add(1);
                    }
                }
                XzState::Block => {}
            }
        }
    }

    pub fn is_block_finished(&self) -> bool {
        self.state == XzState::BlockHeader && self.pos == 0
    }

    pub fn is_stream_finished(&self) -> bool {
        self.state == XzState::StreamPadding && self.pad_size & 3 == 0
    }

    pub fn extra_size(&self) -> u64 {
        match self.state {
            XzState::StreamPadding => self.pad_size,
            XzState::StreamHeader => self.pad_size.wrapping_add(self.pos as u64),
            _ => 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct StreamDecoderProps {
    pub single_input_size: usize,
    pub single_output_step: usize,
    pub ignore_errors: bool,
    #[cfg(not(feature = "single-thread"))]
    pub num_threads: u32,
    #[cfg(not(feature = "single-thread"))]
    pub threaded_input_size: usize,
    #[cfg(not(feature = "single-thread"))]
    pub max_memory_use: usize,
}

impl Default for StreamDecoderProps {
    fn default() -> Self {
        Self {
            single_input_size: 1 << 18,
            single_output_step: 1 << 20,
            ignore_errors: false,
            #[cfg(not(feature = "single-thread"))]
            num_threads: 1,
            #[cfg(not(feature = "single-thread"))]
            threaded_input_size: 1 << 18,
            #[cfg(not(feature = "single-thread"))]
            max_memory_use: std::mem::size_of::<usize>() << 28,
        }
    }
}

#[derive(Default)]
pub struct StatInfo {
    pub unpack_size_defined: bool,
    pub num_streams_defined: bool,
    pub num_blocks_defined: bool,
    pub data_after_end: bool,
    pub decoding_truncated: bool,
    pub in_size: u64,
    pub out_size: u64,
    pub num_streams: u64,
    pub num_blocks: u64,
    pub decode_res: SRes,
    pub read_res: SRes,
    pub progress_res: SRes,
    pub combined_res: SRes,
    pub combined_res_type: SRes,
}

impl StatInfo {
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    fn set_stat(
        &mut self,
        decoder: &Unpacker,
        finish_mode: bool,
        in_processed: u64,
        mut result: SRes,
        status: Status,
        truncated: bool,
    ) {
        self.decoding_truncated = truncated;
        self.in_size = in_processed;
        self.num_streams = decoder.num_started_streams;
        self.num_blocks = decoder.num_total_blocks;
        self.unpack_size_defined = true;
        self.num_streams_defined = true;
        self.num_blocks_defined = true;

        let mut extra_size = decoder.extra_size();
        if result == SZ_OK {
            if status == Status::NeedsMoreInput {
                extra_size = 0;
                if !decoder.is_stream_finished() {
                    result = SZ_ERROR_INPUT_EOF;
                }
            } else if !truncated || finish_mode {
                result = SZ_ERROR_DATA;
            }
        } else if result == SZ_ERROR_NO_ARCHIVE && in_processed != extra_size {
            self.data_after_end = true;
            result = SZ_OK;
        }

        if self.decode_res == SZ_OK {
            self.decode_res = result;
        }
        self.in_size = self.in_size.wrapping_sub(extra_size);
    }

    fn finish(&mut self, mut result: SRes, read_res: SRes, write_res: SRes) -> SRes {
        if result == SZ_OK {
            if write_res != SZ_OK {
                result = write_res;
                self.combined_res_type = SZ_ERROR_WRITE;
            } else if read_res != SZ_OK && self.decode_res == SZ_ERROR_INPUT_EOF {
                result = read_res;
                self.combined_res_type = SZ_ERROR_READ;
            } else if self.decode_res != SZ_OK {
                result = self.decode_res;
            }
        }
        self.combined_res = result;
        if self.combined_res_type == SZ_OK {
            self.combined_res_type = result;
        }
        result
    }
}

pub struct StreamDecoder {
    props: StreamDecoderProps,
    out_size: Option<u64>,
    finish_mode: bool,
    out_processed: u64,
    in_processed: u64,
    read_processed: u64,
    read_was_finished: bool,
    read_res: SRes,
    write_res: SRes,
    out_buffer: Option<Vec<u8>>,
    in_buffer: Option<Vec<u8>>,
    decoder: Unpacker,
    status: Status,
    code_res: SRes,
    #[cfg(not(feature = "single-thread"))]
    threaded: Option<MtDecoder<ThreadDecoder>>,
    #[cfg(not(feature = "single-thread"))]
    unpack_block_max_size: usize,
    #[cfg(not(feature = "single-thread"))]
    finished_decoder_index: Option<usize>,
    #[cfg(not(feature = "single-thread"))]
    main_decoder_was_called: bool,
    #[cfg(not(feature = "single-thread"))]
    stream_flags: StreamFlags,
    #[cfg(not(feature = "single-thread"))]
    num_streams: u64,
    #[cfg(not(feature = "single-thread"))]
    num_total_blocks: u64,
    #[cfg(not(feature = "single-thread"))]
    num_blocks: u64,
    #[cfg(not(feature = "single-thread"))]
    main_error_code: SRes,
    #[cfg(not(feature = "single-thread"))]
    at_block_header_parse: bool,
    #[cfg(not(feature = "single-thread"))]
    at_block_header_write: bool,
    #[cfg(not(feature = "single-thread"))]
    out_processed_parse: u64,
    #[cfg(not(feature = "single-thread"))]
    parsing_truncated: bool,
}

impl StreamDecoder {
    pub fn create(alloc: &impl SzAllocator) -> Option<Vec<Self>> {
        let mut storage = alloc.alloc(1)?;
        storage.push(Self::new());
        Some(storage)
    }

    pub fn destroy(
        mut storage: Vec<Self>,
        base_alloc: &impl SzAllocator,
        mid_alloc: &impl SzAllocator,
    ) {
        let alloc = crate::alloc::AlignOffsetAlloc::new(base_alloc, 7, 0);
        let decoder = &mut storage[0];
        decoder.free_single(&alloc, mid_alloc);
        #[cfg(not(feature = "single-thread"))]
        if let Some(mut threaded) = decoder.threaded.take() {
            threaded.destruct(&alloc);
            for coder in threaded.coders.iter_mut().flatten() {
                coder.decoder.free(&alloc);
            }
            decoder.free_thread_outputs(&mut threaded, mid_alloc);
        }
        base_alloc.free(Some(storage));
    }

    fn new() -> Self {
        Self {
            props: StreamDecoderProps::default(),
            out_size: None,
            finish_mode: false,
            out_processed: 0,
            in_processed: 0,
            read_processed: 0,
            read_was_finished: false,
            read_res: SZ_OK,
            write_res: SZ_OK,
            out_buffer: None,
            in_buffer: None,
            decoder: Unpacker::new(),
            status: Status::NotSpecified,
            code_res: SZ_OK,
            #[cfg(not(feature = "single-thread"))]
            threaded: None,
            #[cfg(not(feature = "single-thread"))]
            unpack_block_max_size: 0,
            #[cfg(not(feature = "single-thread"))]
            finished_decoder_index: None,
            #[cfg(not(feature = "single-thread"))]
            main_decoder_was_called: false,
            #[cfg(not(feature = "single-thread"))]
            stream_flags: 0,
            #[cfg(not(feature = "single-thread"))]
            num_streams: 0,
            #[cfg(not(feature = "single-thread"))]
            num_total_blocks: 0,
            #[cfg(not(feature = "single-thread"))]
            num_blocks: 0,
            #[cfg(not(feature = "single-thread"))]
            main_error_code: SZ_OK,
            #[cfg(not(feature = "single-thread"))]
            at_block_header_parse: false,
            #[cfg(not(feature = "single-thread"))]
            at_block_header_write: false,
            #[cfg(not(feature = "single-thread"))]
            out_processed_parse: 0,
            #[cfg(not(feature = "single-thread"))]
            parsing_truncated: false,
        }
    }

    fn reset(&mut self, props: &StreamDecoderProps, out_size: Option<u64>, finish_mode: bool) {
        self.props = *props;
        self.out_size = out_size;
        self.finish_mode = finish_mode;
        self.out_processed = 0;
        self.in_processed = 0;
        self.read_processed = 0;
        self.read_was_finished = false;
        self.read_res = SZ_OK;
        self.write_res = SZ_OK;
        self.status = Status::NotSpecified;
        self.code_res = SZ_OK;
        self.decoder.init();
        #[cfg(not(feature = "single-thread"))]
        {
            self.at_block_header_parse = false;
            self.at_block_header_write = false;
            self.main_error_code = SZ_OK;
            self.main_decoder_was_called = false;
        }
    }

    fn free_single(&mut self, alloc: &impl SzAllocator, mid_alloc: &impl SzAllocator) {
        self.decoder.free(alloc);
        if self.out_buffer.is_some() {
            mid_alloc.free(self.out_buffer.take());
        }
        if self.in_buffer.is_some() {
            mid_alloc.free(self.in_buffer.take());
        }
    }

    #[cfg(not(feature = "single-thread"))]
    fn free_thread_outputs(
        &mut self,
        threaded: &mut MtDecoder<ThreadDecoder>,
        mid_alloc: &impl SzAllocator,
    ) {
        for coder in threaded.coders.iter_mut().flatten() {
            if coder.out_buffer.is_some() {
                mid_alloc.free(coder.out_buffer.take());
                coder.out_buffer_size = 0;
            }
        }
        self.unpack_block_max_size = 0;
    }

    #[cfg(feature = "single-thread")]
    pub fn decode(
        &mut self,
        props: &StreamDecoderProps,
        out_size: Option<u64>,
        finish_mode: bool,
        output: &mut dyn SeqOutStream,
        input: &mut dyn SeqInStream,
        stat: &mut StatInfo,
        is_multithreaded: &mut bool,
        progress: Option<&mut dyn CompressProgress>,
        base_alloc: &impl SzAllocator,
        mid_alloc: &impl SzAllocator,
    ) -> SRes {
        stat.clear();
        self.reset(props, out_size, finish_mode);
        *is_multithreaded = false;
        let alloc = crate::alloc::AlignOffsetAlloc::new(base_alloc, 7, 0);
        let result = self.decode_single(input, output, progress, stat, &alloc, mid_alloc);
        self.finish_single(result, stat)
    }

    #[cfg(not(feature = "single-thread"))]
    pub fn decode(
        &mut self,
        props: &StreamDecoderProps,
        out_size: Option<u64>,
        finish_mode: bool,
        output: &mut (dyn SeqOutStream + Send),
        input: &mut (dyn SeqInStream + Send),
        stat: &mut StatInfo,
        is_multithreaded: &mut bool,
        mut progress: Option<&mut (dyn CompressProgress + Send)>,
        base_alloc: &(impl SzAllocator + Sync),
        mid_alloc: &(impl SzAllocator + Sync),
    ) -> SRes {
        stat.clear();
        self.reset(props, out_size, finish_mode);
        *is_multithreaded = false;
        let alloc = crate::alloc::AlignOffsetAlloc::new(base_alloc, 7, 0);

        let mut threaded = self.threaded.take();
        let mut replay = None;
        if props.num_threads > 1 {
            self.free_single(&alloc, mid_alloc);
            self.out_processed_parse = 0;
            self.parsing_truncated = false;
            self.num_streams = 0;
            self.num_total_blocks = 0;
            self.num_blocks = 0;
            self.finished_decoder_index = None;

            let mt = threaded.get_or_insert_with(MtDecoder::new);
            *is_multithreaded = true;
            let mut result = mt.code(
                props.threaded_input_size,
                props.num_threads,
                input,
                progress.as_mut().map(|callback| &mut **callback),
                &alloc,
                &ThreadCallbacks {
                    owner: Mutex::new(&mut *self),
                    output: Mutex::new(&mut *output),
                    ignore_errors: props.ignore_errors,
                    alloc: &alloc,
                    mid_alloc,
                },
            );

            self.in_processed = mt.in_processed;
            self.read_res = mt.read_res;
            self.read_was_finished = mt.read_was_finished;
            self.read_processed = mt.read_processed;
            stat.in_size = self.in_processed;

            let mut continue_single = false;
            if result == SZ_OK {
                if mt.progress_res != SZ_OK {
                    result = mt.progress_res;
                    stat.progress_res = result;
                    stat.combined_res_type = SZ_ERROR_PROGRESS;
                } else {
                    continue_single = mt.need_continue;
                }
            }
            if !continue_single {
                result = self.finish_threaded(mt, result, stat);
                self.threaded = threaded;
                return result;
            }

            xz_trace!("----- decoding ST -----");
            self.free_thread_outputs(mt, mid_alloc);
            if mt.prepare_read(&alloc) {
                replay = Some(mt);
            }
        }

        *is_multithreaded = false;
        let progress = progress.map(|callback| callback as &mut dyn CompressProgress);
        let result = self.decode_single(input, output, progress, stat, replay, &alloc, mid_alloc);
        self.threaded = threaded;
        self.finish_single(result, stat)
    }

    #[cfg(not(feature = "single-thread"))]
    fn finish_threaded(
        &self,
        mt: &MtDecoder<ThreadDecoder>,
        result: SRes,
        stat: &mut StatInfo,
    ) -> SRes {
        stat.out_size = self.out_processed;
        let (decoder, code_res, status, truncated) = if let Some(index) = self.finished_decoder_index {
            let coder = mt.coders[index].as_ref().unwrap();
            (&coder.decoder, coder.code_res, coder.status, false)
        } else if self.main_decoder_was_called {
            (&self.decoder, self.code_res, self.status, self.parsing_truncated)
        } else {
            return SZ_ERROR_FAIL;
        };
        if self.main_error_code != SZ_OK {
            stat.decode_res = self.main_error_code;
        }
        stat.set_stat(decoder, self.finish_mode, mt.in_processed, code_res, status, truncated);
        if result == SZ_OK {
            stat.read_res = mt.read_res;
        }
        stat.finish(result, mt.read_res, self.write_res)
    }

    fn finish_single(&self, result: SRes, stat: &mut StatInfo) -> SRes {
        #[cfg(not(feature = "single-thread"))]
        if self.main_error_code != SZ_OK {
            stat.decode_res = self.main_error_code;
        }
        stat.set_stat(
            &self.decoder,
            self.finish_mode,
            self.in_processed,
            self.code_res,
            self.status,
            false,
        );
        stat.read_res = self.read_res;
        stat.finish(result, self.read_res, SZ_OK)
    }

    fn decode_single(
        &mut self,
        input: &mut dyn SeqInStream,
        output: &mut dyn SeqOutStream,
        mut progress: Option<&mut dyn CompressProgress>,
        stat: &mut StatInfo,
        #[cfg(not(feature = "single-thread"))] mut replay: Option<&mut MtDecoder<ThreadDecoder>>,
        alloc: &impl SzAllocator,
        mid_alloc: &impl SzAllocator,
    ) -> SRes {
        if self.out_buffer.as_ref().map(Vec::len) != Some(self.props.single_output_step) {
            mid_alloc.free(self.out_buffer.take());
            let Some(mut buffer) = mid_alloc.alloc(self.props.single_output_step) else {
                return SZ_ERROR_MEM;
            };
            buffer.resize(self.props.single_output_step, 0);
            self.out_buffer = Some(buffer);
        }
        if self.in_buffer.as_ref().map(Vec::len) != Some(self.props.single_input_size) {
            mid_alloc.free(self.in_buffer.take());
            let Some(mut buffer) = mid_alloc.alloc(self.props.single_input_size) else {
                return SZ_ERROR_MEM;
            };
            buffer.resize(self.props.single_input_size, 0);
            self.in_buffer = Some(buffer);
        }

        self.decoder.decode_to_stream_signature = false;
        self.decoder.set_out_buf_size(None);
        let mut in_previous = self.in_processed;
        let mut out_previous = self.out_processed;
        let mut out_pos = 0;
        #[cfg(not(feature = "single-thread"))]
        let mut replay_size = 0;
        #[cfg(not(feature = "single-thread"))]
        let mut replaying = replay.is_some();
        #[cfg(feature = "single-thread")]
        let replaying = false;
        let in_buffer = self.in_buffer.as_mut().unwrap();
        let out_buffer = self.out_buffer.as_mut().unwrap();

        loop {
            #[cfg(not(feature = "single-thread"))]
            let replay_data = if replaying {
                replay.as_deref_mut().unwrap().read_replay(replay_size, alloc)
            } else {
                None
            };
            #[cfg(feature = "single-thread")]
            let replay_data: Option<&[u8]> = None;
            let in_data = if let Some(data) = replay_data {
                #[cfg(not(feature = "single-thread"))]
                {
                    replay_size = data.len();
                }
                if data.is_empty() {
                    continue;
                }
                data
            } else {
                #[cfg(not(feature = "single-thread"))]
                {
                    replaying = false;
                }
                let mut size = 0;
                if !self.read_was_finished {
                    size = in_buffer.len();
                    self.read_res = input.read(in_buffer, &mut size);
                    self.read_processed = self.read_processed.wrapping_add(size as u64);
                    if size == 0 || self.read_res != SZ_OK {
                        self.read_was_finished = true;
                    }
                }
                &in_buffer[..size]
            };

            let mut in_pos = 0;
            loop {
                let mut out_size = out_buffer.len() - out_pos;
                let mut finish = FinishMode::Any;
                if let Some(limit) = self.out_size {
                    let remaining = limit.wrapping_sub(self.out_processed);
                    if out_size as u64 >= remaining {
                        out_size = remaining as usize;
                        if self.finish_mode {
                            finish = FinishMode::End;
                        }
                    }
                }

                let mut consumed = in_data.len() - in_pos;
                let mut produced = out_size;
                self.code_res = self.decoder.code(
                    &mut out_buffer[out_pos..out_pos + out_size],
                    &mut produced,
                    &in_data[in_pos..],
                    &mut consumed,
                    in_pos == in_data.len(),
                    finish,
                    &mut self.status,
                    alloc,
                );
                in_pos += consumed;
                out_pos += produced;
                self.in_processed = self.in_processed.wrapping_add(consumed as u64);
                self.out_processed = self.out_processed.wrapping_add(produced as u64);
                let finished = (consumed == 0 && produced == 0) || self.code_res != SZ_OK;
                if (finished || produced >= out_size) && out_pos != 0 {
                    if output.write(&out_buffer[..out_pos]) != out_pos {
                        stat.combined_res_type = SZ_ERROR_WRITE;
                        return SZ_ERROR_WRITE;
                    }
                    out_pos = 0;
                }

                if self.code_res == SZ_OK
                    && (self.in_processed.wrapping_sub(in_previous) >= 1 << 22
                        || self.out_processed.wrapping_sub(out_previous) >= 1 << 22)
                {
                    if let Some(callback) = progress.as_deref_mut() {
                        let result = callback.progress(self.in_processed, self.out_processed);
                        if result != SZ_OK {
                            stat.combined_res_type = SZ_ERROR_PROGRESS;
                            stat.progress_res = result;
                            return result;
                        }
                        in_previous = self.in_processed;
                        out_previous = self.out_processed;
                    }
                }

                if finished {
                    return SZ_OK;
                }
                if in_pos == in_data.len() && (replaying || !self.read_was_finished) {
                    break;
                }
            }
        }
    }
}

#[cfg(not(feature = "single-thread"))]
struct ThreadDecoder {
    out_buffer: Option<Vec<u8>>,
    out_buffer_size: usize,
    out_pre_size: usize,
    in_pre_size: usize,
    in_pre_header_size: usize,
    block_pack_size_for_index: usize,
    block_pack_total: usize,
    in_code_size: usize,
    out_code_size: usize,
    status: Status,
    code_res: SRes,
    skip_mode: bool,
    parse_state: ParseState,
    parsing_truncated: bool,
    at_block_header: bool,
    stream_flags: StreamFlags,
    num_streams: u64,
    num_total_blocks: u64,
    num_blocks: u64,
    decoder: Unpacker,
}

#[cfg(not(feature = "single-thread"))]
struct ThreadCallbacks<'a, 'out, A, M> {
    owner: Mutex<&'a mut StreamDecoder>,
    output: Mutex<&'a mut (dyn SeqOutStream + Send + 'out)>,
    ignore_errors: bool,
    alloc: &'a A,
    mid_alloc: &'a M,
}

#[cfg(not(feature = "single-thread"))]
impl<A: SzAllocator + Sync, M: SzAllocator + Sync> Callbacks<A> for ThreadCallbacks<'_, '_, A, M> {
    type Coder = ThreadDecoder;

    fn create_coder(&self) -> Self::Coder {
        ThreadDecoder::new()
    }

    fn parse(&self, coder: &mut Self::Coder, info: &mut ParseInfo<'_>, started_threads: u32) {
        let mut owner = self.owner.lock().unwrap();
        coder.parse(&mut owner, info, started_threads, self.alloc);
    }

    fn pre_code(&self, coder: &mut Self::Coder) -> SRes {
        let mut owner = self.owner.lock().unwrap();
        coder.pre_code(&mut owner, self.alloc, self.mid_alloc)
    }

    fn code(
        &self,
        coder: &mut Self::Coder,
        src: &[u8],
        src_finished: bool,
        in_code_pos: &mut u64,
        out_code_pos: &mut u64,
        stop: &mut bool,
    ) -> SRes {
        coder.code(src, src_finished, in_code_pos, out_code_pos, stop, self.ignore_errors, self.alloc)
    }

    fn write(
        &self,
        coder: &mut Self::Coder,
        context: &mut WriteContext<'_, '_, '_, A>,
        coder_index: usize,
        need_write: bool,
        src: Option<&[u8]>,
        need_continue: &mut bool,
        can_recode: &mut bool,
    ) -> SRes {
        let mut owner = self.owner.lock().unwrap();
        let mut output = self.output.lock().unwrap();
        coder.write(
            &mut owner,
            context,
            coder_index,
            need_write,
            src,
            &mut **output,
            need_continue,
            can_recode,
            self.alloc,
        )
    }
}

#[cfg(not(feature = "single-thread"))]
impl ThreadDecoder {
    fn new() -> Self {
        Self {
            out_buffer: None,
            out_buffer_size: 0,
            out_pre_size: 0,
            in_pre_size: 0,
            in_pre_header_size: 0,
            block_pack_size_for_index: 0,
            block_pack_total: 0,
            in_code_size: 0,
            out_code_size: 0,
            status: Status::NotSpecified,
            code_res: SZ_OK,
            skip_mode: false,
            parse_state: ParseState::Continue,
            parsing_truncated: false,
            at_block_header: false,
            stream_flags: 0,
            num_streams: 0,
            num_total_blocks: 0,
            num_blocks: 0,
            decoder: Unpacker::new(),
        }
    }

    fn parse(
        &mut self,
        owner: &mut StreamDecoder,
        info: &mut ParseInfo<'_>,
        num_started_threads: u32,
        alloc: &impl SzAllocator,
    ) {
        let mut src_size = info.src_size;
        info.src_size = 0;
        info.out_pos = 0;
        info.state = ParseState::Continue;
        info.can_create_new_thread = true;
        if info.start_call {
            self.out_pre_size = 0;
            self.in_pre_size = 0;
            self.in_pre_header_size = 0;
            self.parse_state = ParseState::Continue;
            self.parsing_truncated = false;
            self.skip_mode = false;
            self.code_res = SZ_OK;
            self.status = Status::NotSpecified;
            self.in_code_size = 0;
            self.out_code_size = 0;
            self.num_streams = owner.num_streams;
            self.num_total_blocks = owner.num_total_blocks;
            self.num_blocks = owner.num_blocks;
            self.decoder.init();

            self.at_block_header = owner.at_block_header_parse;
            if self.at_block_header {
                self.decoder.stream_flags = owner.stream_flags;
                self.decoder.prepare_to_random_block_decoding();
            } else {
                owner.at_block_header_parse = true;
            }
            self.decoder.num_started_streams = owner.num_streams;
            self.decoder.num_total_blocks = owner.num_total_blocks;
            self.decoder.num_blocks = owner.num_blocks;
        }

        if !self.skip_mode {
            self.decoder.parse_mode = true;
            self.decoder.header_parsed_ok = false;
            let mut consumed = src_size;
            let mut dest_size = usize::MAX;
            xz_trace!("Parse", consumed);
            self.code_res = self.decoder.code(
                &mut [],
                &mut dest_size,
                info.src,
                &mut consumed,
                info.src_finished,
                FinishMode::End,
                &mut self.status,
                alloc,
            );
            info.src_size += consumed;
            src_size -= consumed;
            self.in_pre_header_size += consumed;
            self.in_pre_size = self.in_pre_header_size;
            if self.code_res != SZ_OK {
                info.state = ParseState::End;
                self.parse_state = info.state;
                return;
            }

            if !self.decoder.header_parsed_ok {
                if info.src_finished {
                    info.state = ParseState::End;
                    self.parse_state = info.state;
                }
                return;
            }
            let block = &self.decoder.block;
            if !block.has_pack_size()
                || !block.has_unpack_size()
                || (num_started_threads != 0
                    && block.unpack_size
                        > (owner.props.max_memory_use / 2 / num_started_threads as usize) as u64)
            {
                info.state = ParseState::Overflow;
                return;
            }

            let check_size = check_size(self.decoder.stream_flags) as u64;
            let pack_aligned = block.pack_size.wrapping_add(block.pack_size.wrapping_neg() & 3);
            self.block_pack_size_for_index = (self.decoder.block_header_size as u64)
                .wrapping_add(block.pack_size)
                .wrapping_add(check_size) as usize;
            self.block_pack_total = (self.in_pre_size as u64)
                .wrapping_add(pack_aligned)
                .wrapping_add(check_size) as usize;
            self.out_pre_size = block.unpack_size as usize;
            self.stream_flags = self.decoder.stream_flags;
            owner.stream_flags = self.stream_flags;
            self.skip_mode = true;
        }

        let remaining = self.block_pack_total.wrapping_sub(self.in_pre_size);
        let count = src_size.min(remaining);
        info.src_size += count;
        self.in_pre_size += count;
        src_size -= count;
        if self.in_pre_size == self.block_pack_total {
            if src_size == 0 {
                if !info.src_finished {
                    return;
                }
                info.state = ParseState::End;
            } else if info.src[info.src_size] == 0 {
                info.state = ParseState::End;
            } else {
                info.state = ParseState::New;
                let block_size = owner.unpack_block_max_size.max(self.out_pre_size);
                let required = (block_size as u64)
                    .wrapping_mul(u64::from(num_started_threads) + 1)
                    .wrapping_mul(2);
                if (owner.props.max_memory_use as u64) < required {
                    info.can_create_new_thread = false;
                }
                if let Some(limit) = owner.out_size {
                    let remaining = limit.wrapping_sub(owner.out_processed_parse);
                    if remaining < self.out_pre_size as u64 {
                        self.parsing_truncated = true;
                        info.state = ParseState::End;
                    }
                    owner.out_processed_parse =
                        owner.out_processed_parse.wrapping_add(self.out_pre_size as u64);
                }
            }
        } else if info.src_finished {
            info.state = ParseState::End;
        } else {
            return;
        }

        self.parse_state = info.state;
        info.out_pos = self.out_pre_size as u64;
        owner.num_streams = self.decoder.num_started_streams;
        owner.num_total_blocks = self.decoder.num_total_blocks;
        owner.num_blocks = self.decoder.num_blocks.wrapping_add(1);
    }

    fn pre_code(
        &mut self,
        owner: &mut StreamDecoder,
        alloc: &impl SzAllocator,
        mid_alloc: &impl SzAllocator,
    ) -> SRes {
        if !self.decoder.header_parsed_ok {
            return SZ_OK;
        }
        if self.out_buffer.is_none() || self.out_buffer_size < self.out_pre_size {
            if self.out_buffer.is_some() {
                mid_alloc.free(self.out_buffer.take());
                self.out_buffer_size = 0;
            }
            let size = self.out_pre_size.max(1);
            let Some(mut buffer) = mid_alloc.alloc(size) else {
                return SZ_ERROR_MEM;
            };
            buffer.resize(size, 0);
            self.out_buffer = Some(buffer);
            self.out_buffer_size = self.out_pre_size;
            owner.unpack_block_max_size = owner.unpack_block_max_size.max(self.out_buffer_size);
        }

        self.decoder.set_out_buf_size(Some(self.out_buffer_size));
        self.code_res = self.decoder.decoder.configure(
            &self.decoder.block,
            Some(self.out_buffer_size),
            alloc,
        );
        if owner.props.ignore_errors && self.code_res != SZ_ERROR_MEM {
            SZ_OK
        } else {
            self.code_res
        }
    }

    fn code(
        &mut self,
        mut src: &[u8],
        src_finished: bool,
        in_code_pos: &mut u64,
        out_code_pos: &mut u64,
        stop: &mut bool,
        ignore_errors: bool,
        alloc: &impl SzAllocator,
    ) -> SRes {
        *in_code_pos = self.in_code_size as u64;
        *out_code_pos = self.out_code_size as u64;
        *stop = true;
        if src.len() > self.in_pre_size.wrapping_sub(self.in_code_size) {
            return SZ_ERROR_FAIL;
        }
        if self.in_code_size < self.in_pre_header_size {
            let step = (self.in_pre_header_size - self.in_code_size).min(src.len());
            src = &src[step..];
            self.in_code_size += step;
            *in_code_pos = self.in_code_size as u64;
            if self.in_code_size < self.in_pre_header_size {
                *stop = false;
                return SZ_OK;
            }
        }
        if !self.decoder.header_parsed_ok {
            return SZ_OK;
        }
        let Some(output) = self.out_buffer.as_mut() else {
            return SZ_OK;
        };

        if self.code_res == SZ_OK {
            let mut consumed = src.len();
            let mut out_size = self.out_pre_size.wrapping_sub(self.decoder.out_data_written);
            self.code_res = self.decoder.code_direct(
                &mut output[..self.out_buffer_size],
                &mut out_size,
                src,
                &mut consumed,
                src_finished,
                FinishMode::End,
                &mut self.status,
                alloc,
            );
            self.in_code_size += consumed;
            self.out_code_size = self.decoder.out_data_written;
            *in_code_pos = self.in_code_size as u64;
            *out_code_pos = self.out_code_size as u64;
            if self.code_res == SZ_OK {
                if consumed == src.len() {
                    *stop = false;
                }
                return SZ_OK;
            }
        }
        if ignore_errors && self.code_res != SZ_ERROR_MEM {
            *in_code_pos = self.in_pre_size as u64;
            *out_code_pos = self.out_pre_size as u64;
            return SZ_OK;
        }
        self.code_res
    }

    fn write<A: SzAllocator>(
        &mut self,
        owner: &mut StreamDecoder,
        mt: &mut WriteContext<'_, '_, '_, A>,
        coder_index: usize,
        need_write: bool,
        src: Option<&[u8]>,
        output: &mut dyn SeqOutStream,
        need_continue: &mut bool,
        can_recode: &mut bool,
        alloc: &impl SzAllocator,
    ) -> SRes {
        const WRITE_STEP: usize = 1 << 24;

        *need_continue = false;
        *can_recode = true;
        if !need_write {
            return SZ_OK;
        }
        if !self.decoder.header_parsed_ok || self.out_buffer.is_none() {
            if owner.finished_decoder_index.is_none() {
                owner.finished_decoder_index = Some(coder_index);
            }
            return SZ_OK;
        }
        if owner.finished_decoder_index.is_some() {
            return SZ_OK;
        }
        mt.in_processed = mt.in_processed.wrapping_add(self.in_code_size as u64);
        *can_recode = false;
        let mut size = self.out_code_size;
        let data = self.out_buffer.as_mut().unwrap();
        if !owner.at_block_header_write {
            owner.decoder.prepare_to_random_block_decoding();
            owner.decoder.decode_only_one_block = 0;
            owner.decoder.num_started_streams = self.decoder.num_started_streams;
            owner.decoder.stream_flags = self.stream_flags;
            owner.at_block_header_write = true;
        }
        owner.decoder.num_total_blocks = self.decoder.num_total_blocks;
        owner.decoder.update_index(self.block_pack_size_for_index as u64, self.out_pre_size as u64);
        if self.out_pre_size != size {
            if owner.props.ignore_errors {
                data[size..self.out_pre_size].fill(0);
                size = self.out_pre_size;
            }
            if owner.main_error_code == SZ_OK {
                owner.main_error_code = if self.status == Status::NeedsMoreInput {
                    SZ_ERROR_INPUT_EOF
                } else {
                    SZ_ERROR_DATA
                };
            }
        }
        if owner.write_res != SZ_OK {
            return owner.write_res;
        }

        if let Some(limit) = owner.out_size {
            let remaining = limit.wrapping_sub(owner.out_processed);
            if size as u64 > remaining {
                size = remaining as usize;
            }
        }
        let mut result = SZ_OK;
        let mut pos = 0;
        loop {
            let count = size.min(WRITE_STEP);
            let written = output.write(&data[pos..pos + count]);
            owner.out_processed = owner.out_processed.wrapping_add(written as u64);
            if written != count {
                owner.write_res = SZ_ERROR_WRITE;
                result = owner.write_res;
                break;
            }
            pos += count;
            size -= count;
            if size == 0 {
                break;
            }
            result = mt.progress_add(0, 0);
            if result != SZ_OK {
                break;
            }
        }

        if self.code_res != SZ_OK && !owner.props.ignore_errors {
            owner.finished_decoder_index = Some(coder_index);
            return result;
        }
        if result != SZ_OK {
            return result;
        }
        if self.in_pre_size != self.in_code_size || self.block_pack_total != self.in_code_size {
            owner.finished_decoder_index = Some(coder_index);
            return SZ_OK;
        }
        if self.parse_state != ParseState::End {
            *need_continue = true;
            return SZ_OK;
        }

        xz_trace!("Write MTDEC_PARSE_END", mt.in_processed);
        mt.set_progress_in_size(mt.in_processed);
        let dec = &mut owner.decoder;
        let mut read = mt.read_state();
        let read = &mut *read;
        xz_trace!("PostSingle", src.map_or(read.cross_end - read.cross_start, <[u8]>::len));
        dec.decode_to_stream_signature = true;
        owner.main_decoder_was_called = true;
        if self.parsing_truncated {
            owner.parsing_truncated = true;
            return SZ_OK;
        }

        let available = match src {
            Some(data) => data,
            None => &read.cross_buffer[read.cross_start..read.cross_end],
        };
        let mut consumed = available.len();
        let mut produced = 0;
        owner.code_res = dec.code(
            &mut [],
            &mut produced,
            available,
            &mut consumed,
            read.read_was_finished,
            FinishMode::End,
            &mut owner.status,
            alloc,
        );
        let remaining = available.len() - consumed;
        if src.is_none() {
            read.cross_start += consumed;
        }
        mt.in_processed = mt.in_processed.wrapping_add(consumed as u64);
        mt.set_progress_in_size(mt.in_processed);
        if owner.code_res != SZ_OK {
            return SZ_OK;
        }
        if dec.state == XzState::StreamHeader {
            *need_continue = true;
            owner.at_block_header_parse = false;
            owner.at_block_header_write = false;
            if let Some(data) = src {
                if !mt.ensure_cross_buffer(read) {
                    return SZ_ERROR_MEM;
                }
                read.cross_buffer[..remaining].copy_from_slice(&data[consumed..]);
                read.cross_start = 0;
                read.cross_end = remaining;
            }
            xz_trace!("XZ_STATE_STREAM_HEADER crossEnd = ", read.cross_end);
            return SZ_OK;
        }
        if owner.status != Status::NeedsMoreInput || remaining != 0 {
            return SZ_ERROR_FAIL;
        }
        if read.read_was_finished {
            return SZ_OK;
        }

        let mut previous = mt.in_processed;
        if !mt.ensure_cross_buffer(read) {
            return SZ_ERROR_MEM;
        }
        let mut in_pos = 0;
        let mut in_limit = 0;
        loop {
            if in_pos == in_limit && !read.read_was_finished {
                in_pos = 0;
                in_limit = read.in_buffer_size;
                read.read_res = read.input.read(&mut read.cross_buffer[..in_limit], &mut in_limit);
                read.read_processed = read.read_processed.wrapping_add(in_limit as u64);
                if in_limit == 0 || read.read_res != SZ_OK {
                    read.read_was_finished = true;
                }
            }
            let mut consumed = in_limit - in_pos;
            let mut produced = 0;
            owner.code_res = dec.code(
                &mut [],
                &mut produced,
                &read.cross_buffer[in_pos..in_limit],
                &mut consumed,
                in_pos == in_limit,
                FinishMode::End,
                &mut owner.status,
                alloc,
            );
            in_pos += consumed;
            mt.in_processed = mt.in_processed.wrapping_add(consumed as u64);
            mt.set_progress_in_size(mt.in_processed);
            if owner.code_res != SZ_OK {
                return SZ_OK;
            }
            if dec.state == XzState::StreamHeader {
                *need_continue = true;
                read.cross_start = in_pos;
                read.cross_end = in_limit;
                owner.at_block_header_parse = false;
                owner.at_block_header_write = false;
                return SZ_OK;
            }
            if owner.status != Status::NeedsMoreInput {
                return SZ_ERROR_FAIL;
            }
            if mt.has_progress() && mt.in_processed.wrapping_sub(previous) >= 1 << 22 {
                let result = mt.progress_single();
                if result != SZ_OK {
                    return result;
                }
                previous = mt.in_processed;
            }
            if read.read_was_finished {
                return SZ_OK;
            }
        }
    }
}
