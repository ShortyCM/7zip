// XZ input, by Igor Pavlov. Public domain.

use crate::{
    crc32::calculate,
    streams::{
        look_read_exact, look_read_exact_or, look_seek_to, seq_read_byte, seq_read_max,
        CompressProgress, LookInStream, SecToRead, SeekOrigin, SeqInStream,
    },
    sz_alloc::SzAllocator,
    sz_types::{
        SRes, SZ_ERROR_ARCHIVE, SZ_ERROR_INPUT_EOF, SZ_ERROR_MEM, SZ_ERROR_NO_ARCHIVE,
        SZ_ERROR_PROGRESS, SZ_ERROR_UNSUPPORTED, SZ_OK,
    },
    xz::{
        flags_supported, Block, BlockSizes, Stream, StreamFlags, BLOCK_HEADER_SIZE_MAX,
        FOOTER_SIGNATURE, SIGNATURE, SIZE_OVERFLOW, STREAM_FOOTER_SIZE, STREAM_HEADER_SIZE,
    },
    xz_dec::{parse_block_header, parse_stream_header, read_var_int},
};

const TEMP_BUF_SIZE: usize = 1 << 10;
const BACKWARD_PADDING_LIMIT: u64 = 1 << 16;
const ALLOC_LIMIT: u64 = (isize::MAX as u64) + 1;

pub fn read_header(flags: &mut StreamFlags, stream: &mut (impl SeqInStream + ?Sized)) -> SRes {
    let mut header = [0u8; STREAM_HEADER_SIZE];
    let mut processed = STREAM_HEADER_SIZE;
    let result = seq_read_max(stream, &mut header, &mut processed);
    if result != SZ_OK {
        return result;
    }
    if processed != STREAM_HEADER_SIZE || !header.starts_with(&SIGNATURE) {
        return SZ_ERROR_NO_ARCHIVE;
    }
    parse_stream_header(flags, &header)
}

pub fn read_block_header(
    block: &mut Block,
    stream: &mut (impl SeqInStream + ?Sized),
    is_index: &mut bool,
    header_size: &mut u32,
) -> SRes {
    let mut header = [0u8; BLOCK_HEADER_SIZE_MAX];
    *header_size = 0;
    let result = seq_read_byte(stream, &mut header[0]);
    if result != SZ_OK {
        return result;
    }
    if header[0] == 0 {
        *header_size = 1;
        *is_index = true;
        return SZ_OK;
    }

    *is_index = false;
    let size = (usize::from(header[0]) << 2) + 4;
    *header_size = size as u32;
    let mut processed = size - 1;
    let result = seq_read_max(stream, &mut header[1..size], &mut processed);
    if result != SZ_OK {
        return result;
    }
    if processed != size - 1 {
        return SZ_ERROR_INPUT_EOF;
    }
    parse_block_header(block, &header[..size])
}

impl Stream {
    pub fn unpack_size(&self) -> u64 {
        self.blocks
            .iter()
            .try_fold(0u64, |size, block| size.checked_add(block.unpack_size))
            .unwrap_or(SIZE_OVERFLOW)
    }

    pub fn pack_size(&self) -> u64 {
        self.blocks
            .iter()
            .try_fold(0u64, |size, block| {
                size.checked_add(block.total_size.wrapping_add(3) & !3)
            })
            .unwrap_or(SIZE_OVERFLOW)
    }
}

fn take_var_int(input: &mut &[u8], value: &mut u64) -> bool {
    let bytes = *input;
    let size = read_var_int(bytes, value);
    if size == 0 {
        return false;
    }
    *input = &bytes[size..];
    true
}

// The stream is empty on entry. Block contents are unspecified after an error.
fn parse_index(stream: &mut Stream, data: &[u8], alloc: &impl SzAllocator) -> SRes {
    if data.len() < 5 || data[0] != 0 {
        return SZ_ERROR_ARCHIVE;
    }
    let (records, crc) = data.split_at(data.len() - 4);
    if calculate(records) != u32::from_le_bytes(crc.try_into().unwrap()) {
        return SZ_ERROR_ARCHIVE;
    }

    let mut input = &records[1..];
    let mut num_blocks = 0u64;
    if !take_var_int(&mut input, &mut num_blocks) || num_blocks * 2 > input.len() as u64 {
        return SZ_ERROR_ARCHIVE;
    }
    if num_blocks >= ALLOC_LIMIT / std::mem::size_of::<BlockSizes>() as u64 {
        return SZ_ERROR_MEM;
    }
    let num_blocks = num_blocks as usize;
    if num_blocks != 0 {
        let Some(mut blocks) = alloc.alloc::<BlockSizes>(num_blocks) else {
            return SZ_ERROR_MEM;
        };
        blocks.resize(num_blocks, BlockSizes { unpack_size: 0, total_size: 0 });
        stream.blocks = blocks;
        for block in &mut stream.blocks {
            if !take_var_int(&mut input, &mut block.total_size)
                || !take_var_int(&mut input, &mut block.unpack_size)
                || block.total_size == 0
            {
                return SZ_ERROR_ARCHIVE;
            }
        }
    }
    if input.len() >= 4 || input.iter().rev().any(|&byte| byte != 0) {
        return SZ_ERROR_ARCHIVE;
    }
    SZ_OK
}

fn seek_read_for_archive(stream: &mut dyn LookInStream, offset: u64, buffer: &mut [u8]) -> SRes {
    let result = look_seek_to(stream, offset);
    if result != SZ_OK {
        return result;
    }
    look_read_exact(stream, buffer)
}

fn read_backward(
    record: &mut Stream,
    stream: &mut dyn LookInStream,
    start_offset: &mut i64,
    alloc: &impl SzAllocator,
) -> SRes {
    let end = *start_offset as u64;
    let mut pos = end;
    let mut buffer = [0u8; TEMP_BUF_SIZE];
    let footer_size = STREAM_FOOTER_SIZE as u64;
    if pos & 3 != 0 || pos < footer_size {
        return SZ_ERROR_NO_ARCHIVE;
    }

    pos -= footer_size;
    let result = seek_read_for_archive(stream, pos, &mut buffer[..STREAM_FOOTER_SIZE]);
    if result != SZ_OK {
        return result;
    }
    if !buffer[..STREAM_FOOTER_SIZE].ends_with(&FOOTER_SIGNATURE) {
        pos += footer_size;
        loop {
            let read_size = pos.min(TEMP_BUF_SIZE as u64) as usize;
            pos -= read_size as u64;
            let result = seek_read_for_archive(stream, pos, &mut buffer[..read_size]);
            if result != SZ_OK {
                return result;
            }
            let words = buffer[..read_size].as_chunks::<4>().0;
            let nonzero = words.iter().rposition(|word| *word != [0; 4]);
            if let Some(index) = nonzero {
                pos += ((index + 1) * 4) as u64;
            }
            if end - pos > BACKWARD_PADDING_LIMIT || pos == 0 {
                return SZ_ERROR_NO_ARCHIVE;
            }
            if nonzero.is_some() {
                break;
            }
        }
        if pos < footer_size {
            return SZ_ERROR_NO_ARCHIVE;
        }
        pos -= footer_size;
        let result = seek_read_for_archive(stream, pos, &mut buffer[..STREAM_FOOTER_SIZE]);
        if result != SZ_OK {
            return result;
        }
        if !buffer[..STREAM_FOOTER_SIZE].ends_with(&FOOTER_SIGNATURE) {
            return SZ_ERROR_NO_ARCHIVE;
        }
    }

    record.flags = u16::from_be_bytes(buffer[8..10].try_into().unwrap());
    if !flags_supported(record.flags) {
        return SZ_ERROR_UNSUPPORTED;
    }
    if u32::from_le_bytes(buffer[..4].try_into().unwrap()) != calculate(&buffer[4..10]) {
        return SZ_ERROR_ARCHIVE;
    }

    let index_size = (u64::from(u32::from_le_bytes(buffer[4..8].try_into().unwrap())) + 1) << 2;
    if pos < index_size {
        return SZ_ERROR_ARCHIVE;
    }
    pos -= index_size;
    if index_size >= ALLOC_LIMIT {
        return SZ_ERROR_MEM;
    }
    let result = look_seek_to(stream, pos);
    if result != SZ_OK {
        return result;
    }

    let index_size = index_size as usize;
    let Some(mut index) = alloc.alloc::<u8>(index_size) else {
        return SZ_ERROR_MEM;
    };
    index.resize(index_size, 0);
    let mut result = look_read_exact_or(stream, &mut index, SZ_ERROR_UNSUPPORTED);
    if result == SZ_OK {
        result = parse_index(record, &index, alloc);
    }
    alloc.free(Some(index));
    if result != SZ_OK {
        return result;
    }

    let pack_size = record.pack_size();
    if pack_size >= (1u64 << 63) {
        return SZ_ERROR_ARCHIVE;
    }
    let total = pack_size + STREAM_HEADER_SIZE as u64;
    if pos < total {
        return SZ_ERROR_ARCHIVE;
    }
    pos -= total;
    let result = look_seek_to(stream, pos);
    if result != SZ_OK {
        return result;
    }
    *start_offset = pos as i64;

    let mut header_flags = 0;
    let result = read_header(&mut header_flags, &mut SecToRead(stream));
    if result != SZ_OK {
        return result;
    }
    if record.flags != header_flags {
        return SZ_ERROR_ARCHIVE;
    }
    SZ_OK
}

pub struct Streams {
    pub streams: Vec<Stream>,
    num_allocated: usize,
}

impl Streams {
    pub const fn new() -> Self {
        Self { streams: Vec::new(), num_allocated: 0 }
    }

    pub fn free(&mut self, alloc: &impl SzAllocator) {
        for stream in &mut self.streams {
            stream.free(alloc);
        }
        let old = std::mem::take(&mut self.streams);
        alloc.free((self.num_allocated != 0).then_some(old));
        self.num_allocated = 0;
    }

    pub fn num_blocks(&self) -> u64 {
        self.streams.iter().fold(0u64, |count, stream| {
            count.wrapping_add(stream.blocks.len() as u64)
        })
    }

    pub fn unpack_size(&self) -> u64 {
        self.streams
            .iter()
            .try_fold(0u64, |size, stream| size.checked_add(stream.unpack_size()))
            .unwrap_or(SIZE_OVERFLOW)
    }

    pub fn read_backward(
        &mut self,
        stream: &mut dyn LookInStream,
        start_offset: &mut i64,
        mut progress: Option<&mut dyn CompressProgress>,
        alloc: &impl SzAllocator,
    ) -> SRes {
        let mut end = 0;
        let result = stream.seek(&mut end, SeekOrigin::End);
        if result != SZ_OK {
            return result;
        }
        *start_offset = end;
        loop {
            let mut record = Stream::new();
            let result = read_backward(&mut record, stream, start_offset, alloc);
            record.start_offset = *start_offset as u64;
            if result != SZ_OK {
                record.free(alloc);
                return result;
            }

            let num = self.streams.len();
            if num == self.num_allocated {
                let Some(new_num) = num.checked_add(num / 4 + 1) else {
                    record.free(alloc);
                    return SZ_ERROR_MEM;
                };
                let Some(new_streams) = alloc.alloc::<Stream>(new_num) else {
                    record.free(alloc);
                    return SZ_ERROR_MEM;
                };
                let mut old = std::mem::replace(&mut self.streams, new_streams);
                self.streams.append(&mut old);
                alloc.free((self.num_allocated != 0).then_some(old));
                self.num_allocated = new_num;
            }
            self.streams.push(record);
            if *start_offset == 0 {
                return SZ_OK;
            }
            if let Some(progress) = progress.as_deref_mut() {
                if progress.progress(end.wrapping_sub(*start_offset) as u64, u64::MAX) != SZ_OK {
                    return SZ_ERROR_PROGRESS;
                }
            }
        }
    }
}
