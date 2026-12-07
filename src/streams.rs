// 7-Zip stream functions, by Igor Pavlov. Public domain.

use crate::sz_types::{SRes, SZ_ERROR_INPUT_EOF, SZ_OK};

pub trait SeqInStream {
    /// Size gives the maximum requested count on entry and the number of
    /// bytes read on return, including when the return status is an error.
    fn read(&mut self, buffer: &mut [u8], size: &mut usize) -> SRes;
}

pub trait SeqOutStream {
    fn write(&mut self, buffer: &[u8]) -> usize;
}

#[repr(u32)]
#[derive(Clone, Copy)]
pub enum SeekOrigin {
    Set = 0,
    Current = 1,
    End = 2,
}

pub trait SeekInStream: SeqInStream {
    fn seek(&mut self, pos: &mut i64, origin: SeekOrigin) -> SRes;
}

pub trait LookInStream: SeekInStream {
    /// Returns a view of at most the requested number of bytes.
    fn look(&mut self, size: usize) -> (SRes, &[u8]);

    /// Advances by at most the number of bytes returned by the previous look.
    fn skip(&mut self, offset: usize) -> SRes;
}

pub trait CompressProgress {
    /// A size of u64::MAX indicates an unknown value.
    fn progress(&mut self, in_size: u64, out_size: u64) -> SRes;
}

pub fn seq_read_max(
    stream: &mut (impl SeqInStream + ?Sized),
    buffer: &mut [u8],
    processed: &mut usize,
) -> SRes {
    let limit = *processed;
    *processed = 0;
    let buffer = &mut buffer[..limit];
    while *processed != limit {
        let mut count = limit - *processed;
        let result = stream.read(&mut buffer[*processed..], &mut count);
        *processed += count;
        if result != SZ_OK {
            return result;
        }
        if count == 0 {
            break;
        }
    }
    SZ_OK
}

pub fn seq_read_byte(stream: &mut (impl SeqInStream + ?Sized), byte: &mut u8) -> SRes {
    let mut size = 1;
    let result = stream.read(std::slice::from_mut(byte), &mut size);
    if result != SZ_OK {
        return result;
    }
    if size == 1 {
        SZ_OK
    } else {
        SZ_ERROR_INPUT_EOF
    }
}

pub fn look_seek_to(stream: &mut (impl LookInStream + ?Sized), offset: u64) -> SRes {
    let mut pos = offset as i64;
    stream.seek(&mut pos, SeekOrigin::Set)
}

pub fn look_read(
    stream: &mut (impl LookInStream + ?Sized),
    buffer: &mut [u8],
    size: &mut usize,
) -> SRes {
    if *size == 0 {
        return SZ_OK;
    }
    let (result, data) = stream.look(*size);
    *size = data.len();
    if result != SZ_OK {
        return result;
    }
    buffer[..*size].copy_from_slice(data);
    stream.skip(*size)
}

pub fn look_read_exact_or(
    stream: &mut (impl LookInStream + ?Sized),
    mut buffer: &mut [u8],
    eof_error: SRes,
) -> SRes {
    while !buffer.is_empty() {
        let mut processed = buffer.len();
        let result = stream.read(buffer, &mut processed);
        if result != SZ_OK {
            return result;
        }
        if processed == 0 {
            return eof_error;
        }
        buffer = &mut buffer[processed..];
    }
    SZ_OK
}

pub fn look_read_exact(stream: &mut (impl LookInStream + ?Sized), buffer: &mut [u8]) -> SRes {
    look_read_exact_or(stream, buffer, SZ_ERROR_INPUT_EOF)
}

pub struct LookToRead2<'a> {
    stream: &'a mut dyn SeekInStream,
    buffer: &'a mut [u8],
    pos: usize,
    size: usize,
    lookahead: bool,
}

impl<'a> LookToRead2<'a> {
    pub fn new(stream: &'a mut dyn SeekInStream, buffer: &'a mut [u8], lookahead: bool) -> Self {
        Self {
            stream,
            buffer,
            pos: 0,
            size: 0,
            lookahead,
        }
    }

    pub fn init(&mut self) {
        self.pos = 0;
        self.size = 0;
    }
}

impl LookInStream for LookToRead2<'_> {
    fn look(&mut self, size: usize) -> (SRes, &[u8]) {
        let mut result = SZ_OK;
        let mut available = self.size - self.pos;
        if available == 0 && size != 0 {
            self.init();
            available = if self.lookahead {
                self.buffer.len()
            } else {
                size.min(self.buffer.len())
            };
            result = self.stream.read(&mut self.buffer[..available], &mut available);
            self.size = available;
        }
        (result, &self.buffer[self.pos..self.pos + size.min(available)])
    }

    fn skip(&mut self, offset: usize) -> SRes {
        self.pos += offset;
        SZ_OK
    }
}

impl SeqInStream for LookToRead2<'_> {
    fn read(&mut self, buffer: &mut [u8], size: &mut usize) -> SRes {
        let available = self.size - self.pos;
        if available == 0 {
            return self.stream.read(buffer, size);
        }
        let count = available.min(*size);
        buffer[..count].copy_from_slice(&self.buffer[self.pos..self.pos + count]);
        self.pos += count;
        *size = count;
        SZ_OK
    }
}

impl SeekInStream for LookToRead2<'_> {
    fn seek(&mut self, pos: &mut i64, origin: SeekOrigin) -> SRes {
        self.init();
        self.stream.seek(pos, origin)
    }
}

pub struct SecToLook<'a>(pub &'a mut dyn LookInStream);

impl SeqInStream for SecToLook<'_> {
    fn read(&mut self, buffer: &mut [u8], size: &mut usize) -> SRes {
        look_read(self.0, buffer, size)
    }
}

pub struct SecToRead<'a>(pub &'a mut dyn LookInStream);

impl SeqInStream for SecToRead<'_> {
    fn read(&mut self, buffer: &mut [u8], size: &mut usize) -> SRes {
        self.0.read(buffer, size)
    }
}
