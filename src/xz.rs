// XZ stream helpers, by Igor Pavlov. Public domain.

use crate::{crc32, sha256::Sha256, sz_alloc::SzAllocator, xz_crc64};

pub const SIGNATURE: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
pub const FOOTER_SIGNATURE: [u8; 2] = *b"YZ";
pub const STREAM_FLAGS_SIZE: usize = 2;
pub const STREAM_CRC_SIZE: usize = 4;
pub const STREAM_HEADER_SIZE: usize = SIGNATURE.len() + STREAM_FLAGS_SIZE + STREAM_CRC_SIZE;
pub const STREAM_FOOTER_SIZE: usize =
    FOOTER_SIGNATURE.len() + STREAM_FLAGS_SIZE + STREAM_CRC_SIZE + 4;

pub type StreamFlags = u16;

pub const CHECK_MASK: StreamFlags = 0xf;
pub const CHECK_NO: u32 = 0;
pub const CHECK_CRC32: u32 = 1;
pub const CHECK_CRC64: u32 = 4;
pub const CHECK_SHA256: u32 = 10;

pub const fn flags_supported(flags: StreamFlags) -> bool {
    flags <= CHECK_MASK
}

pub const fn check_type(flags: StreamFlags) -> u32 {
    (flags & CHECK_MASK) as u32
}

pub const fn check_size(flags: StreamFlags) -> usize {
    let check = check_type(flags);
    if check == CHECK_NO {
        0
    } else {
        4 << ((check - 1) / 3)
    }
}

/// Writes a variable-length integer and returns the number of bytes written.
pub fn write_var_int(buf: &mut [u8], mut value: u64) -> usize {
    let mut i = 0;
    loop {
        buf[i] = (value as u8 & 0x7f) | 0x80;
        i += 1;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    buf[i - 1] &= 0x7f;
    i
}

pub const BLOCK_HEADER_SIZE_MAX: usize = 1024;
pub const NUM_FILTERS_MAX: usize = 4;
pub const FILTER_PROPS_SIZE_MAX: usize = 20;
pub const SIZE_OVERFLOW: u64 = u64::MAX;

const BF_NUM_FILTERS_MASK: u8 = 3;
const BF_PACK_SIZE: u8 = 1 << 6;
const BF_UNPACK_SIZE: u8 = 1 << 7;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Filter {
    pub id: u64,
    pub props_size: u32,
    pub props: [u8; FILTER_PROPS_SIZE_MAX],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Block {
    pub pack_size: u64,
    pub unpack_size: u64,
    pub flags: u8,
    pub filters: [Filter; NUM_FILTERS_MAX],
}

impl Block {
    pub const fn num_filters(&self) -> usize {
        (self.flags & BF_NUM_FILTERS_MASK) as usize + 1
    }

    pub const fn has_pack_size(&self) -> bool {
        self.flags & BF_PACK_SIZE != 0
    }

    pub const fn has_unpack_size(&self) -> bool {
        self.flags & BF_UNPACK_SIZE != 0
    }

    pub const fn has_unsupported_flags(&self) -> bool {
        self.flags & !(BF_NUM_FILTERS_MASK | BF_PACK_SIZE | BF_UNPACK_SIZE) != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlockSizes {
    pub unpack_size: u64,
    pub total_size: u64,
}

pub struct Stream {
    pub flags: StreamFlags,
    pub blocks: Vec<BlockSizes>,
    pub start_offset: u64,
}

impl Stream {
    pub const fn new() -> Self {
        Self {
            flags: 0,
            blocks: Vec::new(),
            start_offset: 0,
        }
    }

    pub fn free(&mut self, alloc: &impl SzAllocator) {
        let blocks = std::mem::take(&mut self.blocks);
        let allocated = blocks.capacity() != 0;
        alloc.free(allocated.then_some(blocks));
    }
}

pub struct Check {
    mode: u32,
    crc: u32,
    crc64: u64,
    sha: Sha256,
}

impl Check {
    pub const fn new() -> Self {
        Self {
            mode: CHECK_NO,
            crc: 0,
            crc64: 0,
            sha: Sha256::new(),
        }
    }

    pub fn init(&mut self, mode: u32) {
        self.mode = mode;
        match mode {
            CHECK_CRC32 => self.crc = crc32::INIT,
            CHECK_CRC64 => self.crc64 = xz_crc64::INIT,
            CHECK_SHA256 => self.sha.init_state(),
            _ => {}
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self.mode {
            CHECK_CRC32 => self.crc = crc32::crc32(self.crc, data),
            CHECK_CRC64 => self.crc64 = xz_crc64::crc64(self.crc64, data),
            CHECK_SHA256 => self.sha.update(data),
            _ => {}
        }
    }

    /// Returns whether the check type writes a digest.
    pub fn finalize(&mut self, digest: &mut [u8]) -> bool {
        match self.mode {
            CHECK_CRC32 => digest[..4].copy_from_slice(&crc32::digest(self.crc).to_le_bytes()),
            CHECK_CRC64 => digest[..8].copy_from_slice(&xz_crc64::digest(self.crc64).to_le_bytes()),
            CHECK_SHA256 => {
                digest[..crate::sha256::DIGEST_SIZE].copy_from_slice(&self.sha.finalize())
            }
            _ => return false,
        }
        true
    }
}
