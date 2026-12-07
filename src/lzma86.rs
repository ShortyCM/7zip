// LZMA + x86 (BCJ) filter decoder, by Igor Pavlov. Public domain.

use crate::{
    alloc::ALLOC,
    bra86,
    lzma_dec::{self, FinishMode, Status, PROPS_SIZE},
    sz_types::{SRes, SZ_ERROR_INPUT_EOF, SZ_ERROR_UNSUPPORTED, SZ_OK},
};

pub const SIZE_OFFSET: usize = 1 + PROPS_SIZE;
pub const HEADER_SIZE: usize = SIZE_OFFSET + 8;

pub fn get_unpack_size(src: &[u8], unpack_size: &mut u64) -> SRes {
    if src.len() < HEADER_SIZE {
        return SZ_ERROR_INPUT_EOF;
    }
    *unpack_size = u64::from_le_bytes(src[SIZE_OFFSET..HEADER_SIZE].try_into().unwrap());
    SZ_OK
}

pub fn decode(dest: &mut [u8], dest_len: &mut usize, src: &[u8], src_len: &mut usize) -> SRes {
    if *src_len < HEADER_SIZE {
        return SZ_ERROR_INPUT_EOF;
    }
    let use_filter = src[0];
    if use_filter > 1 {
        *dest_len = 0;
        return SZ_ERROR_UNSUPPORTED;
    }

    let mut in_size = *src_len - HEADER_SIZE;
    let mut status = Status::NotSpecified;
    let result = lzma_dec::decode(
        dest,
        dest_len,
        &src[HEADER_SIZE..],
        &mut in_size,
        &src[1..SIZE_OFFSET],
        FinishMode::Any,
        &mut status,
        &ALLOC,
    );
    *src_len = in_size + HEADER_SIZE;
    if result != SZ_OK {
        return result;
    }
    if use_filter == 1 {
        let mut state = bra86::STATE_INIT;
        bra86::decode(&mut dest[..*dest_len], 0, &mut state);
    }
    SZ_OK
}
