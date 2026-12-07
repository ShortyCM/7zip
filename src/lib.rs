#![forbid(unsafe_code)]

pub mod arm_crc32;
pub mod arm_sha256;
pub mod bra;
pub mod bra86;
pub mod bwt_sort;
pub mod crc32;
pub mod delta;
pub mod huff_enc;
pub mod lzma_dec;
pub mod lzma2_dec;
pub mod lzma86;
#[cfg(not(feature = "single-thread"))]
pub(crate) mod mt_dec;
pub mod sha256;
pub mod streams;
pub mod sz_alloc;
pub mod sz_types;
pub mod xxh64;
pub mod xz;
pub mod xz_crc64;
pub mod xz_dec;
pub mod xz_in;
