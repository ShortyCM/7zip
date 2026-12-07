// Common 7-Zip status declarations, by Igor Pavlov. Public domain.

pub type SRes = i32;

pub const SZ_OK: SRes = 0;
pub const SZ_ERROR_DATA: SRes = 1;
pub const SZ_ERROR_MEM: SRes = 2;
pub const SZ_ERROR_CRC: SRes = 3;
pub const SZ_ERROR_UNSUPPORTED: SRes = 4;
pub const SZ_ERROR_PARAM: SRes = 5;
pub const SZ_ERROR_INPUT_EOF: SRes = 6;
pub const SZ_ERROR_OUTPUT_EOF: SRes = 7;
pub const SZ_ERROR_READ: SRes = 8;
pub const SZ_ERROR_WRITE: SRes = 9;
pub const SZ_ERROR_PROGRESS: SRes = 10;
pub const SZ_ERROR_FAIL: SRes = 11;
pub const SZ_ERROR_THREAD: SRes = 12;
pub const SZ_ERROR_ARCHIVE: SRes = 16;
pub const SZ_ERROR_NO_ARCHIVE: SRes = 17;
