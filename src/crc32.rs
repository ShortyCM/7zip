// CRC-32/ISO-HDLC, by Igor Pavlov. Public domain.
// Slicing-by-12 pipeline from the safe Rust kernel on the benchmarks branch.

pub const INIT: u32 = u32::MAX;
const POLYNOMIAL: u32 = 0xEDB8_8320;

#[repr(align(64))]
pub struct CrcTables(pub [[u32; 256]; 12]);

pub static TABLES: CrcTables = CrcTables(make_table());

const fn make_table() -> [[u32; 256]; 12] {
    let mut table = [[0; 256]; 12];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u32;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1) ^ (POLYNOMIAL & 0u32.wrapping_sub(value & 1));
            bit += 1;
        }
        table[0][i] = value;
        i += 1;
    }
    let mut slice = 1;
    while slice < 12 {
        i = 0;
        while i < 256 {
            let value = table[slice - 1][i];
            table[slice][i] = table[0][value as u8 as usize] ^ (value >> 8);
            i += 1;
        }
        slice += 1;
    }
    table
}

pub const fn digest(crc: u32) -> u32 {
    crc ^ INIT
}

pub fn calculate(data: &[u8]) -> u32 {
    digest(crc32(INIT, data))
}

#[inline]
pub fn update_byte(value: u32, byte: u8) -> u32 {
    (value >> 8) ^ TABLES.0[0][(value as u8 ^ byte) as usize]
}

#[inline]
pub(crate) fn tail32(mut value: u32, bytes: &[u8], table: &[u32; 256]) -> u32 {
    for &byte in bytes {
        value = (value >> 8) ^ table[(value as u8 ^ byte) as usize];
    }
    value
}

#[inline(always)]
pub(crate) fn fold32<const BASE: usize>(word: u32, table: &[[u32; 256]; 12]) -> u32 {
    let [a, b, c, d] = word.to_le_bytes().map(usize::from);
    let low = table[BASE + 3][a] ^ table[BASE + 2][b];
    let high = table[BASE + 1][c] ^ table[BASE][d];
    low ^ high
}

#[inline(always)]
fn load_fold32<const BASE: usize>(bytes: &[u8; 4], table: &[[u32; 256]; 12]) -> u32 {
    let [a, b] = bytes.as_chunks::<2>().0 else {
        unreachable!()
    };
    let low = u16::from_le_bytes(*a);
    let high = u16::from_le_bytes(*b);
    let value = table[BASE + 3][usize::from(low as u8)] ^ table[BASE + 2][usize::from(low >> 8)];
    value ^ table[BASE + 1][usize::from(high as u8)] ^ table[BASE][usize::from(high >> 8)]
}

#[inline(always)]
fn fold_carried32(seed: u32, word: u32, table: &[[u32; 256]; 12]) -> u32 {
    let rotated = word.rotate_right(16);
    seed ^ table[11][usize::from(word as u8)]
        ^ table[8][(word >> 24) as usize]
        ^ table[9][usize::from(rotated as u8)]
        ^ table[10][(rotated >> 24) as usize]
}

#[inline(never)]
pub fn crc32(crc: u32, input: &[u8]) -> u32 {
    let table = &TABLES.0;
    if input.len() < 28 {
        return tail32(crc, input, &table[0]);
    }
    let (prefix, aligned) = input.split_at(input.as_ptr().align_offset(4));
    let (first, rest) = aligned.split_first_chunk::<4>().unwrap();
    let mut carried = tail32(crc, prefix, &table[0]) ^ u32::from_le_bytes(*first);
    let (pairs, mut tail) = rest.as_chunks::<24>();
    for pair in pairs {
        // The first word is already XORed into carried. Preload the first word
        // of the next group and of the next iteration inside this 24-byte step.
        let [a, b, next, c, d, after] = pair.as_chunks::<4>().0 else {
            unreachable!()
        };
        let first =
            u32::from_le_bytes(*next) ^ load_fold32::<0>(b, table) ^ load_fold32::<4>(a, table);
        let middle = fold_carried32(first, carried, table);
        let second =
            u32::from_le_bytes(*after) ^ load_fold32::<0>(d, table) ^ load_fold32::<4>(c, table);
        carried = fold_carried32(second, middle, table);
    }
    // Finish the prefetched word as a four-byte update.
    let mut crc = fold32::<0>(carried, table);
    if let Some((last, suffix)) = tail.split_first_chunk::<12>() {
        let [a, b, c] = last.as_chunks::<4>().0 else {
            unreachable!()
        };
        crc = fold32::<8>(crc ^ u32::from_le_bytes(*a), table)
            ^ fold32::<4>(u32::from_le_bytes(*b), table)
            ^ fold32::<0>(u32::from_le_bytes(*c), table);
        tail = suffix;
    }
    tail32(crc, tail, &table[0])
}

pub type UpdateFunc = fn(u32, &[u8]) -> u32;

// The original build definition controls the accepted software selector.
// The ARM four-table build selects its original two-word pipeline.
const SOFTWARE_SELECTOR: u32 = match option_env!("Z7_CRC_NUM_TABLES") {
    Some(value) => match value.as_bytes() {
        b"1" => 1,
        b"4" => 4,
        b"8" => 8,
        b"12" => 12,
        b"16" => 16,
        b"20" => 20,
        b"24" => 24,
        _ => panic!("Z7_CRC_NUM_TABLES must be 1, 4, 8, 12, 16, 20, or 24"),
    },
    None => 12,
};

const FORCE_ARM_CRC: bool = cfg!(all(
    any(target_arch = "arm", target_arch = "aarch64"),
    target_endian = "little",
    target_feature = "crc",
));

pub fn get_update_func(algo: u32) -> Option<UpdateFunc> {
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if !FORCE_ARM_CRC && SOFTWARE_SELECTOR == 4 && (algo == 0 || algo == 4) {
        return Some(crate::arm_crc32::update_t4);
    }

    if algo == 0 || (!FORCE_ARM_CRC && algo == SOFTWARE_SELECTOR) {
        return Some(crc32);
    }

    #[cfg(all(
        any(target_arch = "arm", target_arch = "aarch64"),
        target_endian = "little",
        not(all(target_arch = "arm", target_env = "msvc")),
    ))]
    if algo == ARM_WORD_BYTES as u32 * 8
        && (FORCE_ARM_CRC || crate::cpu_arch::is_supported_crc32())
    {
        return Some(update_arm_words);
    }

    None
}

#[cfg(all(
    any(target_arch = "arm", target_arch = "aarch64"),
    target_endian = "little",
    not(all(target_arch = "arm", target_env = "msvc")),
))]
const ARM_WORD_BYTES: usize = if cfg!(target_arch = "aarch64") { 8 } else { 4 };

#[cfg(all(
    any(target_arch = "arm", target_arch = "aarch64"),
    target_endian = "little",
    not(all(target_arch = "arm", target_env = "msvc")),
))]
fn update_arm_words(mut value: u32, input: &[u8]) -> u32 {
    const STRIDE: usize = ARM_WORD_BYTES * 4;

    let table = &TABLES.0[0];
    let prefix_len = input.as_ptr().align_offset(STRIDE).min(input.len());
    let (prefix, aligned) = input.split_at(prefix_len);
    value = tail32(value, prefix, table);
    let (groups, tail) = aligned.as_chunks::<STRIDE>();
    for group in groups {
        // A CRC32W or CRC32X update applies the byte recurrence to a word in
        // little-endian order. Each group still contains the original four words.
        for word in group.chunks_exact(ARM_WORD_BYTES) {
            value = tail32(value, word, table);
        }
    }
    tail32(value, tail, table)
}
