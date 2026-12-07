// CRC-64/XZ, by Igor Pavlov. Public domain.
// Slicing-by-12 pipeline from the safe Rust kernel on the benchmarks branch.

pub const INIT: u64 = u64::MAX;
const POLYNOMIAL: u64 = 0xC96C_5795_D787_0F42;

#[repr(align(64))]
struct Tables([[u64; 256]; 12]);

static TABLES: Tables = Tables(make_table());

const fn make_table() -> [[u64; 256]; 12] {
    let mut table = [[0; 256]; 12];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u64;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1) ^ (POLYNOMIAL & 0u64.wrapping_sub(value & 1));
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

pub const fn digest(crc: u64) -> u64 {
    crc ^ INIT
}

#[inline]
fn tail64(mut value: u64, bytes: &[u8], table: &[u64; 256]) -> u64 {
    for &byte in bytes {
        value = (value >> 8) ^ table[(value as u8 ^ byte) as usize];
    }
    value
}

#[inline(always)]
fn fold64<const BASE: usize>(word: u32, table: &[[u64; 256]; 12]) -> u64 {
    let [a, b, c, d] = word.to_le_bytes().map(usize::from);
    let low = table[BASE + 3][a] ^ table[BASE + 2][b];
    let high = table[BASE + 1][c] ^ table[BASE][d];
    low ^ high
}

#[inline(never)]
pub fn crc64(crc: u64, input: &[u8]) -> u64 {
    let table = &TABLES.0;
    if input.len() < 20 {
        return tail64(crc, input, &table[0]);
    }
    let (prefix, aligned) = input.split_at(input.as_ptr().align_offset(4));
    let (first, rest) = aligned.split_first_chunk::<8>().unwrap();
    let mut low = tail64(crc, prefix, &table[0]) ^ u64::from_le_bytes(*first);
    let mut high = 0;
    let (groups, tail) = rest.as_chunks::<12>();
    for group in groups {
        let [last, next_low, next_high] = group.as_chunks::<4>().0 else {
            unreachable!()
        };
        let [w0, w1, w2, w3] = u32::from_le_bytes(*last).to_le_bytes().map(usize::from);
        let [a, b, c, d, e, f, g, h] = (low ^ high).to_le_bytes().map(usize::from);

        // Fold the two lanes independently and carry the next input word
        // forward in the partials.
        low = u64::from(u32::from_le_bytes(*next_low))
            ^ table[3][w0]
            ^ table[1][w2]
            ^ table[10][b]
            ^ table[9][c]
            ^ table[8][d]
            ^ table[5][g];
        high = (u64::from(u32::from_le_bytes(*next_high)) << 32)
            ^ table[2][w1]
            ^ table[0][w3]
            ^ table[11][a]
            ^ table[7][e]
            ^ table[6][f]
            ^ table[4][h];
    }
    let carried = low ^ high;
    let crc = fold64::<4>(carried as u32, table) ^ fold64::<0>((carried >> 32) as u32, table);
    tail64(crc, tail, &table[0])
}
