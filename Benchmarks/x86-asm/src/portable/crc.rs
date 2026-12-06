// Slicing tables and loop pipelines from Asm/x86/{7zCrcOpt,XzCrc64Opt}.asm
// (Igor Pavlov, public domain).

macro_rules! tables {
    ($make:ident, $tail:ident, $fold:ident, $word:ty, $polynomial:literal) => {
        pub const fn $make() -> [[$word; 256]; 12] {
            let mut table = [[0; 256]; 12];
            let mut i = 0;
            while i < 256 {
                let mut value = i as $word;
                let mut bit = 0;
                while bit < 8 {
                    value = (value >> 1) ^ ($polynomial & (0 as $word).wrapping_sub(value & 1));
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

        #[inline]
        fn $tail(mut value: $word, bytes: &[u8], table: &[$word; 256]) -> $word {
            for &byte in bytes {
                value = (value >> 8) ^ table[(value as u8 ^ byte) as usize];
            }
            value
        }

        #[inline(always)]
        fn $fold<const BASE: usize>(word: u32, table: &[[$word; 256]; 12]) -> $word {
            let [a, b, c, d] = word.to_le_bytes().map(usize::from);
            let low = table[BASE + 3][a] ^ table[BASE + 2][b];
            let high = table[BASE + 1][c] ^ table[BASE][d];
            low ^ high
        }
    };
}

tables!(make_crc32, tail32, fold32, u32, 0xedb8_8320);
tables!(make_crc64, tail64, fold64, u64, 0xc96c_5795_d787_0f42);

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
pub fn crc32(crc: u32, input: &[u8], table: &[[u32; 256]; 12]) -> u32 {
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

#[inline(never)]
pub fn crc64(crc: u64, input: &[u8], table: &[[u64; 256]; 12]) -> u64 {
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
