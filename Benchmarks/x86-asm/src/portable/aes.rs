#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct Block(pub [u8; 16]);

#[derive(Clone, Copy)]
pub enum Mode {
    CbcEncrypt,
    CbcDecrypt,
    Ctr,
}

pub struct Tables {
    substitute: [u8; 256],
    inverse: [u8; 256],
    encrypt: [[u32; 256]; 4],
    decrypt: [[u32; 256]; 4],
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    result
}

impl Tables {
    pub fn new() -> Self {
        let mut tables = Self {
            substitute: [0; 256],
            inverse: [0; 256],
            encrypt: [[0; 256]; 4],
            decrypt: [[0; 256]; 4],
        };
        for value in 0..=255u8 {
            let mut inverse = 1;
            for _ in 0..254 {
                inverse = mul(inverse, value);
            }
            let s = inverse
                ^ inverse.rotate_left(1)
                ^ inverse.rotate_left(2)
                ^ inverse.rotate_left(3)
                ^ inverse.rotate_left(4)
                ^ 0x63;
            tables.substitute[value as usize] = s;
            tables.inverse[s as usize] = value;
        }
        for i in 0..256 {
            let s = tables.substitute[i];
            let t = tables.inverse[i];
            let enc = u32::from_le_bytes([mul(s, 2), s, s, mul(s, 3)]);
            let dec = u32::from_le_bytes([mul(t, 14), mul(t, 9), mul(t, 13), mul(t, 11)]);
            for row in 0..4 {
                tables.encrypt[row][i] = enc.rotate_left(row as u32 * 8);
                tables.decrypt[row][i] = dec.rotate_left(row as u32 * 8);
            }
        }
        tables
    }
}

pub struct Key {
    encrypt: Vec<[u32; 4]>,
    decrypt: Vec<[u32; 4]>,
}

impl Key {
    pub fn new(tables: &Tables, key: &[u8]) -> Self {
        assert!(matches!(key.len(), 16 | 24 | 32));
        let (words, _) = key.as_chunks::<4>();
        let nk = words.len();
        let mut expanded: Vec<_> = words.iter().copied().map(u32::from_le_bytes).collect();
        let mut rcon = 1;
        for i in nk..4 * (nk + 7) {
            let mut temp = expanded[i - 1].to_le_bytes();
            if i % nk == 0 {
                temp.rotate_left(1);
                temp = temp.map(|b| tables.substitute[b as usize]);
                temp[0] ^= rcon;
                rcon = mul(rcon, 2);
            } else if nk == 8 && i % nk == 4 {
                temp = temp.map(|b| tables.substitute[b as usize]);
            }
            expanded.push(expanded[i - nk] ^ u32::from_le_bytes(temp));
        }
        let encrypt = expanded.as_chunks::<4>().0.to_vec();
        let mut decrypt = encrypt.clone();
        decrypt.reverse();
        let rounds = decrypt.len() - 1;
        for key in &mut decrypt[1..rounds] {
            for word in key {
                let [a, b, c, d] = word
                    .to_le_bytes()
                    .map(|b| tables.substitute[b as usize] as usize);
                *word = tables.decrypt[0][a]
                    ^ tables.decrypt[1][b]
                    ^ tables.decrypt[2][c]
                    ^ tables.decrypt[3][d];
            }
        }
        Self { encrypt, decrypt }
    }
}

fn words(block: [u8; 16]) -> [u32; 4] {
    let [a, b, c, d] = block.as_chunks::<4>().0 else {
        unreachable!()
    };
    [*a, *b, *c, *d].map(u32::from_le_bytes)
}

fn block(words: [u32; 4]) -> [u8; 16] {
    *words
        .map(u32::to_le_bytes)
        .as_flattened()
        .first_chunk::<16>()
        .unwrap()
}

fn xor(left: [u32; 4], right: [u32; 4]) -> [u32; 4] {
    std::array::from_fn(|i| left[i] ^ right[i])
}

#[inline]
fn column<const REVERSE: bool>(column: usize, row: usize) -> usize {
    if REVERSE {
        column.wrapping_sub(row) & 3
    } else {
        (column + row) & 3
    }
}

#[inline]
fn crypt<const REVERSE: bool>(
    keys: &[[u32; 4]],
    table: &[[u32; 256]; 4],
    substitute: &[u8; 256],
    input: [u32; 4],
) -> [u32; 4] {
    let mut state = xor(input, keys[0]);
    let (last, rounds) = keys[1..].split_last().unwrap();
    for key in rounds {
        let bytes = state.map(u32::to_le_bytes);
        state = std::array::from_fn(|i| {
            table[0][bytes[i][0] as usize]
                ^ table[1][bytes[column::<REVERSE>(i, 1)][1] as usize]
                ^ table[2][bytes[column::<REVERSE>(i, 2)][2] as usize]
                ^ table[3][bytes[column::<REVERSE>(i, 3)][3] as usize]
                ^ key[i]
        });
    }
    let bytes = state.map(u32::to_le_bytes);
    std::array::from_fn(|i| {
        let word =
            std::array::from_fn(|row| substitute[bytes[column::<REVERSE>(i, row)][row] as usize]);
        u32::from_le_bytes(word) ^ last[i]
    })
}

#[inline(never)]
pub fn process(mode: Mode, key: &Key, tables: &Tables, iv: &mut [u32; 4], data: &mut [Block]) {
    let mut chain = *iv;
    match mode {
        Mode::CbcEncrypt => {
            for dest in data {
                chain = crypt::<false>(
                    &key.encrypt,
                    &tables.encrypt,
                    &tables.substitute,
                    xor(words(dest.0), chain),
                );
                dest.0 = block(chain);
            }
        }
        Mode::CbcDecrypt => {
            for dest in data {
                let input = words(dest.0);
                let decoded = crypt::<true>(&key.decrypt, &tables.decrypt, &tables.inverse, input);
                dest.0 = block(xor(decoded, chain));
                chain = input;
            }
        }
        Mode::Ctr => {
            let mut counter = u64::from(chain[0]) | (u64::from(chain[1]) << 32);
            for dest in data {
                counter = counter.wrapping_add(1);
                chain[0] = counter as u32;
                chain[1] = (counter >> 32) as u32;
                let stream =
                    crypt::<false>(&key.encrypt, &tables.encrypt, &tables.substitute, chain);
                dest.0 = block(xor(words(dest.0), stream));
            }
        }
    }
    *iv = chain;
}
