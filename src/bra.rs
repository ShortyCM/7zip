// Branch converters for RISC code, by Igor Pavlov. Public domain.

pub use crate::bra86::ConvertStateful;

pub type Convert = fn(&mut [u8], u32) -> usize;

const FAST_ROTATE: bool = cfg!(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
));

#[inline]
fn pc_at(pc: u32, offset: usize) -> u32 {
    pc.wrapping_add(offset as u32)
}

#[inline]
fn convert_offset<const ENCODING: bool>(value: u32, pc: u32) -> u32 {
    if ENCODING {
        value.wrapping_add(pc)
    } else {
        value.wrapping_sub(pc)
    }
}

#[inline]
fn load_le16(data: &[u8]) -> u16 {
    u16::from_le_bytes(data[..2].try_into().unwrap())
}

#[inline]
fn load_le32(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[..4].try_into().unwrap())
}

#[inline]
fn store_le32(data: &mut [u8], value: u32) {
    data[..4].copy_from_slice(&value.to_le_bytes());
}

macro_rules! converters {
    ($convert:ident, $decode:ident, $encode:ident) => {
        #[inline(never)]
        pub fn $decode(data: &mut [u8], pc: u32) -> usize {
            $convert::<false>(data, pc)
        }

        #[cfg(not(feature = "extract-only"))]
        #[inline(never)]
        pub fn $encode(data: &mut [u8], pc: u32) -> usize {
            $convert::<true>(data, pc)
        }
    };
}

#[inline]
fn arm64<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    const FLAG: u32 = 1 << 20;
    const MASK: u32 = (1 << 24) - (FLAG << 1);
    let (words, _) = data.as_chunks_mut::<4>();
    for (index, word) in words.iter_mut().enumerate() {
        let current_pc = pc_at(pc, index * 4);
        let mut value = u32::from_le_bytes(*word);
        if value.wrapping_sub(0x9400_0000) & 0xfc00_0000 == 0 {
            value = convert_offset::<ENCODING>(value, current_pc >> 2);
            *word = (0x9400_0000 | (value & 0x03ff_ffff)).to_le_bytes();
            continue;
        }

        value = value.wrapping_sub(0x9000_0000);
        if value & 0x9f00_0000 != 0 {
            continue;
        }
        value = value.wrapping_add(FLAG);
        if value & MASK != 0 {
            continue;
        }
        let z = (value & 0xffff_ffe0) | (value >> 26);
        let z = convert_offset::<ENCODING>(z, (current_pc >> 9) & !7);
        value = (value & 0x1f)
            | 0x9000_0000
            | (z << 26)
            | (0x00ff_ffe0 & (z & ((FLAG << 1) - 1)).wrapping_sub(FLAG));
        *word = value.to_le_bytes();
    }
    words.len() * 4
}
converters!(arm64, arm64_decode, arm64_encode);

#[inline]
fn arm<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    let (words, _) = data.as_chunks_mut::<4>();
    let pc = pc.wrapping_add(8);
    for (index, word) in words.iter_mut().enumerate() {
        if word[3] == 0xeb {
            let value = u32::from_le_bytes(*word);
            let value = convert_offset::<ENCODING>(value, pc_at(pc, index * 4) >> 2);
            *word = (0xeb00_0000 | (value & 0x00ff_ffff)).to_le_bytes();
        }
    }
    words.len() * 4
}
converters!(arm, arm_decode, arm_encode);

#[inline]
fn ppc<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    let (words, _) = data.as_chunks_mut::<4>();
    for (index, word) in words.iter_mut().enumerate() {
        let native = u32::from_ne_bytes(*word);
        if native.wrapping_sub(0x4800_0001u32.to_be()) & 0xfc00_0003u32.to_be() == 0 {
            let value = convert_offset::<ENCODING>(u32::from_be(native), pc_at(pc, index * 4));
            *word = (0x4800_0000 | (value & 0x03ff_ffff)).to_be_bytes();
        }
    }
    words.len() * 4
}
converters!(ppc, ppc_decode, ppc_encode);

#[inline]
fn sparc<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    const FLAG: u32 = 1 << 22;
    let (words, _) = data.as_chunks_mut::<4>();
    for (index, word) in words.iter_mut().enumerate() {
        let mut value = u32::from_be_bytes(*word);
        if FAST_ROTATE {
            value = value.rotate_left(2).wrapping_add((FLAG << 2) - 1);
            if value & 3u32.wrapping_sub(FLAG << 3) != 0 {
                continue;
            }
        } else {
            value = (value.wrapping_add(5u32 << 29) ^ (7u32 << 29)).wrapping_add(FLAG);
            if value & 0u32.wrapping_sub(FLAG << 1) != 0 {
                continue;
            }
            value <<= 2;
        }

        value = convert_offset::<ENCODING>(value, pc_at(pc, index * 4));
        value &= (FLAG << 3) - 1;
        if FAST_ROTATE {
            value = value.wrapping_sub((FLAG << 2) - 1).rotate_right(2);
        } else {
            value = (value.wrapping_sub(FLAG << 2) >> 2) | (1 << 30);
        }
        *word = value.to_be_bytes();
    }
    words.len() * 4
}
converters!(sparc, sparc_decode, sparc_encode);

#[inline]
fn armt<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !1;
    if size <= 2 {
        return 0;
    }
    let limit = size - 2;
    let mut pos = 0;
    while pos < limit {
        let first = data[pos + 1];
        let second = data[pos + 3];
        pos += 2;
        if second & (first ^ 8) < 0xf8 {
            continue;
        }
        let value = (u32::from(load_le16(&data[pos - 2..])) << 11)
            | (u32::from(load_le16(&data[pos..])) & 0x7ff);
        pos += 2;
        let value = convert_offset::<ENCODING>(value, pc_at(pc, pos) >> 1);
        let first = ((value >> 11) & 0x7ff) as u16 | 0xf000;
        data[pos - 4..pos - 2].copy_from_slice(&first.to_le_bytes());
        data[pos - 2..pos].copy_from_slice(&(value as u16 | 0xf800).to_le_bytes());
    }
    pos
}
converters!(armt, armt_decode, armt_encode);

#[inline]
fn ia64<const ENCODING: bool>(data: &mut [u8], pc: u32) -> usize {
    const FIELD: u32 = (0x8f_ffff << 1) | 1;
    const PC_MASK: u32 = (0x1f_ffff << 1) | 1;
    let mut pc = pc.wrapping_sub(16) >> 3;
    let (bundles, _) = data.as_chunks_mut::<16>();
    for bundle in bundles.iter_mut() {
        let mut slot = (0x334b_0000u32 >> (bundle[0] & 0x1e)) & 3;
        pc = pc.wrapping_add(2);
        if slot == 0 {
            continue;
        }
        let mut pos = slot as usize * 5 - 4;
        while slot != 0 {
            let tag = u32::from(load_le16(&bundle[pos..]));
            let mut z = load_le32(&bundle[pos + 1..]) >> slot;
            if (tag >> slot) & (0x70 << 1) == 0
                && z.wrapping_sub(0x0500_0000 << 1) & (0x0f00_0000 << 1) == 0
            {
                let mut value = z & FIELD;
                z ^= value;
                if cfg!(feature = "ia64-no-inline") {
                    value |= (value & (1 << 24)) >> 3;
                    value = convert_offset::<ENCODING>(value, pc) & PC_MASK;
                } else {
                    if ENCODING {
                        pc &= PC_MASK;
                    } else {
                        pc |= !PC_MASK;
                    }
                    value = convert_offset::<ENCODING>(value, pc) & !(0x60_0000 << 1);
                }
                value = value.wrapping_add(0x70_0000 << 1) & FIELD;
                store_le32(&mut bundle[pos + 1..], (z | value) << slot);
            }
            pos += 5;
            slot = (slot + 1) & 3;
        }
    }
    bundles.len() * 16
}
converters!(ia64, ia64_decode, ia64_encode);

const RISCV_CMD: u32 = 3;
const RISCV_REG: u32 = 2 << 7;
const RISCV_DELTA: u32 = 0x7f;

#[inline]
fn riscv_check_pair(scan: u32, next: u32) -> bool {
    (next.wrapping_sub(RISCV_CMD) ^ (scan << 8)) & (0xf_8000 + RISCV_CMD) == 0
}

#[inline]
fn riscv_check_register(scan: u32, register: u32) -> bool {
    (scan.wrapping_sub((RISCV_CMD << 12) | RISCV_REG | 8) << 18) < (register & 0x1d)
}

#[inline]
fn riscv_scan(data: &[u8], pos: &mut usize, limit: usize) -> Option<u32> {
    while *pos < limit {
        let first = (u32::from(load_le16(&data[*pos..])) ^ 0x10) + 1;
        if first & 0x77 == 0 {
            return Some(first);
        }
        let second = (u32::from(load_le16(&data[*pos + 2..])) ^ 0x10) + 1;
        *pos += 4;
        if second & 0x77 == 0 {
            *pos -= 2;
            return (*pos < limit).then_some(second);
        }
    }
    None
}

pub fn riscv_encode(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !1;
    if size <= 6 {
        return 0;
    }
    let limit = size - 6;
    let mut pos = 0;
    while let Some(scan) = riscv_scan(data, &mut pos, limit) {
        let instruction = load_le32(&data[pos..]);
        if scan & 8 == 0 {
            if scan.wrapping_sub(0x100) & 0xd80 != 0 {
                pos += 2;
                continue;
            }
            let value = ((instruction & (1 << 31)) >> 11)
                | ((instruction & (0x3ff << 21)) >> 20)
                | ((instruction & (1 << 20)) >> 9)
                | (instruction & (0xff << 12));
            let value = value.wrapping_add(pc_at(pc, pos));
            data[pos + 1] = (((value >> 13) & 0xf0) | ((instruction >> 8) & 0xf)) as u8;
            data[pos + 2] = (value >> 9) as u8;
            data[pos + 3] = (value >> 1) as u8;
            pos += 4;
            continue;
        }

        if scan & 0xe80 != 0 {
            let next = load_le32(&data[pos + 4..]);
            if riscv_check_pair(scan, next) {
                store_le32(&mut data[pos..], (next << 12) | (0x17 + RISCV_REG));
                let address = (instruction & 0xffff_f000)
                    .wrapping_add(((next as i32) >> 20) as u32)
                    .wrapping_add(pc_at(pc, pos));
                data[pos + 4..pos + 8].copy_from_slice(&address.to_be_bytes());
                pos += 8;
            } else {
                pos += 6;
            }
        } else {
            let register = instruction >> 27;
            if riscv_check_register(scan, register) {
                let next = load_le32(&data[pos + 4..]);
                let first = (register << 7) + 0x17 + (next & 0xffff_f000);
                let second = (instruction >> 12) | (next << 20);
                store_le32(&mut data[pos..], first);
                store_le32(&mut data[pos + 4..], second);
                pos += 8;
            } else {
                pos += 4;
            }
        }
    }
    pos
}

pub fn riscv_decode(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !1;
    if size <= 6 {
        return 0;
    }
    let limit = size - 6;
    let mut pos = 0;
    while let Some(scan) = riscv_scan(data, &mut pos, limit) {
        if scan & 8 == 0 {
            let adjusted = scan.wrapping_sub(0x100 - RISCV_DELTA);
            if adjusted & 0xd80 != 0 {
                pos += 2;
                continue;
            }
            let low = adjusted.wrapping_add(0xef - RISCV_DELTA) & 0xfff;
            let value = (u32::from(data[pos + 3]) << 1)
                | (u32::from(data[pos + 2]) << 9)
                | ((adjusted & 0xf000) << 5);
            let value = value.wrapping_sub(pc_at(pc, pos));
            let instruction = low
                | ((value << 11) & (1 << 31))
                | ((value << 20) & (0x3ff << 21))
                | ((value << 9) & (1 << 20))
                | (value & (0xff << 12));
            store_le32(&mut data[pos..], instruction);
            pos += 4;
            continue;
        }

        let instruction = load_le32(&data[pos..]);
        if scan & 0xe80 == 0 {
            let register = instruction >> 27;
            if riscv_check_register(scan, register) {
                let address = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().unwrap());
                let address = address.wrapping_sub(pc_at(pc, pos));
                let first = ((register << 7) + 0x17)
                    .wrapping_add(address.wrapping_add(0x800) & 0xffff_f000);
                let second = (instruction >> 12) | (address << 20);
                store_le32(&mut data[pos..], first);
                store_le32(&mut data[pos + 4..], second);
                pos += 8;
            } else {
                pos += 4;
            }
        } else {
            let next = load_le32(&data[pos + 4..]);
            if !riscv_check_pair(scan, next) {
                pos += 6;
            } else {
                let second = (instruction & 0xffff_f000) | (next >> 20);
                let first = (next << 12) | (0x17 + RISCV_REG);
                store_le32(&mut data[pos..], first);
                store_le32(&mut data[pos + 4..], second);
                pos += 8;
            }
        }
    }
    pos
}
