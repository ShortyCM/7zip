// x86 branch converter (BCJ), by Igor Pavlov. Public domain.

pub const STATE_INIT: u32 = 0;
pub type ConvertStateful = fn(&mut [u8], u32, &mut u32) -> usize;

#[inline]
fn needs_msb_conversion(value: u32) -> bool {
    value.wrapping_add(1) & 0xfe == 0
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
fn convert<const ENCODING: bool>(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    if data.len() < 5 {
        return 0;
    }

    let limit = data.len() - 4;
    let pc = pc.wrapping_add(4);
    let mut pos = 0;
    let mut mask = *state;
    while pos < limit {
        let scan = &data[pos..pos + 4];
        let Some(index) = scan.iter().position(|&byte| byte & 0xfe == 0xe8) else {
            mask = 0;
            pos += 4;
            continue;
        };
        // The first two missed bytes shift the previous branch mask. Three
        // missed bytes clear it. The operand starts one byte after the opcode.
        mask = if index < 3 { mask >> index } else { 0 };
        pos += index + 1;
        if pos > limit {
            pos -= 1;
            break;
        }

        let has_previous = mask != 0;
        if has_previous {
            if mask > 4 || mask == 3 {
                mask = (mask >> 1) | 4;
                continue;
            }
            mask >>= 1;
            if needs_msb_conversion(u32::from(data[pos + mask as usize])) {
                mask |= 4;
                continue;
            }
        }

        let operand = &mut data[pos..pos + 4];
        let mut value = u32::from_le_bytes((&*operand).try_into().unwrap()).wrapping_add(1 << 24);
        if value & 0xfe00_0000 != 0 {
            mask |= 4;
            continue;
        }

        let next_pc = pc.wrapping_add(pos as u32);
        value = convert_offset::<ENCODING>(value, next_pc);
        if has_previous {
            let shift = mask << 3;
            if needs_msb_conversion(value >> shift) {
                value ^= (0x100u32 << shift) - 1;
                value = convert_offset::<ENCODING>(value, next_pc);
            }
            mask = 0;
        }

        value = (value & ((1 << 25) - 1)).wrapping_sub(1 << 24);
        operand.copy_from_slice(&value.to_le_bytes());
        pos += 4;
    }

    *state = mask;
    pos
}

#[inline(never)]
pub fn decode(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    convert::<false>(data, pc, state)
}

#[cfg(not(feature = "extract-only"))]
#[inline(never)]
pub fn encode(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    convert::<true>(data, pc, state)
}
