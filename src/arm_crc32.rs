// ARM slicing-by-four CRC32 update.

use crate::crc32::{fold32, tail32, TABLES};

/// Updates the raw CRC32 state with the original ARM two-word pipeline.
pub fn update_t4(mut crc: u32, input: &[u8]) -> u32 {
    let table = &TABLES.0;
    let prefix_len = input.as_ptr().align_offset(8).min(input.len());
    let (prefix, aligned) = input.split_at(prefix_len);
    crc = tail32(crc, prefix, &table[0]);
    if aligned.len() < 16 {
        return tail32(crc, aligned, &table[0]);
    }

    let (first, rest) = aligned.split_first_chunk::<8>().unwrap();
    let (pairs, tail) = rest.as_chunks::<8>();
    let mut carried = first;
    for next in pairs {
        let [a, b] = carried.as_chunks::<4>().0 else {
            unreachable!()
        };
        crc = fold32::<0>(crc ^ u32::from_le_bytes(*a), table);
        crc = fold32::<0>(crc ^ u32::from_le_bytes(*b), table);
        carried = next;
    }

    // The original backs up over the two words prefetched by its last step.
    crc = tail32(crc, carried, &table[0]);
    tail32(crc, tail, &table[0])
}
