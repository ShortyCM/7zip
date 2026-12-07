// BWT block sorting, by Igor Pavlov. Public domain.

const HASH_BYTES: usize = 2;
const HASH_VALUES: usize = 1 << (HASH_BYTES * 8);
const REF_BITS_MAX: u32 = 12;
const INDEX_BITS: u32 = 20;
const INDEX_MASK: u32 = (1 << INDEX_BITS) - 1;
const SIZE_BITS: u32 = 32 - INDEX_BITS - 2;
const SIZE_MASK: u32 = (1 << SIZE_BITS) - 1;
const UNFINISHED: u32 = 0x8000_0000;
const EXTENDED_SIZE: u32 = 0x4000_0000;
const FLAGS_PER_WORD: usize = u32::BITS as usize;
const EXTERNAL_FLAGS: bool = cfg!(feature = "bwt-external-flags");
const USE_HEAP_SORT: bool = cfg!(feature = "bwt-heap-sort");

/// Number of u32 words required for a block's indices and scratch space.
pub const fn buffer_size(block_size: usize) -> usize {
    let flag_words = if EXTERNAL_FLAGS {
        (block_size + FLAGS_PER_WORD - 1) / FLAGS_PER_WORD
    } else {
        0
    };
    2 * block_size + HASH_VALUES + flag_words
}

fn set_group_size(indices: &mut [u32], start: usize, size: usize, unfinished: bool) {
    let encoded = (size - 1) as u32;
    if encoded == 0 {
        return;
    }
    indices[start] |= (encoded & SIZE_MASK) << INDEX_BITS;
    if unfinished {
        indices[start] |= UNFINISHED;
    }
    if encoded > SIZE_MASK {
        indices[start] |= EXTENDED_SIZE;
        indices[start + 1] |= (encoded >> SIZE_BITS) << INDEX_BITS;
    }
}

fn take_group_size(indices: &mut [u32], start: usize) -> (usize, bool) {
    let first = indices[start];
    let mut size = ((first >> INDEX_BITS) & SIZE_MASK) as usize + 1;
    if first & EXTENDED_SIZE != 0 {
        size += ((indices[start + 1] >> INDEX_BITS) << SIZE_BITS) as usize;
        indices[start + 1] &= INDEX_MASK;
    }
    indices[start] &= INDEX_MASK;
    (size, first & UNFINISHED == 0)
}

fn clear_group_flag(flags: &mut [u32], index: usize) {
    flags[index / FLAGS_PER_WORD] &= !(1 << (index % FLAGS_PER_WORD));
}

fn has_group_flag(flags: &[u32], index: usize) -> bool {
    flags[index / FLAGS_PER_WORD] & (1 << (index % FLAGS_PER_WORD)) != 0
}

fn advance(index: u32, sorted_bytes: usize, block_size: usize) -> usize {
    let shifted = index as usize + sorted_bytes;
    if shifted >= block_size {
        shifted - block_size
    } else {
        shifted
    }
}

// The optional reference heapsort compares group ranks. The choice of the left
// child on equal ranks preserves the original order of tied rotations.
fn sift_ref(indices: &mut [u32], ranks: &[u32], mut root: usize, item: u32) {
    let rank = ranks[item as usize];
    loop {
        let mut child = 2 * root + 1;
        if child >= indices.len() {
            break;
        }
        if child + 1 < indices.len()
            && ranks[indices[child + 1] as usize] > ranks[indices[child] as usize]
        {
            child += 1;
        }
        if rank >= ranks[indices[child] as usize] {
            break;
        }
        indices[root] = indices[child];
        root = child;
    }
    indices[root] = item;
}

fn heap_sort_ref(indices: &mut [u32], ranks: &[u32]) {
    for root in (0..indices.len() / 2).rev() {
        let item = indices[root];
        sift_ref(indices, ranks, root, item);
    }
    for end in (1..indices.len()).rev() {
        let item = indices[end];
        indices[end] = indices[0];
        sift_ref(&mut indices[..end], ranks, 0, item);
    }
}

fn sort_group(
    indices: &mut [u32],
    scratch: &mut [u32],
    groups: &mut [u32],
    flags: &mut [u32],
    group_offset: usize,
    sorted_bytes: usize,
    ref_bits: u32,
    mut left: usize,
    mut range: usize,
) -> bool {
    let size = indices.len();
    let block_size = groups.len();
    if size <= 1 {
        return false;
    }

    let first_rank = groups[advance(indices[0], sorted_bytes, block_size)];
    if size <= (1 << ref_bits) && (USE_HEAP_SORT || size <= range) {
        let temp = &mut scratch[..size];
        temp[0] = first_rank << ref_bits;
        let mut different_ranks = 0;
        for j in 1..size {
            let rank = groups[advance(indices[j], sorted_bytes, block_size)];
            temp[j] = (rank << ref_bits) | j as u32;
            different_ranks |= first_rank ^ rank;
        }
        if different_ranks == 0 {
            if !EXTERNAL_FLAGS {
                set_group_size(indices, 0, size, true);
            }
            return true;
        }

        temp.sort_unstable();
        let mask = (1 << ref_bits) - 1;
        let mut has_groups = false;
        let mut group = group_offset;
        let mut rank = temp[0] >> ref_bits;
        temp[0] = indices[(temp[0] & mask) as usize];
        let mut prev_group_start = 0;

        for j in 1..size {
            let packed = temp[j];
            let next_rank = packed >> ref_bits;
            if next_rank != rank {
                rank = next_rank;
                group = group_offset + j;
                if EXTERNAL_FLAGS {
                    clear_group_flag(flags, group - 1);
                } else {
                    set_group_size(temp, prev_group_start, j - prev_group_start, true);
                    prev_group_start = j;
                }
            } else {
                has_groups = true;
            }
            let index = indices[(packed & mask) as usize];
            temp[j] = index;
            groups[index as usize] = group as u32;
        }
        if !EXTERNAL_FLAGS {
            set_group_size(temp, prev_group_start, size - prev_group_start, true);
        }
        indices.copy_from_slice(temp);
        return has_groups;
    }

    if indices[1..]
        .iter()
        .all(|&index| groups[advance(index, sorted_bytes, block_size)] == first_rank)
    {
        if !EXTERNAL_FLAGS {
            set_group_size(indices, 0, size, true);
        }
        return true;
    }

    if USE_HEAP_SORT {
        for index in indices.iter_mut() {
            *index = advance(*index, sorted_bytes, block_size) as u32;
        }
        heap_sort_ref(indices, groups);

        let mut rank = groups[indices[0] as usize];
        let mut prev_group_start = 0;
        for j in 1..size {
            let next_rank = groups[indices[j] as usize];
            if next_rank != rank {
                rank = next_rank;
                if EXTERNAL_FLAGS {
                    clear_group_flag(flags, group_offset + j - 1);
                } else {
                    set_group_size(indices, prev_group_start, j - prev_group_start, true);
                    prev_group_start = j;
                }
            }
        }
        if !EXTERNAL_FLAGS {
            set_group_size(indices, prev_group_start, size - prev_group_start, true);
        }

        let mut has_groups = false;
        let mut j = 0;
        while j < size {
            let group = (group_offset + j) as u32;
            if EXTERNAL_FLAGS {
                loop {
                    let index = advance(indices[j], block_size - sorted_bytes, block_size);
                    indices[j] = index as u32;
                    groups[index] = group;
                    if !has_group_flag(flags, group_offset + j) {
                        break;
                    }
                    j += 1;
                    has_groups = true;
                }
            } else {
                let first = indices[j];
                let mut subgroup_size = ((first >> INDEX_BITS) & SIZE_MASK) as usize + 1;
                if first & EXTENDED_SIZE != 0 {
                    subgroup_size += ((indices[j + 1] >> INDEX_BITS) << SIZE_BITS) as usize;
                }
                has_groups |= subgroup_size > 1;
                for value in &mut indices[j..j + subgroup_size] {
                    let index = advance(*value & INDEX_MASK, block_size - sorted_bytes, block_size);
                    *value = index as u32 | (*value & !INDEX_MASK);
                    groups[index] = group;
                }
                j += subgroup_size - 1;
            }
            j += 1;
        }
        return has_groups;
    }

    // Split by rank. Each half is sorted after the right half's group
    // positions have been recorded.
    let (mid, split) = loop {
        if range <= 1 {
            if !EXTERNAL_FLAGS {
                set_group_size(indices, 0, size, true);
            }
            return true;
        }
        let mid = left + ((range + 1) >> 1);
        let mut j = size;
        let mut i = 0;
        loop {
            if groups[advance(indices[i], sorted_bytes, block_size)] as usize >= mid {
                j -= 1;
                while j > i {
                    if (groups[advance(indices[j], sorted_bytes, block_size)] as usize) < mid {
                        indices.swap(i, j);
                        break;
                    }
                    j -= 1;
                }
                if i >= j {
                    break;
                }
            }
            i += 1;
            if i >= j {
                break;
            }
        }
        if i == 0 {
            range -= mid - left;
            left = mid;
        } else if i == size {
            range = mid - left;
        } else {
            break (mid, i);
        }
    };

    if EXTERNAL_FLAGS {
        clear_group_flag(flags, group_offset + split - 1);
    }
    let (lower, upper) = indices.split_at_mut(split);
    for &index in upper.iter() {
        groups[index as usize] = (group_offset + split) as u32;
    }
    let lower_has_groups = sort_group(
        lower, scratch, groups, flags, group_offset, sorted_bytes, ref_bits, left, mid - left,
    );
    let upper_has_groups = sort_group(
        upper, scratch, groups, flags, group_offset + split, sorted_bytes, ref_bits, mid,
        range - (mid - left),
    );
    lower_has_groups | upper_has_groups
}

fn insert_index(indices: &mut [u32], counters: &mut [u32], key: usize, position: usize) {
    let offset = &mut counters[key];
    indices[*offset as usize] = position as u32;
    *offset += 1;
}

/// Sorts the nonempty block's cyclic rotations into the first data.len()
/// scratch words and returns the position of the original block in that order.
pub fn block_sort(workspace: &mut [u32], data: &[u8]) -> u32 {
    let block_size = data.len();
    assert!(block_size > 0 && block_size <= u32::MAX as usize);
    if !EXTERNAL_FLAGS {
        assert!(block_size <= 1 << INDEX_BITS);
    }
    let (indices, workspace) = workspace[..buffer_size(block_size)].split_at_mut(block_size);
    let (counters, workspace) = workspace.split_at_mut(HASH_VALUES);
    let (groups, flags) = workspace.split_at_mut(block_size);

    // Radix sort by the first two bytes, including the pair across the end.
    counters.fill(0);
    let mut prev = usize::from(data[block_size - 1]);
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let a = usize::from(chunk[0]);
        let b = usize::from(chunk[1]);
        let c = usize::from(chunk[2]);
        let d = usize::from(chunk[3]);
        counters[(prev << 8) | a] += 1;
        counters[(a << 8) | b] += 1;
        counters[(b << 8) | c] += 1;
        counters[(c << 8) | d] += 1;
        prev = d;
    }
    for &byte in chunks.remainder() {
        let byte = usize::from(byte);
        counters[(prev << 8) | byte] += 1;
        prev = byte;
    }
    flags.fill(u32::MAX);

    let mut sum = 0;
    for counter in counters.iter_mut() {
        let size = *counter;
        *counter = sum;
        sum += size;
        if EXTERNAL_FLAGS && size != 0 {
            clear_group_flag(flags, (sum - 1) as usize);
        }
    }

    for (position, pair) in data.windows(HASH_BYTES).enumerate() {
        let key = (usize::from(pair[0]) << 8) | usize::from(pair[1]);
        groups[position] = counters[key];
    }
    let last_key = (usize::from(data[block_size - 1]) << 8) | usize::from(data[0]);
    groups[block_size - 1] = counters[last_key];

    let mut position = 0;
    let mut first = usize::from(data[0]);
    let mut chunks = data[1..].chunks_exact(2);
    for chunk in &mut chunks {
        let second = usize::from(chunk[0]);
        insert_index(indices, counters, (first << 8) | second, position);
        first = usize::from(chunk[1]);
        insert_index(indices, counters, (second << 8) | first, position + 1);
        position += 2;
    }
    if let [last] = chunks.remainder() {
        let second = usize::from(*last);
        insert_index(indices, counters, (first << 8) | second, position);
    }
    insert_index(indices, counters, last_key, block_size - 1);

    if !EXTERNAL_FLAGS {
        let mut prev = 0;
        for &end in counters.iter() {
            if end != prev {
                set_group_size(indices, prev as usize, (end - prev) as usize, true);
                prev = end;
            }
        }
    }

    let ref_bits = ((block_size - 1) as u32).leading_zeros().min(REF_BITS_MAX);
    let mut sorted_bytes = HASH_BYTES;
    loop {
        let mut finished_size = 0;
        let mut new_limit = 0;
        let mut i = 0;
        while i < block_size {
            let size = if EXTERNAL_FLAGS {
                if !has_group_flag(flags, i) {
                    i += 1;
                    continue;
                }
                let mut end = i + 1;
                while has_group_flag(flags, end) {
                    end += 1;
                }
                end - i + 1
            } else {
                let (size, finished) = take_group_size(indices, i);
                if finished || size == 1 {
                    let start = i - finished_size;
                    indices[start] &= INDEX_MASK;
                    if finished_size > 1 {
                        indices[start + 1] &= INDEX_MASK;
                    }
                    finished_size += size;
                    set_group_size(indices, start, finished_size, false);
                    i += size;
                    continue;
                }
                finished_size = 0;
                size
            };

            if sorted_bytes >= block_size {
                for position in i..i + size {
                    groups[indices[position] as usize] = position as u32;
                }
            } else if sort_group(
                &mut indices[i..i + size], counters, groups, flags, i, sorted_bytes, ref_bits, 0,
                block_size,
            ) {
                new_limit = i + size;
            }
            i += size;
        }
        if new_limit == 0 {
            break;
        }
        sorted_bytes *= 2;
    }

    if !EXTERNAL_FLAGS {
        let mut i = 0;
        while i < block_size {
            i += take_group_size(indices, i).0;
        }
    }
    groups[0]
}
