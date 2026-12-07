// Huffman encoding, by Igor Pavlov. Public domain.

pub const MAX_LEN: usize = 16;
pub const FREQ_SUM_MAX: u32 = (1 << 22) - 1;

const NUM_BITS: u32 = 10;
const SYMBOL_MASK: u32 = (1 << NUM_BITS) - 1;
const FREQ_MASK: u32 = !SYMBOL_MASK;
const NUM_COUNTERS: usize = 104 * 2;
const LAST_COUNTER: usize = NUM_COUNTERS - 1;
const PARENT_SHIFT: u32 = 16;
const LOW_HALF_MASK: u32 = (1 << PARENT_SHIFT) - 1;

fn parent(value: u32) -> usize {
    (value >> PARENT_SHIFT) as usize
}

fn store_parent(value: &mut u32, parent: usize) {
    *value = (*value & LOW_HALF_MASK) | ((parent as u32) << PARENT_SHIFT);
}

/// Generates canonical Huffman codes and lengths in symbol order.
/// The original encoder requires 2 to 1024 symbols, a total frequency of
/// at most FREQ_SUM_MAX, and a feasible maximum length in 1..=MAX_LEN.
pub fn generate(freqs: &[u32], values: &mut [u32], lengths: &mut [u8], max_len: usize) {
    let num_symbols = freqs.len();
    assert!((2..=(1 << NUM_BITS)).contains(&num_symbols));
    assert!((1..=MAX_LEN).contains(&max_len));
    let values = &mut values[..num_symbols];
    let lengths = &mut lengths[..num_symbols];

    let mut counters = [0u32; NUM_COUNTERS];
    lengths.fill(0);
    for &freq in freqs.iter().rev() {
        counters[freq.min(LAST_COUNTER as u32) as usize] += 1;
    }

    let mut num = counters[1];
    counters[1] = 0;
    for offset in &mut counters[2..] {
        let count = *offset;
        *offset = num;
        num += count;
    }
    counters[0] = num;

    for (symbol, &freq) in freqs.iter().enumerate() {
        let offset = &mut counters[freq.min(LAST_COUNTER as u32) as usize];
        values[*offset as usize] = symbol as u32 | (freq << NUM_BITS);
        *offset += 1;
    }
    values[counters[LAST_COUNTER - 1] as usize..counters[LAST_COUNTER] as usize].sort_unstable();
    let num = num as usize;

    if num <= 2 {
        let mut min_code = 0;
        let mut max_code = 1;
        if num != 0 {
            max_code = (values[num - 1] & SYMBOL_MASK) as usize;
            if num == 2 {
                min_code = (values[0] & SYMBOL_MASK) as usize;
                if min_code > max_code {
                    std::mem::swap(&mut min_code, &mut max_code);
                }
            } else if max_code == 0 {
                max_code = 1;
            }
        }
        values[min_code] = 0;
        values[max_code] = 1;
        lengths[min_code] = 1;
        lengths[max_code] = 1;
        return;
    }

    let (len_counters, codes) = counters.split_at_mut(MAX_LEN + 4);
    let len_counters = &mut len_counters[..=MAX_LEN];
    let codes = &mut codes[..=MAX_LEN];
    len_counters.fill(0);
    len_counters[1] = 2;

    // The first branch has the two least frequent leaves as children.
    let mut branch_freq = (values[1] & FREQ_MASK).wrapping_add(values[0]);
    let mut leaf_freq = values[2] & FREQ_MASK;
    let mut leaf = 2;
    let mut end = 0;
    let mut branch = 0;

    loop {
        let mut sum;
        end += 1;

        // First child. Choose a leaf when the branch frequency ties the leaf.
        if branch_freq < leaf_freq {
            sum = branch_freq & FREQ_MASK;
            store_parent(&mut values[branch], end);
            branch += 1;
            branch_freq = values[branch];
            if branch == end {
                leaf += 1;
                if leaf == num {
                    break;
                }
                sum = sum.wrapping_add(leaf_freq);
                branch_freq = (branch_freq & SYMBOL_MASK) | sum;
                values[end] = branch_freq;
                leaf_freq = values[leaf] & FREQ_MASK;
                continue;
            }
        } else {
            leaf += 1;
            if leaf == num {
                store_parent(&mut values[branch], end);
                branch += 1;
                break;
            }
            sum = leaf_freq;
            leaf_freq = values[leaf] & FREQ_MASK;
        }

        // Second child.
        if branch_freq < leaf_freq {
            sum = sum.wrapping_add(branch_freq) & FREQ_MASK;
            store_parent(&mut values[branch], end);
            branch += 1;
            values[end] = (values[end] & SYMBOL_MASK) | sum;
            branch_freq = values[branch];
        } else {
            leaf += 1;
            if leaf == num {
                break;
            }
            sum = sum.wrapping_add(leaf_freq);
            leaf_freq = values[leaf] & FREQ_MASK;
            values[end] = (values[end] & SYMBOL_MASK) | sum;
        }
    }

    let mut root_pair = num - 2;
    values[root_pair] &= SYMBOL_MASK;
    let mut parent_index = root_pair;

    // The positions of the parents of the remaining pairs are known.
    while root_pair != branch {
        let len = parent(values[parent_index]) + 1;
        parent_index -= 1;
        len_counters[len] = len_counters[len].wrapping_sub(2);
        len_counters[len + 1] = len_counters[len + 1].wrapping_add(4);
        root_pair -= 2;
        store_parent(&mut values[root_pair], len);
        store_parent(&mut values[root_pair + 1], len);
    }

    while branch != 0 {
        branch -= 1;
        let mut len = parent(values[parent(values[branch])]) + 1;
        store_parent(&mut values[branch], len);
        if len >= max_len {
            len = max_len - 1;
            while len_counters[len] == 0 {
                len -= 1;
            }
        }
        len_counters[len] = len_counters[len].wrapping_sub(1);
        len_counters[len + 1] = len_counters[len + 1].wrapping_add(2);
    }

    let mut position = 0;
    for len in (1..=max_len).rev() {
        let next = position + len_counters[len] as usize;
        for &value in &values[position..next] {
            lengths[(value & SYMBOL_MASK) as usize] = len as u8;
        }
        position = next;
    }

    codes[0] = 0;
    let mut code = 0u32;
    for len in 0..MAX_LEN {
        code = code.wrapping_add(len_counters[len]) << 1;
        codes[len + 1] = code;
    }
    for (value, &len) in values.iter_mut().zip(lengths.iter()) {
        let next_code = &mut codes[len as usize];
        *value = *next_code;
        *next_code = next_code.wrapping_add(1);
    }
}
