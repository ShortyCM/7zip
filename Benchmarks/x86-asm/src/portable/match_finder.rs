// Binary-tree traversal from C/LzFindOpt.c (Igor Pavlov, public domain).
pub const WINDOW: usize = 4096;
pub const MATCH_LEN: usize = 48;
pub const MIN_LEN: usize = 3;
pub const CUT: usize = 32;
pub const MAX_WORDS: usize = 1 + 2 * (MATCH_LEN - MIN_LEN);

#[inline]
fn equal_prefix(previous: &[u8], current: &[u8]) -> usize {
    let (a, a_tail) = previous.as_chunks::<8>();
    let (b, b_tail) = current.as_chunks::<8>();
    for (i, (left, right)) in a.iter().zip(b).enumerate() {
        let mismatch = u64::from_le_bytes(*left) ^ u64::from_le_bytes(*right);
        if mismatch != 0 {
            return i * 8 + (mismatch.trailing_zeros() as usize / 8);
        }
    }
    a.len() * 8
        + a_tail
            .iter()
            .zip(b_tail)
            .take_while(|(a, b)| a == b)
            .count()
}

#[inline(never)]
pub fn search(
    data: &[u8],
    hashes: &[u32],
    offset: usize,
    tree: &mut [[u32; 2]],
    words: &mut [u32],
) -> usize {
    let tree = tree.first_chunk_mut::<WINDOW>().unwrap();
    let mut used = 0;
    let mut index = 0;
    let mut slot = offset % WINDOW;
    while index < hashes.len() {
        let mut delta = hashes[index] as usize;
        if delta >= WINDOW {
            tree[slot] = [0; 2];
            words[used] = 0;
            used += 1;
        } else {
            let position = offset + index;
            let absolute = (WINDOW + position) as u32;
            let current = &data[position..position + MATCH_LEN];
            let count_index = used;
            used += 1;
            let mut best = MIN_LEN;
            let (mut left, mut right) = ((slot, 0), (slot, 1));
            let (mut left_len, mut right_len): (usize, usize) = (0, 0);
            let mut steps = CUT;
            loop {
                let other = (slot + WINDOW - delta) % WINDOW;
                let [branch_low, branch_high] = tree[other];
                let previous = &data[position - delta..position - delta + MATCH_LEN];
                let start = left_len.min(right_len);
                let len = if previous[start] == current[start] {
                    let next = start + 1;
                    next + equal_prefix(&previous[next..], &current[next..])
                } else {
                    start
                };

                if len > best {
                    best = len;
                    words[used] = len as u32;
                    words[used + 1] = delta as u32 - 1;
                    used += 2;
                    if len == MATCH_LEN {
                        tree[left.0][left.1] = branch_low;
                        tree[right.0][right.1] = branch_high;
                        break;
                    }
                }

                let matched_position = absolute - delta as u32;
                let next;
                if previous[len] < current[len] {
                    next = branch_high;
                    tree[left.0][left.1] = matched_position;
                    left = (other, 1);
                    left_len = len;
                } else {
                    next = branch_low;
                    tree[right.0][right.1] = matched_position;
                    right = (other, 0);
                    right_len = len;
                }
                delta = (absolute - next) as usize;
                steps -= 1;
                if steps == 0 || delta >= WINDOW {
                    tree[left.0][left.1] = 0;
                    tree[right.0][right.1] = 0;
                    break;
                }
            }
            words[count_index] = (used - count_index - 1) as u32;

            if best == MATCH_LEN {
                // A run with the same delta and equal next bytes inherits the subtree.
                let distance = delta;
                let next_byte = offset + index + MATCH_LEN;
                let run = hashes[index + 1..]
                    .iter()
                    .zip(data[next_byte..].iter().zip(&data[next_byte - distance..]))
                    .take_while(|(hash, (current, prior))| {
                        **hash == distance as u32 && current == prior
                    })
                    .count();
                if run != 0 {
                    let begin = slot + 1;
                    let end = begin + run;
                    if distance == 1 {
                        let inherited = tree[slot];
                        tree[begin..end].fill(inherited);
                    } else {
                        let mut dest = begin;
                        while dest < end {
                            let source = dest.wrapping_sub(distance) % WINDOW;
                            let count = (end - dest).min(distance).min(WINDOW - source);
                            tree.copy_within(source..source + count, dest);
                            dest += count;
                        }
                    }
                    let end_words = used + 3 * run;
                    words[used..end_words].as_chunks_mut::<3>().0.fill([
                        2,
                        MATCH_LEN as u32,
                        distance as u32 - 1,
                    ]);
                    used = end_words;
                    slot += run;
                    index += run;
                }
            }
        }
        slot += 1;
        index += 1;
    }
    used
}
