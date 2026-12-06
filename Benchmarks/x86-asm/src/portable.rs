#![forbid(unsafe_code)]

pub mod aes;
mod crc;
pub mod lzma;
pub mod match_finder;
pub mod sha;

pub use crc::{crc32, crc64, make_crc32, make_crc64};

#[inline]
fn larger_child(left: usize, pair: &[u32; 2]) -> (usize, u32) {
    let [a, b] = *pair;
    let right_wins = a < b;
    (
        left + usize::from(right_wins),
        std::hint::select_unpredictable(right_wins, b, a),
    )
}

#[inline(never)]
fn heap_sort_small(values: &mut [u32]) {
    fn sift_down(values: &mut [u32], mut root: usize) {
        let saved = values[root];
        while root < values.len() / 2 {
            let mut child = 2 * root + 1;
            if child + 1 < values.len() && values[child] < values[child + 1] {
                child += 1;
            }
            if values[child] <= saved {
                break;
            }
            values[root] = values[child];
            root = child;
        }
        values[root] = saved;
    }

    for root in (0..values.len() / 2).rev() {
        sift_down(values, root);
    }
    for end in (1..values.len()).rev() {
        values.swap(0, end);
        sift_down(&mut values[..end], 0);
    }
}

#[inline(never)]
pub fn heap_sort(values: &mut [u32]) {
    if values.len() <= 256 {
        heap_sort_small(values);
        return;
    }
    fn sift_down(values: &mut [u32], mut root: usize) {
        let saved = values[root];
        let mut left = 2 * root + 1;
        while let Some(pair) = values.get(left..).and_then(|tail| tail.first_chunk::<2>()) {
            let (child, value) = larger_child(left, pair);
            if value <= saved {
                values[root] = saved;
                return;
            }
            values[root] = value;
            root = child;
            left = 2 * root + 1;
        }
        if let Some(&last) = values.get(left) {
            if saved < last {
                values[root] = last;
                root = left;
            }
        }
        values[root] = saved;
    }

    for root in (0..values.len() / 2).rev() {
        sift_down(values, root);
    }
    for end in (1..values.len()).rev() {
        let saved = values[end];
        let max = values[0];
        if saved == max {
            continue;
        }
        values[end] = max;
        let heap = &mut values[..end];
        // Promote the larger child through the hole, then place the saved
        // element by moving upward along just that path.
        let mut hole = 0;
        let mut left = 1;
        let mut pair = heap
            .get(left..)
            .and_then(|tail| tail.first_chunk::<2>())
            .copied();
        while let Some(children) = pair {
            let (child, value) = larger_child(left, &children);
            left = 2 * child + 1;
            pair = heap
                .get(left..)
                .and_then(|tail| tail.first_chunk::<2>())
                .copied();
            heap[hole] = value;
            hole = child;
        }
        if let Some(&last) = heap.get(left) {
            heap[hole] = last;
            hole = left;
        }
        while hole != 0 {
            let parent = (hole - 1) / 2;
            let value = heap[parent];
            if value >= saved {
                break;
            }
            heap[hole] = value;
            hole = parent;
        }
        heap[hole] = saved;
    }
}
