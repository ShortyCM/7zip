# Safe Rust port

Starting commit on main: d3296e39e1f1f92c7b41c0c3848e65640428d42d
Benchmark reference: 4f767cfed6efde48a5e1a280fd7915a468824806

[PORTING-REMAINING.txt](PORTING-REMAINING.txt) lists the tracked C, C++, header, assembly, Windows resource, and export definition files still to account for. The starting inventory has 1081 entries. Translations and superseded implementations are recorded below with the paths they replace. Shared headers remain listed until their declarations and dependent behavior have been accounted for.

## Translation log

- `C/Xxh64.c` and `C/Xxh64.h` → `src/xxh64.rs`. Reviewed seed-zero initialization, all four lanes, modulo-2^64 arithmetic, little-endian loads, buffered updates, tail processing, and avalanche directly against the original. The x86 inline assembly implements the same lane round with split 32-bit operations. The Rust lane round also covers the C aligned and unaligned paths. Both the block-state and buffered streaming interfaces are available. The callers in `C/ZstdDec.c` and `CPP/Common/Xxh64Reg.cpp` remain on the inventory.
- Ported `C/HuffEnc.c` and `C/HuffEnc.h` to `src/huff_enc.rs`. Reviewed bucket starts and ends, zero to two active symbols, tree tie-breaking, parent and depth fields, the length limit, and canonical code assignment against the original. A direct `u32` slice `sort_unstable()` call replaces `HeapSort` over the exact high-frequency bucket. The packed symbol index preserves the original equal-frequency order. The other sort callers and implementations remain on the inventory.
- Ported `C/BwtSort.c` and `C/BwtSort.h` to `src/bwt_sort.rs`. Compared the cyclic two-byte buckets, packed group sizes, external flag boundaries, recursive partitions, optional reference heapsort, and final rank assignment with the original. The assembly-backed `HeapSort` over packed rank and index values is a direct slice `sort_unstable()` call. The Cargo features `bwt-external-flags` and `bwt-heap-sort` correspond to the original opt-in build definitions.
