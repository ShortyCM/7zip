# x86 assembly vs. safe Rust

Run `target\release\x86-asm-bench.exe` from this directory. Each implementation gets 5 ms of warmup and seven samples of at least 25 ms per case by default. Changing the sample duration also scales the warmup.

Use `-10` for ten times the work per sample. With the default sample duration, this gives 250 ms per sample and a 50 ms warmup. If you supply `--sample-ms`, `-10` multiplies that duration.

Use `--filter LzmaDecOpt` to select matching rows or `--check` for parity without timing. The filter matches the assembly filename, workload, or Rust baseline case-insensitively.

To rebuild from the repository root, use an **x64 Native Tools Command Prompt for Visual Studio** or x64 Visual Studio Developer PowerShell. The build uses the Visual C++ tools and Windows SDK, plus Rust 1.89 or later for `x86_64-pc-windows-msvc`. It has no Cargo dependencies.

~~~powershell
cargo build --release --manifest-path Benchmarks/x86-asm/Cargo.toml
~~~

| Assembly file | Work compared |
| --- | --- |
| `7zCrcOpt.asm` | CRC-32/ISO-HDLC update, with two 12-byte groups and a loaded-ahead input word |
| `XzCrc64Opt.asm` | CRC-64/XZ update, with a 12-byte stride, wider loads, and two partial XOR accumulators |
| `Sort.asm` | Unsigned 32-bit sorting, with Rust heapsort and standard-library `sort_unstable` baselines |
| `Sha1Opt.asm` | SHA-1 block compression |
| `Sha256Opt.asm` | SHA-256 block compression |
| `AesOpt.asm` | In-place AES CBC encryption, CBC decryption, and CTR with the 7-Zip counter convention |
| `LzFindOpt.asm` | Binary-tree match search with precomputed hash deltas |
| `LzmaDecOpt.asm` | LZMA range-decoding kernel with a contiguous, preallocated output dictionary |
| `7zAsm.asm` | Shared ABI macros assembled through the eight kernels, with no standalone timing |

Each row checks identical outputs and final state first. Timings use deterministic inputs and preallocated buffers. Fixture generation, allocation, mutable-state reset, key expansion, and output comparison occur outside the measured region. Each implementation warms up, then runs in alternating order across samples. The report shows median nanoseconds per operation, throughput in MB/s, and the median paired runtime ratio. Throughput uses 1 MB = 1,024 KB and 1 KB = 1,024 bytes. It counts input bytes for most kernels and output bytes for LZMA decode. A Rust/ASM value of `2.00x` means the Rust routine took twice as long, and `0.50x` means it took half as long.

Both sides use SHA-NI for SHA-1 and SHA-256. The AES rows pair AES-NI with AES-NI and VAES-256 with VAES-256, using identical expanded keys. The feature checks happen before timing, and unsupported hardware rows are skipped. All Rust kernels compile with `#![forbid(unsafe_code)]`. The harness handles CPU dispatch and calls to the native assembly. These are warm-buffer kernel measurements on generated data.
