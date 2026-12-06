mod hardware;
mod native;
mod portable;
mod runner;

use std::hint::black_box;
use std::process::ExitCode;

use portable::{aes, lzma, match_finder, sha};
use runner::{Case, Options, Suite};

struct Rng(u64);

impl Rng {
    fn new() -> Self {
        Self(0x13d2_c5a7_0519_6b4f)
    }

    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as u32
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }
}

#[derive(Clone, Copy)]
enum Data {
    Random,
    Mixed,
    Repeated,
}

impl Data {
    fn name(self) -> &'static str {
        match self {
            Self::Random => "random",
            Self::Mixed => "mixed",
            Self::Repeated => "repeated",
        }
    }

    fn make(self, len: usize) -> Vec<u8> {
        let mut rng = Rng::new();
        let mut data = Vec::with_capacity(len);
        for i in 0..len {
            let byte = match self {
                Self::Repeated if i >= 31 => data[i - 31],
                Self::Mixed if i >= 511 && i % 173 < 122 => data[i - 511],
                _ => rng.next() as u8,
            };
            data.push(byte);
        }
        data
    }
}

static CRC32: [[u32; 256]; 12] = portable::make_crc32();
static CRC64: [[u64; 256]; 12] = portable::make_crc64();

fn crc_cases(suite: &mut Suite) {
    let mut data = Data::Random.make(8 * 1024 * 1024 + 64);
    let align = data.as_mut_ptr().align_offset(64);
    for (len, offset) in [
        (64, 0),
        (4096, 0),
        (4099, 1),
        (1024 * 1024, 0),
        (8 * 1024 * 1024, 0),
    ] {
        let input = &data[align + offset..][..len];
        let shape = if offset == 0 {
            "aligned"
        } else {
            "unaligned +1"
        };
        let case = Case::new("7zCrcOpt.asm", format!("{len} B {shape}"), len, 4);
        suite.pair(
            &case,
            &u32::MAX,
            |crc| {
                let input = black_box(input);
                // The data slice and matching slicing-by-12 table remain live for the call.
                *crc = unsafe {
                    native::CrcUpdateT12(*crc, input.as_ptr(), input.len(), CRC32.as_ptr().cast())
                };
            },
            |crc| *crc = portable::crc32(*crc, black_box(input), &CRC32),
        );
        let case = Case::new("XzCrc64Opt.asm", format!("{len} B {shape}"), len, 8);
        suite.pair(
            &case,
            &u64::MAX,
            |crc| {
                let input = black_box(input);
                // The data slice and matching slicing-by-12 table remain live for the call.
                *crc = unsafe {
                    native::XzCrc64UpdateT12(
                        *crc,
                        input.as_ptr(),
                        input.len(),
                        CRC64.as_ptr().cast(),
                    )
                };
            },
            |crc| *crc = portable::crc64(*crc, black_box(input), &CRC64),
        );
    }
}

fn sort_cases(suite: &mut Suite) {
    for (len, pattern) in [
        (128, "random"),
        (4096, "random"),
        (131072, "random"),
        (4096, "sorted"),
        (4096, "few unique"),
    ] {
        let mut rng = Rng::new();
        let mut input: Vec<_> = (0..len).map(|_| rng.next()).collect();
        match pattern {
            "sorted" => input.sort_unstable(),
            "few unique" => input.iter_mut().for_each(|x| *x %= 16),
            _ => {}
        }
        let mut case = Case::new("Sort.asm", format!("{len} u32 {pattern}"), len * 4, len * 4);
        let asm = |values: &mut Vec<u32>| {
            // HeapSort receives exactly the initialized, writable u32 slice.
            unsafe { native::HeapSort(values.as_mut_ptr(), values.len()) };
        };
        case.baseline = "heapsort";
        suite.pair(&case, &input, asm, |values| portable::heap_sort(values));
        case.baseline = "sort_unstable";
        suite.pair(&case, &input, asm, |values| values.sort_unstable());
    }
}

#[derive(Clone, PartialEq)]
#[repr(C, align(16))]
struct HashState<const N: usize>([u32; N]);

fn hash_cases<const N: usize>(
    suite: &mut Suite,
    file: &'static str,
    iv: [u32; N],
    asm: native::Hash,
    rust: unsafe fn(&mut [u32; N], &[[u8; 64]]),
) {
    let supported = hardware::sha::supported();
    for len in [64, 4096, 256 * 1024] {
        let mut case = Case::new(
            file,
            format!("{len} B SHA-NI"),
            len,
            size_of::<HashState<N>>(),
        );
        case.baseline = "SHA-NI";
        if !supported {
            suite.skip(&case, "SHA-NI and SSSE3 required");
            continue;
        }
        if !suite.includes(&case) {
            continue;
        }
        let mut rng = Rng::new();
        let blocks: Vec<_> = (0..len / 64).map(|_| rng.bytes::<64>()).collect();
        suite.pair(
            &case,
            &HashState(iv),
            |state| {
                let input = black_box(blocks.as_slice());
                // The state is correctly sized and aligned and the CPU supports the instructions.
                unsafe { asm(state.0.as_mut_ptr(), input.as_ptr().cast(), input.len()) };
            },
            |state| {
                // SHA-NI and SSSE3 were detected before entering this case.
                unsafe { rust(&mut state.0, black_box(blocks.as_slice())) }
            },
        );
    }
}

#[derive(PartialEq)]
struct AesJob {
    blocks: Vec<aes::Block>,
    schedule: native::AesSchedule,
}

impl Clone for AesJob {
    fn clone(&self) -> Self {
        Self {
            blocks: self.blocks.clone(),
            schedule: self.schedule.clone(),
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.blocks.clone_from(&source.blocks);
        self.schedule.clone_from(&source.schedule);
    }
}

fn aes_cases(suite: &mut Suite) {
    let aes_ni = std::arch::is_x86_feature_detected!("aes");
    let vaes = aes_ni && native::has_vaes();
    let tables = aes::Tables::new();
    let iv = [0x57bca887, 0x093f3757, 0x2c71c865, 0xb3010941];
    let key_bytes = Rng::new().bytes::<32>();
    for (mode, label, vector) in [
        (aes::Mode::CbcEncrypt, "CBC enc", false),
        (aes::Mode::CbcDecrypt, "CBC dec", false),
        (aes::Mode::Ctr, "CTR", false),
        (aes::Mode::CbcDecrypt, "CBC dec", true),
        (aes::Mode::Ctr, "CTR", true),
    ] {
        for (key_len, len) in [
            (32, 16),
            (16, 4096),
            (24, 4096),
            (32, 4096),
            (32, 256 * 1024),
        ] {
            if vector && (len < 4096 || key_len != 32) {
                continue;
            }
            let hardware = if vector { "VAES-256" } else { "AES-NI" };
            let mut case = Case::new(
                "AesOpt.asm",
                format!("AES-{} {label} {len} B {hardware}", key_len * 8),
                len,
                len + size_of::<native::AesSchedule>(),
            );
            case.baseline = hardware;
            if !suite.includes(&case) {
                continue;
            }
            if !aes_ni || (vector && !vaes) {
                suite.skip(
                    &case,
                    if vector {
                        "VAES-256 assembly and CPU support required"
                    } else {
                        "AES-NI required"
                    },
                );
                continue;
            }
            let raw = &key_bytes[..key_len];
            let key = aes::Key::new(&tables, raw);
            let mut rng = Rng(0xce25_10bd_1d78_46b1);
            let mut blocks: Vec<_> = (0..len / 16).map(|_| aes::Block(rng.bytes())).collect();
            if matches!(mode, aes::Mode::CbcDecrypt) {
                let mut encrypt_iv = iv;
                aes::process(
                    aes::Mode::CbcEncrypt,
                    &key,
                    &tables,
                    &mut encrypt_iv,
                    &mut blocks,
                );
            }
            let initial = AesJob {
                blocks,
                schedule: native::AesSchedule::new(mode, raw, iv),
            };
            let asm = native::aes_kernel(mode, vector);
            let rust = hardware::aes::kernel(mode, vector, key_len);
            suite.pair(
                &case,
                &initial,
                |job| asm(&mut job.schedule, &mut job.blocks),
                |job| {
                    // AES and the additional VAES features were detected before this case.
                    unsafe { rust(&mut job.schedule, &mut job.blocks) }
                },
            );
        }
    }
}

#[derive(PartialEq)]
struct MatchJob {
    tree: Vec<[u32; 2]>,
    words: Vec<u32>,
    used: usize,
}

impl Clone for MatchJob {
    fn clone(&self) -> Self {
        Self {
            tree: self.tree.clone(),
            words: self.words.clone(),
            used: self.used,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.tree.clone_from(&source.tree);
        self.words.clone_from(&source.words);
        self.used = source.used;
    }
}

type Search = unsafe fn(&[u8], &[u32], usize, &mut [[u32; 2]], &mut [u32]) -> usize;

fn search_all(search: Search, input: &[u8], hashes: &[u32], job: &mut MatchJob) {
    let mut offset = 0;
    while offset < hashes.len() {
        let span = (match_finder::WINDOW - offset % match_finder::WINDOW).min(512);
        let end = (offset + span).min(hashes.len());
        // The fixture allocates the lookahead and worst-case output, and each
        // span is capped at the end of its cyclic window.
        job.used += unsafe {
            search(
                input,
                &hashes[offset..end],
                offset,
                &mut job.tree,
                &mut job.words[job.used..],
            )
        };
        offset = end;
    }
}

fn match_cases(suite: &mut Suite) {
    use match_finder::{MATCH_LEN, MAX_WORDS, WINDOW};
    for (len, pattern) in [
        (512, Data::Mixed),
        (8192, Data::Random),
        (8192, Data::Mixed),
        (8192, Data::Repeated),
    ] {
        let case = Case::new(
            "LzFindOpt.asm",
            format!("{len} positions {}", pattern.name()),
            len,
            WINDOW * 8 + len * MAX_WORDS * 4,
        );
        if !suite.includes(&case) {
            continue;
        }
        let data = pattern.make(len + MATCH_LEN);
        let mut heads = vec![0; 1 << 16];
        let hashes: Vec<_> = data
            .windows(4)
            .take(len)
            .enumerate()
            .map(|(pos, bytes)| {
                let word = u32::from_le_bytes(bytes.try_into().unwrap()).wrapping_mul(0x9e3779b1);
                let head = &mut heads[(word >> 16) as usize];
                let here = (WINDOW + pos) as u32;
                here - std::mem::replace(head, here)
            })
            .collect();
        let initial = MatchJob {
            tree: vec![[0; 2]; WINDOW],
            words: vec![0; len * MAX_WORDS],
            used: 0,
        };
        suite.pair(
            &case,
            &initial,
            |job| search_all(native::search, &data, &hashes, job),
            |job| search_all(match_finder::search, &data, &hashes, job),
        );
    }
}

#[derive(PartialEq)]
struct DecodeJob {
    output: Vec<u8>,
    probs: Vec<u16>,
    state: lzma::State,
    result: i32,
}

impl Clone for DecodeJob {
    fn clone(&self) -> Self {
        Self {
            output: self.output.clone(),
            probs: self.probs.clone(),
            state: self.state,
            result: self.result,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.output.clone_from(&source.output);
        self.probs.clone_from(&source.probs);
        self.state = source.state;
        self.result = source.result;
    }
}

fn decode_cases(suite: &mut Suite) {
    for (len, pattern) in [
        (4096, Data::Mixed),
        (256 * 1024, Data::Random),
        (256 * 1024, Data::Mixed),
        (256 * 1024, Data::Repeated),
    ] {
        let mut case = Case::new(
            "LzmaDecOpt.asm",
            format!("{len} B {}", pattern.name()),
            len,
            len,
        );
        if !suite.includes(&case) {
            continue;
        }
        let original = pattern.make(len);
        let (input, limit, properties) = native::encode_fixture(&original);
        let props = lzma::Properties::from_byte(properties[0]);
        case.state_bytes += props.num_probs() * 2;
        let initial = DecodeJob {
            output: vec![0; len],
            probs: vec![1024; props.num_probs()],
            state: lzma::State::new(&input),
            result: 0,
        };
        let rust = |job: &mut DecodeJob| {
            job.result = lzma::decode(
                &input,
                limit,
                &mut job.output,
                &mut job.probs,
                props,
                &mut job.state,
            );
        };
        let mut checked = initial.clone();
        rust(&mut checked);
        assert_eq!(checked.result, 0, "Rust LZMA fixture failed");
        assert_eq!(
            checked.state.output_pos, len,
            "Rust LZMA fixture was not fully decoded"
        );
        assert!(
            checked.output == original,
            "Rust LZMA fixture differs from original"
        );
        suite.pair(
            &case,
            &initial,
            |job| {
                // The encoder provides a valid padded fixture, and the dictionary,
                // probabilities and state agree with its properties.
                job.result = unsafe {
                    native::decode(
                        &input,
                        limit,
                        &mut job.output,
                        &mut job.probs,
                        &properties,
                        &mut job.state,
                    )
                };
            },
            rust,
        );
    }
}

fn run(options: Options) -> Suite {
    let mut suite = Suite::new(options);
    crc_cases(&mut suite);
    sort_cases(&mut suite);
    hash_cases(
        &mut suite,
        "Sha1Opt.asm",
        sha::SHA1_IV,
        native::Sha1_UpdateBlocks_HW,
        hardware::sha::sha1,
    );
    hash_cases(
        &mut suite,
        "Sha256Opt.asm",
        sha::SHA256_IV,
        native::Sha256_UpdateBlocks_HW,
        hardware::sha::sha256,
    );
    aes_cases(&mut suite);
    match_cases(&mut suite);
    decode_cases(&mut suite);
    suite
}

fn main() -> ExitCode {
    let options = match Options::parse() {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{}", runner::USAGE);
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("{message}\n{}", runner::USAGE);
            return ExitCode::FAILURE;
        }
    };
    if cfg!(debug_assertions) && !options.check {
        eprintln!("Use cargo run --release for benchmark measurements.");
        return ExitCode::FAILURE;
    }
    let check = options.check;
    let suite = run(options);
    if suite.checked + suite.skipped == 0 {
        eprintln!("No cases matched the filter.");
        return ExitCode::FAILURE;
    }
    if check {
        println!(
            "{} parity checks passed, {} skipped",
            suite.checked, suite.skipped
        );
    } else {
        println!("Rust/ASM is the paired runtime ratio. Above 1.00x favors assembly.");
    }
    println!("7zAsm.asm supplies shared macros and has no standalone kernel.");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parity_without_timing() {
        let mut options = Options::default();
        options.check = true;
        let suite = run(options);
        assert!(suite.checked >= 28);
    }

    #[test]
    fn heap_sort_handles_short_and_unpaired_levels() {
        let mut rng = Rng::new();
        for len in 0..600 {
            let mut values: Vec<_> = (0..len).map(|i| rng.next() >> (i % 30)).collect();
            let mut expected = values.clone();
            expected.sort_unstable();
            portable::heap_sort(&mut values);
            assert_eq!(values, expected, "len={len}");
        }
    }

    #[test]
    fn crc_alignment_and_pipeline_boundaries() {
        native::initialize();
        let data = Data::Random.make(160);
        for offset in 0..8 {
            for len in 0..128 {
                let input = &data[offset..][..len];
                let seed32 = 0xb370be46;
                let seed64 = 0xf16acb70b370be46;
                // Both kernels receive the same initialized slice and tables.
                let (expected32, expected64) = unsafe {
                    (
                        native::CrcUpdateT12(
                            seed32,
                            input.as_ptr(),
                            input.len(),
                            CRC32.as_ptr().cast(),
                        ),
                        native::XzCrc64UpdateT12(
                            seed64,
                            input.as_ptr(),
                            input.len(),
                            CRC64.as_ptr().cast(),
                        ),
                    )
                };
                assert_eq!(
                    portable::crc32(seed32, input, &CRC32),
                    expected32,
                    "offset={offset} len={len}"
                );
                assert_eq!(
                    portable::crc64(seed64, input, &CRC64),
                    expected64,
                    "offset={offset} len={len}"
                );
            }
        }
    }

    #[test]
    fn portable_known_answers() {
        let input = b"123456789";
        assert_eq!(!portable::crc32(u32::MAX, input, &CRC32), 0xcbf43926);
        assert_eq!(
            !portable::crc64(u64::MAX, input, &CRC64),
            0x995dc9bbdf1939fa
        );

        let mut abc = [0u8; 64];
        abc[..4].copy_from_slice(b"abc\x80");
        abc[63] = 24;
        let mut sha1 = sha::SHA1_IV;
        sha::sha1(&mut sha1, &[abc]);
        assert_eq!(
            sha1,
            [0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c, 0x9cd0d89d]
        );
        let mut sha256 = sha::SHA256_IV;
        sha::sha256(&mut sha256, &[abc]);
        assert_eq!(
            sha256,
            [
                0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
                0xf20015ad
            ]
        );

        let tables = aes::Tables::new();
        let key = aes::Key::new(&tables, &[0; 16]);
        let mut data = [aes::Block([0; 16])];
        aes::process(aes::Mode::CbcEncrypt, &key, &tables, &mut [0; 4], &mut data);
        assert_eq!(
            data[0].0,
            [
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e
            ]
        );
        aes::process(aes::Mode::CbcDecrypt, &key, &tables, &mut [0; 4], &mut data);
        assert_eq!(data[0].0, [0; 16]);
    }
}
