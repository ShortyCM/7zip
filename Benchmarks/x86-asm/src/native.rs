use crate::portable::{aes, lzma, match_finder};

unsafe extern "C" {
    pub fn CrcUpdateT12(crc: u32, input: *const u8, len: usize, table: *const u32) -> u32;
    pub fn XzCrc64UpdateT12(crc: u64, input: *const u8, len: usize, table: *const u64) -> u64;
    pub fn HeapSort(values: *mut u32, len: usize);
    pub fn Sha1_UpdateBlocks_HW(state: *mut u32, input: *const u8, blocks: usize);
    pub fn Sha256_UpdateBlocks_HW(state: *mut u32, input: *const u8, blocks: usize);
    fn CrcGenerateTable();
    fn AesGenTables();
    fn Aes_SetKey_Enc(schedule: *mut u32, key: *const u8, bytes: u32);
    fn Aes_SetKey_Dec(schedule: *mut u32, key: *const u8, bytes: u32);
    fn AesCbc_Encode_HW(schedule: *mut u32, data: *mut aes::Block, blocks: usize);
    fn AesCbc_Decode_HW(schedule: *mut u32, data: *mut aes::Block, blocks: usize);
    fn AesCtr_Code_HW(schedule: *mut u32, data: *mut aes::Block, blocks: usize);
    fn AesCbc_Decode_HW_256(schedule: *mut u32, data: *mut aes::Block, blocks: usize);
    fn AesCtr_Code_HW_256(schedule: *mut u32, data: *mut aes::Block, blocks: usize);
    fn BenchEncodeFixture(
        dest: *mut u8,
        dest_len: &mut usize,
        src: *const u8,
        src_len: usize,
        props: *mut u8,
    ) -> i32;
    fn BenchDecode(
        output: *mut u8,
        output_len: usize,
        probs: *mut u16,
        num_probs: u32,
        input: *const u8,
        input_limit: usize,
        props: *const u8,
        state: &mut lzma::State,
    ) -> i32;
    fn GetMatchesSpecN_2(
        len_limit: *const u8,
        pos: usize,
        cur: *const u8,
        son: *mut u32,
        cut: u32,
        distances: *mut u32,
        min_len: usize,
        hash: *const u32,
        limit: *const u32,
        hash_end: *const u32,
        cyclic_pos: usize,
        cyclic_size: u32,
        pos_res: &mut u32,
    ) -> *mut u32;
}

pub type Hash = unsafe extern "C" fn(*mut u32, *const u8, usize);
type Aes = unsafe extern "C" fn(*mut u32, *mut aes::Block, usize);

pub fn initialize() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // These C routines initialize process-wide lookup tables once.
        unsafe {
            CrcGenerateTable();
            AesGenTables();
        }
    });
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct AesSchedule {
    pub iv: [u32; 4],
    keys: [u32; 64],
}

impl AesSchedule {
    pub fn new(mode: aes::Mode, key: &[u8], iv: [u32; 4]) -> Self {
        initialize();
        assert!(matches!(key.len(), 16 | 24 | 32));
        let mut schedule = Self { iv, keys: [0; 64] };
        let set_key = match mode {
            aes::Mode::CbcDecrypt => Aes_SetKey_Dec,
            _ => Aes_SetKey_Enc,
        };
        // The key-mode field begins after the 16-byte IV. The remaining 64 words
        // hold the mode and all 15 round keys.
        unsafe { set_key(schedule.keys.as_mut_ptr(), key.as_ptr(), key.len() as u32) };
        schedule
    }

    pub fn round_keys(&self) -> &[[u32; 4]; 15] {
        self.keys[4..].as_chunks::<4>().0.try_into().unwrap()
    }

    pub fn rounds(&self) -> usize {
        self.keys[0] as usize * 2
    }
}

pub fn aes_kernel(mode: aes::Mode, vaes: bool) -> impl Fn(&mut AesSchedule, &mut [aes::Block]) {
    assert!(std::arch::is_x86_feature_detected!("aes"));
    assert!(!vaes || has_vaes());
    let kernel: Aes = match (mode, vaes) {
        (aes::Mode::CbcEncrypt, _) => AesCbc_Encode_HW,
        (aes::Mode::CbcDecrypt, false) => AesCbc_Decode_HW,
        (aes::Mode::CbcDecrypt, true) => AesCbc_Decode_HW_256,
        (aes::Mode::Ctr, false) => AesCtr_Code_HW,
        (aes::Mode::Ctr, true) => AesCtr_Code_HW_256,
    };
    move |schedule, data| {
        // Both structures satisfy the assembly's 16-byte alignment requirement.
        unsafe {
            kernel(
                std::ptr::from_mut(schedule).cast(),
                data.as_mut_ptr(),
                data.len(),
            )
        };
    }
}

pub fn has_vaes() -> bool {
    env!("BENCH_VAES") == "true"
        && std::arch::is_x86_feature_detected!("vaes")
        && std::arch::is_x86_feature_detected!("avx2")
}

pub fn encode_fixture(input: &[u8]) -> (Vec<u8>, usize, [u8; 5]) {
    initialize();
    let mut compressed = vec![0; input.len() * 2 + 64];
    let mut len = compressed.len();
    let mut properties = [0; 5];
    // The C encoder writes at most len bytes and a five-byte properties record.
    let result = unsafe {
        BenchEncodeFixture(
            compressed.as_mut_ptr(),
            &mut len,
            input.as_ptr(),
            input.len(),
            properties.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0, "could not generate LZMA fixture");
    // The unchecked inner decoder requires 20 readable bytes after its input limit.
    compressed.resize(len + 20, 0);
    (compressed, len, properties)
}

/// The stream, range state, property bytes, and probability layout must agree.
/// At least 20 bytes must be readable beyond the specified input limit.
pub unsafe fn decode(
    input: &[u8],
    limit: usize,
    output: &mut [u8],
    probs: &mut [u16],
    props: &[u8; 5],
    state: &mut lzma::State,
) -> i32 {
    // The encoder supplies a valid stream. The caller pads it, starts at a
    // normalized range state, and provides the matching probability layout.
    unsafe {
        BenchDecode(
            output.as_mut_ptr(),
            output.len(),
            probs.as_mut_ptr(),
            probs.len() as u32,
            input.as_ptr(),
            limit,
            props.as_ptr(),
            state,
        )
    }
}

/// The hashes must specify valid backward distances in a single cyclic span.
/// The input must provide one full match of lookahead, and the output must have
/// room for the worst-case result.
pub unsafe fn search(
    data: &[u8],
    hashes: &[u32],
    offset: usize,
    tree: &mut [[u32; 2]],
    words: &mut [u32],
) -> usize {
    use match_finder::{CUT, MATCH_LEN, MIN_LEN, WINDOW};
    let mut new_pos = 0;
    let out = words.as_mut_ptr();
    // The fixture provides valid backward distances, one full match of lookahead,
    // and room for the worst-case output. Each call stays within one cyclic span.
    let end = unsafe {
        GetMatchesSpecN_2(
            data.as_ptr().add(offset + MATCH_LEN - 1),
            WINDOW + offset,
            data.as_ptr().add(offset),
            tree.as_mut_ptr().cast(),
            CUT as u32,
            out,
            MIN_LEN,
            hashes.as_ptr(),
            out.add(words.len()),
            hashes.as_ptr().add(hashes.len()),
            offset % WINDOW,
            WINDOW as u32,
            &mut new_pos,
        )
    };
    assert!(!end.is_null(), "assembly match finder rejected its fixture");
    assert_eq!(new_pos as usize, WINDOW + offset + hashes.len());
    // On success GetMatchesSpecN_2 returns a pointer within the output buffer.
    unsafe { end.offset_from(out) as usize }
}
