// LZMA2 decoder, by Igor Pavlov. Public domain.

#[cfg(feature = "lzma2-debug-info")]
use std::io::Write;

use crate::{
    lzma_dec::{Decoder, FinishMode, Status, PROPS_SIZE},
    sz_alloc::SzAllocator,
    sz_types::{SRes, SZ_ERROR_DATA, SZ_ERROR_INPUT_EOF, SZ_ERROR_UNSUPPORTED, SZ_OK},
};

const COPY_RESET_DIC: u8 = 1;
const LCLP_MAX: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Control,
    Unpack0,
    Unpack1,
    Pack0,
    Pack1,
    Prop,
    Data,
    DataCont,
    Finished,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ParseStatus {
    NotSpecified = 0,
    FinishedWithMark = 1,
    NotFinished = 2,
    NeedsMoreInput = 3,
    NewBlock = 5,
    NewChunk = 6,
}

pub struct Decoder2<D = Vec<u8>> {
    state: State,
    control: u8,
    need_init_level: u8,
    extra_mode: bool,
    pack_size: u32,
    pub unpack_size: u32,
    pub decoder: Decoder<D>,
}

fn old_properties(prop: u8) -> Option<[u8; PROPS_SIZE]> {
    if prop > 40 {
        return None;
    }
    let dic_size = if prop == 40 {
        u32::MAX
    } else {
        (2 | u32::from(prop & 1)) << (prop / 2 + 11)
    };
    let [a, b, c, d] = dic_size.to_le_bytes();
    Some([LCLP_MAX, a, b, c, d])
}

impl<D> Decoder2<D> {
    pub(crate) fn replace_dictionary<E>(self, dictionary: E) -> (Decoder2<E>, D) {
        let (decoder, previous) = self.decoder.replace_dictionary(dictionary);
        (
            Decoder2 {
                state: self.state,
                control: self.control,
                need_init_level: self.need_init_level,
                extra_mode: self.extra_mode,
                pack_size: self.pack_size,
                unpack_size: self.unpack_size,
                decoder,
            },
            previous,
        )
    }

    pub fn with_dictionary(dictionary: D) -> Self {
        Self {
            state: State::Control,
            control: 0,
            need_init_level: 0xe0,
            extra_mode: false,
            pack_size: 0,
            unpack_size: 0,
            decoder: Decoder::with_dictionary(dictionary),
        }
    }

    pub fn free_probs(&mut self, alloc: &impl SzAllocator) {
        self.decoder.free_probs(alloc);
    }

    pub fn allocate_probs(&mut self, prop: u8, alloc: &impl SzAllocator) -> SRes {
        let Some(props) = old_properties(prop) else {
            return SZ_ERROR_UNSUPPORTED;
        };
        self.decoder.allocate_probs(&props, alloc)
    }

    pub fn init(&mut self) {
        self.state = State::Control;
        self.need_init_level = 0xe0;
        self.extra_mode = false;
        self.unpack_size = 0;
        self.decoder.init();
    }

    pub fn unpack_extra(&self) -> u32 {
        if self.extra_mode { self.unpack_size } else { 0 }
    }

    fn uncompressed(&self) -> bool {
        self.control & 0x80 == 0
    }

    fn update_state(&mut self, byte: u8) -> State {
        match self.state {
            State::Control => {
                self.extra_mode = false;
                self.control = byte;
                #[cfg(feature = "lzma2-debug-info")]
                let _ = write!(std::io::stdout(), "\n {:8X} {byte:02X}", self.decoder.dic_pos as u32);

                if byte == 0 {
                    return State::Finished;
                }
                if self.uncompressed() {
                    if byte == COPY_RESET_DIC {
                        self.need_init_level = 0xc0;
                    } else if byte > 2 || self.need_init_level == 0xe0 {
                        return State::Error;
                    }
                } else {
                    if byte < self.need_init_level {
                        return State::Error;
                    }
                    self.need_init_level = 0;
                    self.unpack_size = u32::from(byte & 0x1f) << 16;
                }
                State::Unpack0
            }
            State::Unpack0 => {
                self.unpack_size |= u32::from(byte) << 8;
                State::Unpack1
            }
            State::Unpack1 => {
                self.unpack_size |= u32::from(byte);
                self.unpack_size += 1;
                #[cfg(feature = "lzma2-debug-info")]
                let _ = write!(std::io::stdout(), " {:7}", self.unpack_size);
                if self.uncompressed() { State::Data } else { State::Pack0 }
            }
            State::Pack0 => {
                self.pack_size = u32::from(byte) << 8;
                State::Pack1
            }
            State::Pack1 => {
                self.pack_size |= u32::from(byte);
                self.pack_size += 1;
                #[cfg(feature = "lzma2-debug-info")]
                let _ = write!(std::io::stdout(), " {:5}", self.pack_size);
                if self.control & 0x40 != 0 { State::Prop } else { State::Data }
            }
            State::Prop => {
                if byte >= 9 * 5 * 5 {
                    return State::Error;
                }
                let lc = byte % 9;
                let byte = byte / 9;
                self.decoder.props.pb = byte / 5;
                let lp = byte % 5;
                if lc + lp > LCLP_MAX {
                    return State::Error;
                }
                self.decoder.props.lc = lc;
                self.decoder.props.lp = lp;
                State::Data
            }
            _ => State::Error,
        }
    }

    pub fn parse(
        &mut self,
        mut out_size: usize,
        src: &[u8],
        src_len: &mut usize,
        check_finish_block: bool,
    ) -> ParseStatus {
        let input = &src[..*src_len];
        *src_len = 0;

        while self.state != State::Error {
            if self.state == State::Finished {
                return ParseStatus::FinishedWithMark;
            }
            if out_size == 0 && !check_finish_block {
                return ParseStatus::NotFinished;
            }
            if !matches!(self.state, State::Data | State::DataCont) {
                if *src_len == input.len() {
                    return ParseStatus::NeedsMoreInput;
                }
                let byte = input[*src_len];
                *src_len += 1;
                self.state = self.update_state(byte);

                if self.state == State::Unpack0
                    && (self.control == COPY_RESET_DIC || self.control >= 0xe0)
                {
                    return ParseStatus::NewBlock;
                }
                if out_size == 0 && self.state != State::Finished {
                    return ParseStatus::NotFinished;
                }
                if self.state == State::Data {
                    return ParseStatus::NewChunk;
                }
                continue;
            }

            if out_size == 0 {
                return ParseStatus::NotFinished;
            }
            let remaining = input.len() - *src_len;
            if self.uncompressed() {
                if remaining == 0 {
                    return ParseStatus::NeedsMoreInput;
                }
                let count = remaining.min(self.unpack_size as usize).min(out_size);
                self.decoder.dic_pos = self.decoder.dic_pos.wrapping_add(count);
                *src_len += count;
                out_size -= count;
                self.unpack_size -= count as u32;
                self.state = if self.unpack_size == 0 { State::Control } else { State::DataCont };
            } else {
                self.extra_mode = true;
                if remaining == 0 {
                    if self.pack_size != 0 {
                        return ParseStatus::NeedsMoreInput;
                    }
                } else if self.state == State::Data {
                    self.state = State::DataCont;
                    if input[*src_len] != 0 {
                        *src_len += 1;
                        self.pack_size -= 1;
                        break;
                    }
                }

                let count = remaining.min(self.pack_size as usize);
                *src_len += count;
                self.pack_size -= count as u32;
                if self.pack_size == 0 {
                    let count = out_size.min(self.unpack_size as usize);
                    self.decoder.dic_pos = self.decoder.dic_pos.wrapping_add(count);
                    self.unpack_size -= count as u32;
                    out_size -= count;
                    if self.unpack_size == 0 {
                        self.state = State::Control;
                    }
                }
            }
        }

        self.state = State::Error;
        ParseStatus::NotSpecified
    }
}

impl Decoder2<Vec<u8>> {
    pub fn new() -> Self {
        Self::with_dictionary(Vec::new())
    }

    pub fn free(&mut self, alloc: &impl SzAllocator) {
        self.decoder.free(alloc);
    }

    pub fn allocate(&mut self, prop: u8, alloc: &impl SzAllocator) -> SRes {
        let Some(props) = old_properties(prop) else {
            return SZ_ERROR_UNSUPPORTED;
        };
        self.decoder.allocate(&props, alloc)
    }
}

impl<D: AsRef<[u8]> + AsMut<[u8]>> Decoder2<D> {
    pub fn decode_to_dic(
        &mut self,
        dic_limit: usize,
        src: &[u8],
        src_len: &mut usize,
        finish: FinishMode,
        status: &mut Status,
    ) -> SRes {
        let input = &src[..*src_len];
        *src_len = 0;
        *status = Status::NotSpecified;

        while self.state != State::Error {
            if self.state == State::Finished {
                *status = Status::FinishedWithMark;
                return SZ_OK;
            }

            let dic_pos = self.decoder.dic_pos;
            if dic_pos == dic_limit && finish == FinishMode::Any {
                *status = Status::NotFinished;
                return SZ_OK;
            }
            if !matches!(self.state, State::Data | State::DataCont) {
                if *src_len == input.len() {
                    *status = Status::NeedsMoreInput;
                    return SZ_OK;
                }
                let byte = input[*src_len];
                *src_len += 1;
                self.state = self.update_state(byte);
                if dic_pos == dic_limit && self.state != State::Finished {
                    break;
                }
                continue;
            }

            let remaining = &input[*src_len..];
            let mut out_size = dic_limit - dic_pos;
            let current_finish = if out_size >= self.unpack_size as usize {
                out_size = self.unpack_size as usize;
                FinishMode::End
            } else {
                FinishMode::Any
            };

            if self.uncompressed() {
                if remaining.is_empty() {
                    *status = Status::NeedsMoreInput;
                    return SZ_OK;
                }
                if self.state == State::Data {
                    self.decoder.init_dic_and_state(self.control == COPY_RESET_DIC, false);
                }
                let count = remaining.len().min(out_size);
                if count == 0 {
                    break;
                }

                self.decoder.dictionary.as_mut()[dic_pos..dic_pos + count]
                    .copy_from_slice(&remaining[..count]);
                self.decoder.dic_pos += count;
                if self.decoder.check_dic_size == 0
                    && self.decoder.props.dic_size.wrapping_sub(self.decoder.processed_pos) <= count as u32
                {
                    self.decoder.check_dic_size = self.decoder.props.dic_size;
                }
                self.decoder.processed_pos = self.decoder.processed_pos.wrapping_add(count as u32);

                *src_len += count;
                self.unpack_size -= count as u32;
                self.state = if self.unpack_size == 0 { State::Control } else { State::DataCont };
            } else {
                if self.state == State::Data {
                    self.decoder.init_dic_and_state(self.control >= 0xe0, self.control >= 0xa0);
                    self.state = State::DataCont;
                }

                let mut consumed = remaining.len().min(self.pack_size as usize);
                let result = self.decoder.decode_to_dic(
                    dic_pos + out_size, remaining, &mut consumed, current_finish, status,
                );
                *src_len += consumed;
                self.pack_size -= consumed as u32;
                let produced = self.decoder.dic_pos - dic_pos;
                self.unpack_size -= produced as u32;

                if result != SZ_OK {
                    break;
                }
                if *status == Status::NeedsMoreInput {
                    if self.pack_size == 0 {
                        break;
                    }
                    return SZ_OK;
                }
                if consumed == 0 && produced == 0 {
                    if *status != Status::MaybeFinishedWithoutMark
                        || self.unpack_size != 0 || self.pack_size != 0
                    {
                        break;
                    }
                    self.state = State::Control;
                }
                *status = Status::NotSpecified;
            }
        }

        *status = Status::NotSpecified;
        self.state = State::Error;
        SZ_ERROR_DATA
    }

    pub fn decode_to_buf(
        &mut self,
        dest: &mut [u8],
        dest_len: &mut usize,
        src: &[u8],
        src_len: &mut usize,
        finish: FinishMode,
        status: &mut Status,
    ) -> SRes {
        let output_size = *dest_len;
        let input_size = *src_len;
        *src_len = 0;
        *dest_len = 0;
        loop {
            let dic_size = self.decoder.dictionary.as_ref().len();
            if self.decoder.dic_pos == dic_size {
                self.decoder.dic_pos = 0;
            }
            let pos = self.decoder.dic_pos;
            let rem = output_size - *dest_len;
            let available = dic_size - pos;
            let (out_size, current_finish) = if available >= rem {
                (rem, finish)
            } else {
                (available, FinishMode::Any)
            };
            let mut consumed = input_size - *src_len;
            let result = self.decode_to_dic(pos + out_size, &src[*src_len..], &mut consumed, current_finish, status);
            *src_len += consumed;
            let produced = self.decoder.dic_pos - pos;
            dest[*dest_len..*dest_len + produced]
                .copy_from_slice(&self.decoder.dictionary.as_ref()[pos..self.decoder.dic_pos]);
            *dest_len += produced;
            if result != SZ_OK {
                return result;
            }
            if produced == 0 || *dest_len == output_size {
                return SZ_OK;
            }
        }
    }
}

pub fn decode(
    dest: &mut [u8],
    dest_len: &mut usize,
    src: &[u8],
    src_len: &mut usize,
    prop: u8,
    finish: FinishMode,
    status: &mut Status,
    alloc: &impl SzAllocator,
) -> SRes {
    let out_size = *dest_len;
    let in_size = *src_len;
    *dest_len = 0;
    *src_len = 0;
    *status = Status::NotSpecified;

    let mut decoder = Decoder2::with_dictionary(&mut dest[..out_size]);
    let result = decoder.allocate_probs(prop, alloc);
    if result != SZ_OK {
        return result;
    }
    decoder.init();
    *src_len = in_size;
    let mut result = decoder.decode_to_dic(out_size, src, src_len, finish, status);
    *dest_len = decoder.decoder.dic_pos;
    if result == SZ_OK && *status == Status::NeedsMoreInput {
        result = SZ_ERROR_INPUT_EOF;
    }
    decoder.free_probs(alloc);
    result
}
