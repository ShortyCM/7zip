// Multithreaded decoder declarations, by Igor Pavlov. Public domain.

use crate::{sz_alloc::SzAllocator, sz_types::SRes};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseState {
    Continue,
    Overflow,
    New,
    End,
}

pub(crate) struct ParseInfo<'a> {
    pub start_call: bool,
    pub src: &'a [u8],
    pub src_size: usize,
    pub src_finished: bool,
    pub state: ParseState,
    pub can_create_new_thread: bool,
    pub out_pos: u64,
}

pub(crate) trait Callbacks<A: SzAllocator>: Sync {
    type Coder: Send;

    fn create_coder(&self) -> Self::Coder;

    fn parse(&self, coder: &mut Self::Coder, info: &mut ParseInfo<'_>, started_threads: u32);

    fn pre_code(&self, coder: &mut Self::Coder) -> SRes;

    fn code(
        &self,
        coder: &mut Self::Coder,
        src: &[u8],
        src_finished: bool,
        in_code_pos: &mut u64,
        out_code_pos: &mut u64,
        stop: &mut bool,
    ) -> SRes;

    /// A missing source indicates the pending range in the decoder's cross buffer.
    fn write(
        &self,
        coder: &mut Self::Coder,
        context: &mut WriteContext<'_, A>,
        coder_index: usize,
        need_write: bool,
        src: Option<&[u8]>,
        need_continue: &mut bool,
        can_recode: &mut bool,
    ) -> SRes;
}
