// Multithreaded decoder, by Igor Pavlov. Public domain.

use std::{
    collections::VecDeque,
    mem::size_of,
    ops::{Deref, DerefMut},
    panic::{self, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex, MutexGuard,
    },
    thread::{self, Scope},
};

use crate::{
    streams::{seq_read_max, CompressProgress, SeqInStream},
    sz_alloc::SzAllocator,
    sz_types::{SRes, SZ_ERROR_FAIL, SZ_ERROR_MEM, SZ_ERROR_PROGRESS, SZ_ERROR_THREAD, SZ_OK},
};

pub(crate) const THREADS_MAX: usize = 32;
const LINK_DATA_OFFSET: usize = 4 * size_of::<usize>();
const PROGRESS_STEP: u64 = 1;
#[cfg(windows)]
const WORKER_STACK_STEP: usize = 128;

macro_rules! mt_trace {
    ($($format:tt)*) => {
        #[cfg(feature = "mt-dec-debug-info")]
        {
            use std::io::Write;
            let _ = write!(std::io::stdout().lock(), $($format)*);
        }
    };
}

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
        context: &mut WriteContext<'_, '_, '_, A>,
        coder_index: usize,
        need_write: bool,
        src: Option<&[u8]>,
        need_continue: &mut bool,
        can_recode: &mut bool,
    ) -> SRes;
}

struct ProgressState<'a> {
    callback: Option<&'a mut (dyn CompressProgress + Send + 'a)>,
    result: SRes,
    total_in_size: u64,
    total_out_size: u64,
    interrupt_index: Option<u64>,
}

impl ProgressState<'_> {
    fn report(&mut self) -> SRes {
        if self.result == SZ_OK {
            if let Some(callback) = self.callback.as_deref_mut() {
                if callback.progress(self.total_in_size, self.total_out_size) != SZ_OK {
                    self.result = SZ_ERROR_PROGRESS;
                }
            }
        }
        self.result
    }

    fn add(&mut self, in_size: u64, out_size: u64) -> SRes {
        self.total_in_size = self.total_in_size.wrapping_add(in_size);
        self.total_out_size = self.total_out_size.wrapping_add(out_size);
        self.report()
    }

    fn was_interrupted(&self, index: u64) -> bool {
        self.interrupt_index.is_some_and(|first| index > first)
    }
}

pub(crate) struct Progress<'a> {
    state: Mutex<ProgressState<'a>>,
}

impl<'a> Progress<'a> {
    pub(crate) fn new(callback: Option<&'a mut (dyn CompressProgress + Send + 'a)>) -> Self {
        Self {
            state: Mutex::new(ProgressState {
                callback,
                result: SZ_OK,
                total_in_size: 0,
                total_out_size: 0,
                interrupt_index: None,
            }),
        }
    }

    pub(crate) fn report(&self) -> SRes {
        self.state.lock().unwrap().report()
    }

    pub(crate) fn add(&self, in_size: u64, out_size: u64) -> SRes {
        self.state.lock().unwrap().add(in_size, out_size)
    }

    pub(crate) fn error(&self) -> SRes {
        self.state.lock().unwrap().result
    }

    pub(crate) fn set_error(&self, result: SRes) {
        let mut state = self.state.lock().unwrap();
        if state.result == SZ_OK {
            state.result = result;
        }
    }

    fn error_for_block(&self, index: u64) -> (SRes, bool) {
        let state = self.state.lock().unwrap();
        (state.result, state.was_interrupted(index))
    }

    fn add_for_block(&self, in_size: u64, out_size: u64, index: u64) -> (SRes, bool) {
        let mut state = self.state.lock().unwrap();
        let result = state.add(in_size, out_size);
        (result, state.was_interrupted(index))
    }

    fn interrupt_from_block(&self, index: u64) {
        let mut state = self.state.lock().unwrap();
        if state.interrupt_index.map_or(true, |first| index < first) {
            state.interrupt_index = Some(index);
        }
    }

    fn has_callback(&self) -> bool {
        self.state.lock().unwrap().callback.is_some()
    }

    fn set_in_size(&self, total_in_size: u64) {
        self.state.lock().unwrap().total_in_size = total_in_size;
    }
}

#[derive(Default)]
pub(crate) struct CrossBuffer {
    allocation: Option<Vec<u8>>,
}

impl CrossBuffer {
    fn ensure(&mut self, in_buffer_size: usize, alloc: &impl SzAllocator) -> bool {
        if self.allocation.is_none() {
            let Some(size) = LINK_DATA_OFFSET.checked_add(in_buffer_size) else {
                return false;
            };
            let Some(mut allocation) = alloc.alloc(size) else {
                return false;
            };
            allocation.resize(size, 0);
            self.allocation = Some(allocation);
        }
        true
    }

    fn free(&mut self, alloc: &impl SzAllocator) {
        if self.allocation.is_some() {
            alloc.free(self.allocation.take());
        }
    }
}

impl Deref for CrossBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match &self.allocation {
            Some(allocation) => &allocation[LINK_DATA_OFFSET..],
            None => &[],
        }
    }
}

impl DerefMut for CrossBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.allocation {
            Some(allocation) => &mut allocation[LINK_DATA_OFFSET..],
            None => &mut [],
        }
    }
}

pub(crate) struct WriteContext<'a, 'input, 'progress, A> {
    alloc: &'a A,
    progress: &'a Progress<'progress>,
    read: &'a Mutex<ReadState<'input>>,
    pub in_processed: u64,
}

impl<'a, 'input, A: SzAllocator> WriteContext<'a, 'input, '_, A> {
    pub(crate) fn read_state(&self) -> MutexGuard<'a, ReadState<'input>> {
        self.read.lock().unwrap()
    }

    pub(crate) fn ensure_cross_buffer(&self, read: &mut ReadState<'_>) -> bool {
        read.cross_buffer.ensure(read.in_buffer_size, self.alloc)
    }

    pub(crate) fn has_progress(&self) -> bool {
        self.progress.has_callback()
    }

    pub(crate) fn progress_add(&self, in_size: u64, out_size: u64) -> SRes {
        self.progress.add(in_size, out_size)
    }

    pub(crate) fn progress_single(&self) -> SRes {
        self.progress.report()
    }

    pub(crate) fn set_progress_in_size(&self, in_size: u64) {
        self.progress.set_in_size(in_size);
    }
}

#[derive(Default)]
struct InputBuffers {
    links: VecDeque<Vec<u8>>,
    first_size: usize,
    remaining: u64,
}

enum AfterEnd {
    Empty,
    Link { index: usize, offset: usize, end: usize },
    Cross,
}

struct BlockRead {
    index: u64,
    result: SRes,
    was_interrupted: bool,
    finish: bool,
    need_code: bool,
    need_write: bool,
    is_alloc_error: bool,
    overflow: bool,
    can_create_new_thread: bool,
    first_size: usize,
    total_size: u64,
    after_end: AfterEnd,
}

struct BlockCode {
    result: SRes,
    threading_result: SRes,
    in_pos: u64,
    out_pos: u64,
    in_previous: u64,
    out_previous: u64,
}

impl BlockCode {
    fn new(result: SRes) -> Self {
        Self {
            result,
            threading_result: SZ_OK,
            in_pos: 0,
            out_pos: 0,
            in_previous: 0,
            out_previous: 0,
        }
    }

    fn code<A: SzAllocator, F: Callbacks<A>>(
        &mut self,
        block: &mut BlockRead,
        buffers: &InputBuffers,
        coder: &mut F::Coder,
        callbacks: &F,
        progress: &Progress<'_>,
        in_buffer_size: usize,
    ) {
        let mut link_index = 0;
        loop {
            let size = if link_index == 0 {
                block.first_size
            } else {
                (in_buffer_size as u64).min(block.total_size.wrapping_sub(self.in_pos)) as usize
            };
            self.in_pos = self.in_pos.wrapping_add(size as u64);
            let mut stop = true;
            self.result = callbacks.code(
                coder,
                &buffers.payload(link_index)[..size],
                self.in_pos == block.total_size,
                &mut self.in_pos,
                &mut self.out_pos,
                &mut stop,
            );
            if self.result != SZ_OK {
                mt_trace!("\nCode Interrupt error = {:x}\n", self.result as u32);
                progress.interrupt_from_block(block.index);
                break;
            }
            if stop || self.in_pos == block.total_size {
                break;
            }

            let in_delta = self.in_pos.wrapping_sub(self.in_previous);
            let out_delta = self.out_pos.wrapping_sub(self.out_previous);
            if in_delta >= PROGRESS_STEP || out_delta >= PROGRESS_STEP {
                (block.result, block.was_interrupted) =
                    progress.add_for_block(in_delta, out_delta, block.index);
                if block.result != SZ_OK || block.was_interrupted {
                    break;
                }
                self.in_previous = self.in_pos;
                self.out_previous = self.out_pos;
            }
            link_index += 1;
        }
    }
}

#[derive(Default)]
struct WriteState {
    in_processed: u64,
    code_result: SRes,
    threading_result: SRes,
    was_interrupted: bool,
    is_alloc_error: bool,
    overflow: bool,
    filled_thread_start: usize,
    filled_threads: usize,
}

impl WriteState {
    fn write_block<A: SzAllocator, F: Callbacks<A>>(
        &mut self,
        block: &mut BlockRead,
        code: &mut BlockCode,
        slot: &mut WorkerState<F::Coder>,
        coder_index: usize,
        callbacks: &F,
        progress: &Progress<'_>,
        read: &Mutex<ReadState<'_>>,
        alloc: &A,
    ) -> bool {
        let mut is_error_mode = false;
        let mut can_recode = true;
        let mut need_write_to_stream = block.need_write;

        if self.was_interrupted {
            block.was_interrupted = true;
        } else {
            if code.result != SZ_OK {
                self.was_interrupted = true;
                self.code_result = code.result;
                if code.result == SZ_ERROR_MEM {
                    block.is_alloc_error = true;
                }
            }
            if code.threading_result != SZ_OK {
                self.was_interrupted = true;
                self.threading_result = code.threading_result;
                need_write_to_stream = false;
            }
            if block.is_alloc_error {
                self.was_interrupted = true;
                self.is_alloc_error = true;
                need_write_to_stream = false;
            }
            if block.overflow {
                self.was_interrupted = true;
                self.overflow = true;
                need_write_to_stream = false;
            }
        }

        if block.need_code {
            if block.was_interrupted {
                code.in_pos = 0;
                code.out_pos = 0;
            }
            let in_delta = code.in_pos.wrapping_sub(code.in_previous);
            let out_delta = code.out_pos.wrapping_sub(code.out_previous);
            block.result = progress.add(in_delta, out_delta);
        }

        let mut need_continue = !block.finish;
        if block.need_write {
            let after_end = match block.after_end {
                AfterEnd::Empty => Some(&[][..]),
                AfterEnd::Link { index, offset, end } => Some(&slot.buffers.payload(index)[offset..end]),
                AfterEnd::Cross => None,
            };
            #[cfg(feature = "mt-dec-debug-info")]
            let after_end_size = match after_end {
                Some(data) => data.len(),
                None => {
                    let state = read.lock().unwrap();
                    state.cross_end - state.cross_start
                }
            };
            mt_trace!("\n--Write afterSize = {}\n", after_end_size as i32);
            let mut context = WriteContext { alloc, progress, read, in_processed: self.in_processed };
            block.result = callbacks.write(
                slot.coder.as_mut().unwrap(),
                &mut context,
                coder_index,
                block.result == SZ_OK && need_write_to_stream && !block.was_interrupted,
                after_end,
                &mut need_continue,
                &mut can_recode,
            );
            self.in_processed = context.in_processed;
            mt_trace!("\nAfter Write needContinue = {}\n", u8::from(need_continue));
            mt_trace!("\nprocessed = {}\n", self.in_processed as i32);
            if block.result != SZ_OK {
                mt_trace!("\nWrite error = {}\n", block.result);
                is_error_mode = true;
                self.was_interrupted = true;
            }
            if block.result != SZ_OK || (!need_continue && !block.finish) {
                mt_trace!("\nWrite Interrupt error = {:x}\n", block.result as u32);
                progress.interrupt_from_block(block.index);
            }
        }

        if can_recode
            && (!block.need_code || block.result != SZ_OK || self.was_interrupted
                || code.result != SZ_OK || block.was_interrupted || self.filled_threads != 0
                || is_error_mode)
        {
            if self.filled_threads == 0 {
                self.filled_thread_start = coder_index;
            }
            if block.total_size != 0 || !block.finish {
                slot.buffers.first_size = block.first_size;
                slot.buffers.remaining = block.total_size;
                self.filled_threads += 1;
            }
            mt_trace!("\np->numFilledThreads = {}\n", self.filled_threads as i32);
            mt_trace!("p->filledThreadStart = {}\n", self.filled_thread_start as i32);
        }
        need_continue
    }
}

struct WorkerState<C> {
    coder: Option<C>,
    buffers: InputBuffers,
}

#[derive(Default)]
struct Event {
    signaled: Mutex<bool>,
    ready: Condvar,
}

impl Event {
    fn reset(&self) {
        *self.signaled.lock().unwrap() = false;
    }

    fn signal(&self) {
        *self.signaled.lock().unwrap() = true;
        self.ready.notify_one();
    }

    fn wait(&self, exit: &AtomicBool) {
        let signaled = self.signaled.lock().unwrap();
        let mut signaled = self
            .ready
            .wait_while(signaled, |signaled| !*signaled && !exit.load(Ordering::Acquire))
            .unwrap();
        *signaled = false;
    }
}

#[derive(Default)]
struct WorkerEvents {
    can_read: Event,
    can_write: Event,
}

impl WorkerEvents {
    fn reset(&self) {
        self.can_write.reset();
        self.can_read.reset();
    }
}

struct Run<'a, 'input, 'progress, A: SzAllocator, F: Callbacks<A>> {
    alloc: &'a A,
    callbacks: &'a F,
    input_buffer_size: usize,
    workers: [Mutex<WorkerState<F::Coder>>; THREADS_MAX],
    events: &'a [WorkerEvents; THREADS_MAX],
    read: Mutex<ReadState<'input>>,
    write: Mutex<WriteState>,
    progress: Progress<'progress>,
    exit: AtomicBool,
}

impl<A: SzAllocator + Sync, F: Callbacks<A>> Run<'_, '_, '_, A, F> {
    fn stop(&self) {
        self.exit.store(true, Ordering::Release);
        for worker in self.events {
            worker.can_read.signal();
            worker.can_write.signal();
        }
    }

    fn worker<'scope, 'env: 'scope>(&'scope self, scope: &'scope Scope<'scope, 'env>, index: usize) {
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            #[cfg(windows)]
            self.worker_windows(scope, index);
            #[cfg(not(windows))]
            self.worker_loop(scope, index);
        }));
        if let Err(payload) = result {
            self.stop();
            panic::resume_unwind(payload);
        }
    }

    #[cfg(windows)]
    fn worker_windows<'scope, 'env: 'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, 'env>,
        index: usize,
    ) {
        match index {
            0 => self.worker_loop(scope, index),
            1 => self.worker_with_padding::<1>(scope),
            2 => self.worker_with_padding::<2>(scope),
            3 => self.worker_with_padding::<3>(scope),
            4 => self.worker_with_padding::<4>(scope),
            5 => self.worker_with_padding::<5>(scope),
            6 => self.worker_with_padding::<6>(scope),
            7 => self.worker_with_padding::<7>(scope),
            8 => self.worker_with_padding::<8>(scope),
            9 => self.worker_with_padding::<9>(scope),
            10 => self.worker_with_padding::<10>(scope),
            11 => self.worker_with_padding::<11>(scope),
            12 => self.worker_with_padding::<12>(scope),
            13 => self.worker_with_padding::<13>(scope),
            14 => self.worker_with_padding::<14>(scope),
            15 => self.worker_with_padding::<15>(scope),
            16 => self.worker_with_padding::<16>(scope),
            17 => self.worker_with_padding::<17>(scope),
            18 => self.worker_with_padding::<18>(scope),
            19 => self.worker_with_padding::<19>(scope),
            20 => self.worker_with_padding::<20>(scope),
            21 => self.worker_with_padding::<21>(scope),
            22 => self.worker_with_padding::<22>(scope),
            23 => self.worker_with_padding::<23>(scope),
            24 => self.worker_with_padding::<24>(scope),
            25 => self.worker_with_padding::<25>(scope),
            26 => self.worker_with_padding::<26>(scope),
            27 => self.worker_with_padding::<27>(scope),
            28 => self.worker_with_padding::<28>(scope),
            29 => self.worker_with_padding::<29>(scope),
            30 => self.worker_with_padding::<30>(scope),
            31 => self.worker_with_padding::<31>(scope),
            _ => unreachable!(),
        }
    }

    #[cfg(windows)]
    #[inline(never)]
    fn worker_with_padding<'scope, 'env: 'scope, const INDEX: usize>(
        &'scope self,
        scope: &'scope Scope<'scope, 'env>,
    ) {
        // Keep the per-worker padding live for the entire worker loop.
        let mut padding = [[0u8; WORKER_STACK_STEP]; INDEX];
        let padding = std::hint::black_box(&mut padding);
        self.worker_loop(scope, INDEX);
        std::hint::black_box(padding);
    }

    fn worker_loop<'scope, 'env: 'scope>(&'scope self, scope: &'scope Scope<'scope, 'env>, index: usize) {
        mt_trace!("\nMtDec_ThreadFunc2 {}\n", index as i32);
        let worker = &self.events[index];
        let mut slot = self.workers[index].lock().unwrap();
        loop {
            mt_trace!("\n=============== Event_Wait(&t->canRead) {}\n", index as i32);
            worker.can_read.wait(&self.exit);
            if self.exit.load(Ordering::Acquire) {
                return;
            }
            mt_trace!("\nafter Event_Wait(&t->canRead) {}\n", index as i32);

            let WorkerState { coder, buffers } = &mut *slot;
            let mut read = self.read.lock().unwrap();
            let mut block = read.read_block(buffers, coder, self.callbacks, &self.progress, self.alloc);
            let mut pre_code_result = SZ_OK;
            if block.result == SZ_OK && block.need_code && !block.was_interrupted {
                pre_code_result = self.callbacks.pre_code(coder.as_mut().unwrap());
                if pre_code_result != SZ_OK {
                    block.need_code = false;
                    block.finish = true;
                }
            }
            if block.result != SZ_OK || block.was_interrupted {
                block.finish = true;
            }

            let mut code = BlockCode::new(pre_code_result);
            if !block.finish && read.started_threads < read.started_threads_limit && block.can_create_new_thread {
                let new_index = read.started_threads;
                self.events[new_index].reset();
                match thread::Builder::new().spawn_scoped(scope, move || self.worker(scope, new_index)) {
                    Ok(_) => read.started_threads += 1,
                    Err(error) => {
                        mt_trace!("\nERROR: numStartedThreads={}\n", read.started_threads as i32);
                        if read.started_threads == 1 {
                            block.finish = true;
                            block.need_code = false;
                            code.threading_result = thread_error(error);
                        } else {
                            read.started_threads_limit = read.started_threads;
                        }
                    }
                }
            }

            let next_worker = if block.finish {
                None
            } else {
                Some(&self.events[(index + 1) % read.started_threads])
            };
            drop(read);
            if let Some(next) = next_worker {
                next.can_read.signal();
            }

            if block.result == SZ_OK && block.need_code && code.result == SZ_OK {
                code.code(
                    &mut block,
                    buffers,
                    coder.as_mut().unwrap(),
                    self.callbacks,
                    &self.progress,
                    self.input_buffer_size,
                );
            }

            worker.can_write.wait(&self.exit);
            if self.exit.load(Ordering::Acquire) {
                return;
            }
            let need_continue = self.write.lock().unwrap().write_block(
                &mut block,
                &mut code,
                &mut slot,
                index,
                self.callbacks,
                &self.progress,
                &self.read,
                self.alloc,
            );

            if let Some(next) = next_worker {
                next.can_write.signal();
            } else if need_continue {
                self.events[0].can_write.signal();
                self.events[0].can_read.signal();
            } else {
                self.stop();
                return;
            }
        }
    }
}

fn thread_error(error: std::io::Error) -> SRes {
    let Some(code) = error.raw_os_error() else {
        return SZ_ERROR_THREAD;
    };
    if code <= 0 {
        return code;
    }
    let facility = if cfg!(windows) { 7 } else { 0x800 };
    (0x8000_0000 | (facility << 16) | (code as u32 & 0xffff)) as SRes
}

pub(crate) struct ReadState<'a> {
    pub input: &'a mut (dyn SeqInStream + Send + 'a),
    pub in_buffer_size: usize,
    pub read_processed: u64,
    pub read_was_finished: bool,
    pub read_res: SRes,
    pub cross_buffer: CrossBuffer,
    pub cross_start: usize,
    pub cross_end: usize,
    next_block_index: u64,
    started_threads: usize,
    started_threads_limit: usize,
}

impl ReadState<'_> {
    fn read_block<A: SzAllocator, F: Callbacks<A>>(
        &mut self,
        buffers: &mut InputBuffers,
        coder: &mut Option<F::Coder>,
        callbacks: &F,
        progress: &Progress<'_>,
        alloc: &A,
    ) -> BlockRead {
        let index = self.next_block_index;
        self.next_block_index = self.next_block_index.wrapping_add(1);
        let (result, was_interrupted) = progress.add_for_block(0, 0, index);
        let mut block = BlockRead {
            index,
            result,
            was_interrupted,
            finish: self.read_was_finished,
            need_code: false,
            need_write: false,
            is_alloc_error: false,
            overflow: false,
            can_create_new_thread: false,
            first_size: 0,
            total_size: 0,
            after_end: AfterEnd::Empty,
        };
        if result != SZ_OK || was_interrupted {
            return block;
        }

        let mut link_index = 0;
        let mut previous_size = 0;
        let mut cross_size = self.cross_end - self.cross_start;
        mt_trace!("\ncrossSize = {}\n", cross_size as i32);
        loop {
            if !buffers.ensure_link(link_index, self.in_buffer_size, alloc) {
                block.finish = true;
                block.is_alloc_error = true;
                break;
            }

            let data = buffers.payload_mut(link_index);
            let mut size;
            if cross_size != 0 {
                size = cross_size;
                block.first_size = cross_size;
                block.total_size = cross_size as u64;
                mt_trace!(
                    "\ncross : crossStart = {:7}  crossEnd = {:7} finish = {:1}",
                    self.cross_start as i32, self.cross_end as i32, u8::from(block.finish)
                );
            } else {
                size = self.in_buffer_size;
                let result = seq_read_max(&mut *self.input, data, &mut size);
                if link_index == 0 {
                    block.first_size = size;
                }
                block.total_size = block.total_size.wrapping_add(size as u64);
                self.read_processed = self.read_processed.wrapping_add(size as u64);
                block.finish = size != self.in_buffer_size;
                if result != SZ_OK {
                    self.read_res = result;
                    block.finish = true;
                }
                if block.finish {
                    self.read_was_finished = true;
                }

                if block.total_size.wrapping_sub(previous_size) >= PROGRESS_STEP {
                    (block.result, block.was_interrupted) = progress.add_for_block(0, 0, index);
                    if block.result != SZ_OK || block.was_interrupted {
                        break;
                    }
                    previous_size = block.total_size;
                }
            }

            let mut parse = ParseInfo {
                start_call: link_index == 0,
                src: if cross_size == 0 {
                    &data[..size]
                } else {
                    &self.cross_buffer[self.cross_start..self.cross_end]
                },
                src_size: size,
                src_finished: block.finish,
                state: ParseState::Continue,
                can_create_new_thread: true,
                out_pos: 0,
            };
            mt_trace!("\nParse size = {}\n", size as i32);
            callbacks.parse(
                coder.get_or_insert_with(|| callbacks.create_coder()),
                &mut parse,
                self.started_threads as u32,
            );
            mt_trace!(
                "   Parse processed = {}, state = {} \n",
                parse.src_size as i32, parse.state as u8
            );
            block.need_write = true;
            block.can_create_new_thread = parse.can_create_new_thread;
            if parse.state == ParseState::Overflow {
                block.finish = true;
                block.overflow = true;
                mt_trace!("\n Overflow");
                mt_trace!("\n inDataSize = {}", block.total_size as i32);
                if cross_size != 0 {
                    data[..size].copy_from_slice(&self.cross_buffer[self.cross_start..self.cross_end]);
                }
                self.cross_start = 0;
                self.cross_end = 0;
                break;
            }
            let consumed = parse.src_size;
            let state = parse.state;
            if cross_size != 0 {
                data[..consumed].copy_from_slice(
                    &self.cross_buffer[self.cross_start..self.cross_start + consumed],
                );
                self.cross_start += consumed;
            }

            if state != ParseState::Continue || block.finish {
                if state == ParseState::End {
                    block.finish = true;
                }
                block.need_code = true;
                if consumed == size {
                    self.cross_start = 0;
                    self.cross_end = 0;
                    break;
                }
                if state == ParseState::End {
                    block.after_end = if cross_size != 0 {
                        AfterEnd::Cross
                    } else {
                        AfterEnd::Link { index: link_index, offset: consumed, end: size }
                    };
                    block.total_size = block.total_size.wrapping_sub((size - consumed) as u64);
                    if link_index == 0 {
                        block.first_size = consumed;
                    }
                    break;
                }
                if cross_size != 0 {
                    block.total_size = consumed as u64;
                } else {
                    if !self.cross_buffer.ensure(self.in_buffer_size, alloc) {
                        mt_trace!("\ncross alloc error error\n");
                        block.finish = true;
                        block.is_alloc_error = true;
                        break;
                    }
                    let tail_size = size - consumed;
                    block.total_size = block.total_size.wrapping_sub(tail_size as u64);
                    self.cross_buffer[..tail_size].copy_from_slice(&data[consumed..size]);
                    self.cross_start = 0;
                    self.cross_end = tail_size;
                }
                if link_index == 0 {
                    block.first_size = consumed;
                }
                block.finish = false;
                break;
            }

            if consumed != size {
                block.result = SZ_ERROR_FAIL;
                mt_trace!("\nfinished error SZ_ERROR_FAIL = {}\n", block.result);
                break;
            }
            link_index += 1;
            if cross_size != 0 {
                cross_size = 0;
                self.cross_start = 0;
                self.cross_end = 0;
            }
        }
        if block.result == SZ_OK {
            (block.result, block.was_interrupted) = progress.error_for_block(index);
        }
        block
    }
}

impl InputBuffers {
    fn ensure_link(&mut self, index: usize, in_buffer_size: usize, alloc: &impl SzAllocator) -> bool {
        if index == self.links.len() {
            let Some(size) = LINK_DATA_OFFSET.checked_add(in_buffer_size) else {
                return false;
            };
            if self.links.try_reserve(1).is_err() {
                return false;
            }
            let Some(mut allocation) = alloc.alloc(size) else {
                return false;
            };
            allocation.resize(size, 0);
            self.links.push_back(allocation);
        }
        true
    }

    fn payload(&self, index: usize) -> &[u8] {
        &self.links[index][LINK_DATA_OFFSET..]
    }

    fn payload_mut(&mut self, index: usize) -> &mut [u8] {
        &mut self.links[index][LINK_DATA_OFFSET..]
    }

    fn free(&mut self, alloc: &impl SzAllocator) {
        while let Some(link) = self.links.pop_front() {
            alloc.free(Some(link));
        }
        self.links = VecDeque::new();
    }
}

pub(crate) struct Decoder<C> {
    pub coders: [Option<C>; THREADS_MAX],
    pub in_processed: u64,
    pub read_processed: u64,
    pub read_res: SRes,
    pub read_was_finished: bool,
    pub progress_res: SRes,
    pub need_continue: bool,
    pub code_res: SRes,
    pub threading_error_res: SRes,
    pub was_interrupted: bool,
    pub is_alloc_error: bool,
    pub overflow: bool,
    in_buffer_size: usize,
    allocated_buffers_size: usize,
    started_threads: usize,
    filled_thread_start: usize,
    filled_threads: usize,
    cross_start: usize,
    cross_end: usize,
    cross_buffer: CrossBuffer,
    input_buffers: [InputBuffers; THREADS_MAX],
    events: [WorkerEvents; THREADS_MAX],
}

impl<C> Decoder<C> {
    pub(crate) fn new() -> Self {
        Self {
            coders: std::array::from_fn(|_| None),
            in_processed: 0,
            read_processed: 0,
            read_res: SZ_OK,
            read_was_finished: false,
            progress_res: SZ_OK,
            need_continue: false,
            code_res: SZ_OK,
            threading_error_res: SZ_OK,
            was_interrupted: false,
            is_alloc_error: false,
            overflow: false,
            in_buffer_size: 1 << 18,
            allocated_buffers_size: 0,
            started_threads: 0,
            filled_thread_start: 0,
            filled_threads: 0,
            cross_start: 0,
            cross_end: 0,
            cross_buffer: CrossBuffer::default(),
            input_buffers: std::array::from_fn(|_| InputBuffers::default()),
            events: std::array::from_fn(|_| WorkerEvents::default()),
        }
    }

    pub(crate) fn destruct(&mut self, alloc: &impl SzAllocator) {
        for buffers in &mut self.input_buffers {
            buffers.free(alloc);
        }
        self.cross_buffer.free(alloc);
    }

    pub(crate) fn code<A, F>(
        &mut self,
        in_buffer_size: usize,
        num_threads: u32,
        input: &mut (dyn SeqInStream + Send),
        progress: Option<&mut (dyn CompressProgress + Send)>,
        alloc: &A,
        callbacks: &F,
    ) -> SRes
    where
        A: SzAllocator + Sync,
        F: Callbacks<A, Coder = C>,
        C: Send,
    {
        if in_buffer_size != self.allocated_buffers_size {
            self.destruct(alloc);
            self.allocated_buffers_size = in_buffer_size;
        }
        self.in_buffer_size = in_buffer_size;
        let run = Run {
            alloc,
            callbacks,
            input_buffer_size: in_buffer_size,
            workers: std::array::from_fn(|index| {
                Mutex::new(WorkerState {
                    coder: self.coders[index].take(),
                    buffers: std::mem::take(&mut self.input_buffers[index]),
                })
            }),
            events: &self.events,
            read: Mutex::new(ReadState {
                input,
                in_buffer_size,
                read_processed: 0,
                read_was_finished: false,
                read_res: SZ_OK,
                cross_buffer: std::mem::take(&mut self.cross_buffer),
                cross_start: 0,
                cross_end: 0,
                next_block_index: 1,
                started_threads: 1,
                started_threads_limit: (num_threads as usize).min(THREADS_MAX),
            }),
            write: Mutex::new(WriteState::default()),
            progress: Progress::new(progress),
            exit: AtomicBool::new(false),
        };

        run.events[0].reset();
        run.events[0].can_write.signal();
        run.events[0].can_read.signal();
        thread::scope(|scope| run.worker(scope, 0));

        let read = run.read.into_inner().unwrap();
        let write = run.write.into_inner().unwrap();
        self.read_res = read.read_res;
        self.read_was_finished = read.read_was_finished;
        self.read_processed = read.read_processed;
        self.cross_buffer = read.cross_buffer;
        self.cross_start = read.cross_start;
        self.cross_end = read.cross_end;
        self.started_threads = read.started_threads;
        self.in_processed = write.in_processed;
        self.filled_thread_start = write.filled_thread_start;
        self.filled_threads = write.filled_threads;
        self.progress_res = run.progress.error();
        self.code_res = write.code_result;
        self.threading_error_res = write.threading_result;
        self.was_interrupted = write.was_interrupted;
        self.is_alloc_error = write.is_alloc_error;
        self.overflow = write.overflow;
        self.need_continue = self.is_alloc_error || self.threading_error_res != SZ_OK || self.overflow;
        for (index, worker) in run.workers.into_iter().enumerate() {
            let state = worker.into_inner().unwrap();
            self.coders[index] = state.coder;
            self.input_buffers[index] = state.buffers;
        }
        SZ_OK
    }

    pub(crate) fn prepare_read(&mut self, alloc: &impl SzAllocator) -> bool {
        if self.cross_start == self.cross_end {
            self.cross_buffer.free(alloc);
        }
        for (index, buffers) in self.input_buffers.iter_mut().enumerate() {
            let distance = if index >= self.filled_thread_start {
                index - self.filled_thread_start
            } else {
                index + self.started_threads - self.filled_thread_start
            };
            if index > self.started_threads || self.filled_threads <= distance {
                buffers.free(alloc);
            }
        }
        self.filled_threads != 0 || self.cross_start != self.cross_end
    }

    pub(crate) fn read_replay(
        &mut self,
        previous_size: usize,
        alloc: &impl SzAllocator,
    ) -> Option<&[u8]> {
        if self.filled_threads != 0 && previous_size != 0 {
            let buffers = &mut self.input_buffers[self.filled_thread_start];
            let link = buffers.links.pop_front().unwrap();
            alloc.free(Some(link));
            if buffers.remaining == 0 {
                buffers.free(alloc);
                self.filled_threads -= 1;
                if self.filled_threads != 0 {
                    self.filled_thread_start += 1;
                    if self.filled_thread_start == self.started_threads {
                        self.filled_thread_start = 0;
                    }
                }
            }
        }

        if self.filled_threads != 0 {
            let buffers = &mut self.input_buffers[self.filled_thread_start];
            let size = if buffers.first_size != 0 {
                std::mem::take(&mut buffers.first_size)
            } else {
                (self.in_buffer_size as u64).min(buffers.remaining) as usize
            };
            buffers.remaining -= size as u64;
            return Some(&buffers.payload(0)[..size]);
        }

        if self.cross_start != self.cross_end {
            let data = &self.cross_buffer[self.cross_start..self.cross_end];
            self.cross_start = 0;
            self.cross_end = 0;
            return Some(data);
        }
        self.cross_buffer.free(alloc);
        None
    }
}
