// Allocation functions for 7-Zip processing, by Igor Pavlov. Public domain.

#[cfg(feature = "sz-alloc-debug")]
use std::{
    io::Write,
    sync::atomic::{AtomicI32, Ordering},
};

pub trait SzAllocator {
    /// Returns an empty allocation with room for capacity items, or None on failure.
    fn alloc<T>(&self, capacity: usize) -> Option<Vec<T>>;

    fn free<T>(&self, allocation: Option<Vec<T>>);
}

pub struct SzAlloc<const TEMPORARY: bool>;

pub const SZ_ALLOC: SzAlloc<false> = SzAlloc;
pub const SZ_ALLOC_TEMP: SzAlloc<true> = SzAlloc;

#[cfg(feature = "sz-alloc-debug")]
static ALLOC_COUNT: AtomicI32 = AtomicI32::new(0);

#[cfg(feature = "sz-alloc-debug")]
static TEMP_COUNT: AtomicI32 = AtomicI32::new(0);

impl<const TEMPORARY: bool> SzAllocator for SzAlloc<TEMPORARY> {
    fn alloc<T>(&self, capacity: usize) -> Option<Vec<T>> {
        let size = capacity.checked_mul(std::mem::size_of::<T>())?;
        if size == 0 {
            return None;
        }

        #[cfg(feature = "sz-alloc-debug")]
        {
            let (label, counter) = if TEMPORARY {
                ("Alloc_temp", &TEMP_COUNT)
            } else {
                ("Alloc", &ALLOC_COUNT)
            };
            let mut stderr = std::io::stderr().lock();
            let count = counter.fetch_add(1, Ordering::Relaxed);
            let _ = write!(stderr, "\n{label} count = {count:10} : {:10} bytes; ", size as u32);
        }

        let mut allocation = Vec::new();
        allocation.try_reserve_exact(capacity).ok()?;
        Some(allocation)
    }

    fn free<T>(&self, allocation: Option<Vec<T>>) {
        #[cfg(feature = "sz-alloc-debug")]
        if allocation.is_some() {
            let (label, counter) = if TEMPORARY {
                ("Free_temp ", &TEMP_COUNT)
            } else {
                ("Free ", &ALLOC_COUNT)
            };
            let mut stderr = std::io::stderr().lock();
            let count = counter.fetch_sub(1, Ordering::Relaxed).wrapping_sub(1);
            let _ = write!(stderr, "\n{label} count = {count:10}");
        }

        drop(allocation);
    }
}
