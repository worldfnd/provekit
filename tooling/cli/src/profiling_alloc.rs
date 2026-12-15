use std::{
    alloc::{GlobalAlloc, Layout},
    cell::Cell,
    sync::atomic::{AtomicIsize, AtomicUsize, Ordering},
};
#[cfg(feature = "tracy")]
use {std::sync::atomic::AtomicBool, tracing_tracy::client::sys as tracy_sys};

#[cfg(feature = "jemalloc")]
static BACKING: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
static BACKING: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(not(any(feature = "jemalloc", feature = "mimalloc")))]
static BACKING: std::alloc::System = std::alloc::System;

/// A thread adds its counts to the shared totals once they reach one of these.
/// The totals are one cache line, so threads that updated it on every
/// allocation would mostly wait for each other.
const FLUSH_BYTES: isize = 1 << 20;
const FLUSH_COUNT: usize = 1 << 12;

thread_local! {
    /// The bytes and allocations this thread has not yet added to the totals.
    static PENDING: Cell<(isize, usize)> = const { Cell::new((0, 0)) };
}

/// Custom allocator that keeps track of statistics to see program memory
/// consumption.
///
/// The statistics are exact to within `FLUSH_BYTES` and `FLUSH_COUNT` for each
/// running thread.
pub struct ProfilingAllocator {
    /// Allocated bytes. Negative while a thread has reported freeing memory
    /// that another thread has not yet reported allocating.
    current: AtomicIsize,

    /// Maximum allocated bytes (reached so far)
    max: AtomicIsize,

    /// Number of allocations done
    count: AtomicUsize,

    /// Enable Tracy allocation profiling
    #[cfg(feature = "tracy")]
    tracy_enabled: AtomicBool,

    /// Stack depth to include in Tracy allocation profiling
    /// (only used if `tracy_enabled` is true)
    /// **Note.** This makes allocation very slow.
    #[cfg(feature = "tracy")]
    tracy_depth: AtomicUsize,
}

impl ProfilingAllocator {
    pub const fn new() -> Self {
        Self {
            current: AtomicIsize::new(0),
            max:     AtomicIsize::new(0),
            count:   AtomicUsize::new(0),

            #[cfg(feature = "tracy")]
            tracy_enabled:                           AtomicBool::new(false),
            #[cfg(feature = "tracy")]
            tracy_depth:                             AtomicUsize::new(0),
        }
    }

    pub fn current(&self) -> usize {
        self.flush(PENDING.take());
        self.current.load(Ordering::SeqCst).max(0) as usize
    }

    pub fn max(&self) -> usize {
        self.flush(PENDING.take());
        self.max.load(Ordering::SeqCst).max(0) as usize
    }

    pub fn reset_max(&self) -> usize {
        let current = self.current();
        self.max.store(current as isize, Ordering::SeqCst);
        current
    }

    pub fn count(&self) -> usize {
        self.flush(PENDING.take());
        self.count.load(Ordering::SeqCst)
    }

    /// Counts `bytes` more (or fewer) allocated bytes and `count` allocations.
    fn record(&self, bytes: isize, count: usize) {
        let pending = PENDING.get();
        let pending = (pending.0 + bytes, pending.1 + count);
        if pending.0.abs() < FLUSH_BYTES && pending.1 < FLUSH_COUNT {
            PENDING.set(pending);
        } else {
            PENDING.set((0, 0));
            self.flush(pending);
        }
    }

    /// Adds a thread's pending counts to the totals.
    fn flush(&self, (bytes, count): (isize, usize)) {
        let current = self.current.fetch_add(bytes, Ordering::SeqCst) + bytes;
        self.max.fetch_max(current, Ordering::SeqCst);
        self.count.fetch_add(count, Ordering::SeqCst);
    }

    #[cfg(feature = "tracy")]
    pub fn enable_tracy(&self, depth: usize) {
        self.tracy_enabled.store(true, Ordering::SeqCst);
        self.tracy_depth.store(depth, Ordering::SeqCst);
    }

    #[allow(unused_variables)] // Conditional compilation may not use all variables
    fn tracy_alloc(&self, size: usize, ptr: *mut u8) {
        // If Tracy profiling is enabled, report this allocation to Tracy.
        #[cfg(feature = "tracy")]
        if self.tracy_enabled.load(Ordering::SeqCst) {
            let depth = self.tracy_depth.load(Ordering::SeqCst);
            if depth == 0 {
                // If depth is 0, we don't capture any stack information
                unsafe {
                    tracy_sys::___tracy_emit_memory_alloc(ptr.cast(), size, 1);
                }
            } else {
                // Capture stack information up to `depth` frames
                unsafe {
                    tracy_sys::___tracy_emit_memory_alloc_callstack(
                        ptr.cast(),
                        size,
                        depth as i32,
                        1,
                    );
                }
            }
        }
    }

    #[allow(unused_variables)] // Conditional compilation may not use all variables
    fn tracy_dealloc(&self, ptr: *mut u8) {
        // If Tracy profiling is enabled, report this deallocation to Tracy.
        #[cfg(feature = "tracy")]
        if self.tracy_enabled.load(Ordering::SeqCst) {
            let depth = self.tracy_depth.load(Ordering::SeqCst);
            if depth == 0 {
                // If depth is 0, we don't capture any stack information
                unsafe {
                    tracy_sys::___tracy_emit_memory_free(ptr.cast(), 1);
                }
            } else {
                // Capture stack information up to `depth` frames
                unsafe {
                    tracy_sys::___tracy_emit_memory_free_callstack(ptr.cast(), depth as i32, 1);
                }
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for ProfilingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = BACKING.alloc(layout);
        self.record(layout.size() as isize, 1);
        self.tracy_alloc(layout.size(), ptr);
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record(-(layout.size() as isize), 0);
        self.tracy_dealloc(ptr);
        BACKING.dealloc(ptr, layout);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = BACKING.alloc_zeroed(layout);
        self.record(layout.size() as isize, 1);
        self.tracy_alloc(layout.size(), ptr);
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, old_layout: Layout, new_size: usize) -> *mut u8 {
        self.tracy_dealloc(ptr);
        let ptr = BACKING.realloc(ptr, old_layout, new_size);
        let grown = new_size as isize - old_layout.size() as isize;
        self.record(grown, usize::from(grown > 0));
        self.tracy_alloc(new_size, ptr);
        ptr
    }
}
