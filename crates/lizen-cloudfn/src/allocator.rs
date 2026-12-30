//! Bounded allocator for `QuickJS` runtimes.
//!
//! `QuickJS` signals an allocation-limit failure by throwing an uncatchable
//! `InternalError`; when even that error object cannot be allocated it throws
//! the `JS_NULL` sentinel instead (see `JS_ThrowError2`). That sentinel is
//! indistinguishable from a script-level `throw null;` once the stack has
//! unwound. Enforcing the byte limit in the allocator itself lets the host
//! record a reliable "memory exhausted" flag for the current invocation.

#![allow(unsafe_code)]
// Every block is allocated with `ALLOC_ALIGN` (8-byte) alignment, so the
// header cast from the block base is always properly aligned.
#![allow(clippy::cast_ptr_alignment)]

use std::alloc::Layout;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rquickjs::allocator::Allocator;

/// All allocated memory has the same alignment as the largest value `QuickJS`
/// allocates (a `u64`).
const ALLOC_ALIGN: usize = std::mem::align_of::<u64>();
/// Header keeping the (rounded) usable size of each allocation.
const HEADER_SIZE: usize = ALLOC_ALIGN;

#[repr(C)]
#[derive(Copy, Clone)]
struct Header {
    size: usize,
}

fn round_size(size: usize) -> Option<usize> {
    size.checked_add(ALLOC_ALIGN - 1)
        .map(|rounded| rounded & !(ALLOC_ALIGN - 1))
}

/// Per-runtime allocator enforcing a hard byte limit.
pub(crate) struct TrackingAllocator {
    used: usize,
    limit: usize,
    exhausted: Arc<AtomicBool>,
}

impl TrackingAllocator {
    pub(crate) fn new(limit: usize, exhausted: Arc<AtomicBool>) -> Self {
        Self {
            used: 0,
            limit,
            exhausted,
        }
    }

    fn mark_exhausted(&self) {
        self.exhausted.store(true, Ordering::Release);
    }

    fn reserve(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Some(next) = self.used.checked_add(bytes) else {
            self.mark_exhausted();
            return false;
        };
        if next > self.limit {
            self.mark_exhausted();
            return false;
        }
        self.used = next;
        true
    }

    fn release(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }
}

unsafe impl Allocator for TrackingAllocator {
    fn alloc(&mut self, size: usize) -> *mut u8 {
        let Some(rounded) = round_size(size) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        let Some(total) = rounded.checked_add(HEADER_SIZE) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        let Ok(layout) = Layout::from_size_align(total, ALLOC_ALIGN) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        if !self.reserve(total) {
            return ptr::null_mut();
        }
        // SAFETY: `layout` has non-zero size and a valid alignment.
        let raw = unsafe { std::alloc::alloc(layout) };
        if raw.is_null() {
            self.release(total);
            self.mark_exhausted();
            return ptr::null_mut();
        }
        // SAFETY: the header fits in the first `HEADER_SIZE` bytes of the
        // allocation and `raw` is aligned to `ALLOC_ALIGN >= align_of::<Header>()`.
        unsafe { raw.cast::<Header>().write(Header { size: rounded }) };
        // SAFETY: `HEADER_SIZE` is within the allocated region.
        unsafe { raw.add(HEADER_SIZE) }
    }

    fn calloc(&mut self, count: usize, size: usize) -> *mut u8 {
        if count == 0 || size == 0 {
            return ptr::null_mut();
        }
        let Some(total) = count.checked_mul(size) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        let Some(rounded) = round_size(total) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        let ptr = self.alloc(total);
        if !ptr.is_null() {
            // SAFETY: `ptr` points to `rounded` writable payload bytes.
            unsafe { ptr::write_bytes(ptr, 0, rounded) };
        }
        ptr
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` was returned by `alloc`/`calloc`/`realloc` of this
        // allocator, so the header sits `HEADER_SIZE` bytes before it.
        let raw = unsafe { ptr.sub(HEADER_SIZE) };
        let header = unsafe { raw.cast::<Header>().read() };
        let total = header.size + HEADER_SIZE;
        // SAFETY: the layout matches the one used to allocate `raw`.
        let layout = unsafe { Layout::from_size_align_unchecked(total, ALLOC_ALIGN) };
        unsafe { std::alloc::dealloc(raw, layout) };
        self.release(total);
    }

    unsafe fn realloc(&mut self, ptr: *mut u8, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return self.alloc(new_size);
        }
        let Some(new_rounded) = round_size(new_size) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        let Some(new_total) = new_rounded.checked_add(HEADER_SIZE) else {
            self.mark_exhausted();
            return ptr::null_mut();
        };
        // SAFETY: `ptr` was returned by this allocator.
        let raw = unsafe { ptr.sub(HEADER_SIZE) };
        let header = unsafe { raw.cast::<Header>().read() };
        let old_total = header.size + HEADER_SIZE;
        let growing = new_total > old_total;
        if growing && !self.reserve(new_total - old_total) {
            return ptr::null_mut();
        }
        // SAFETY: `raw` and the layout are valid for this allocation.
        let old_layout = unsafe { Layout::from_size_align_unchecked(old_total, ALLOC_ALIGN) };
        let new_raw = unsafe { std::alloc::realloc(raw, old_layout, new_total) };
        if new_raw.is_null() {
            if growing {
                self.release(new_total - old_total);
            }
            self.mark_exhausted();
            return ptr::null_mut();
        }
        if !growing {
            self.release(old_total - new_total);
        }
        // SAFETY: `new_raw` is a valid allocation of `new_total` bytes.
        unsafe { new_raw.cast::<Header>().write(Header { size: new_rounded }) };
        unsafe { new_raw.add(HEADER_SIZE) }
    }

    unsafe fn usable_size(ptr: *mut u8) -> usize {
        if ptr.is_null() {
            return 0;
        }
        // SAFETY: non-null pointers passed here were returned by this
        // allocator and carry the size header.
        let raw = unsafe { ptr.sub(HEADER_SIZE) };
        unsafe { raw.cast::<Header>().read().size }
    }
}
