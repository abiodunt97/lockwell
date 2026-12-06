//! The reminder check compares a reminder with the password after Unicode NFC
//! normalisation and without case (architecture section 6: no normalised copy of a password
//! is left behind unwiped). This test binary has its own allocator, which looks at every
//! block before it's freed. A normalised password growing in a `String` would leave its
//! earlier, shorter buffers behind as freed blocks that still hold it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

use lockwell_core::Secret;
use lockwell_operations::reminder::check_reminder;

/// The start of the password below as the check folds it (lowercase). The password itself
/// is uppercase, so its own bytes never match.
const FOLDED: &[u8] = b"qzxjvkwb";
const PASSWORD: &str = "QZXJVKWB SYNTHETIC REMINDER PASSWORD";

static WATCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicBool = AtomicBool::new(false);

struct Scanning;

unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::Relaxed) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes until it's freed below.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(FOLDED.len()).any(|window| window == FOLDED) {
                FOUND.store(true, Ordering::Relaxed);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Through alloc and dealloc, so the block a reallocation gives up is looked at too.
        // SAFETY: the caller's layout is valid, and a new size keeps its alignment valid.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new = unsafe { self.alloc(new_layout) };
        if !new.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

#[test]
fn the_reminder_check_leaves_no_unwiped_normalised_password() {
    let password = Secret::from_string(PASSWORD.to_string());
    WATCHING.store(true, Ordering::Relaxed);
    let checked = check_reminder(Some("the street I grew up on"), &password);
    WATCHING.store(false, Ordering::Relaxed);
    assert_eq!(checked.unwrap().as_deref(), Some("the street I grew up on"));
    assert!(!FOUND.load(Ordering::Relaxed), "a freed block still held the normalised password");
}
