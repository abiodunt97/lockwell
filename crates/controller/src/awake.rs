//! Keeping the computer awake while a long operation runs.
//!
//! A protect or a restore of a large folder can take longer than the time after which an idle
//! computer goes to sleep. Sleep doesn't harm it (every step is journaled), but it stops the
//! work, and a share may be gone after it. Closing the lid or choosing Sleep still works.
//! Windows only. On macOS and Linux the operation goes on after the sleep.

/// Windows doesn't sleep by itself while this value lives. Made and dropped on the thread that
/// runs the operation, because Windows keeps the request per thread.
pub(crate) struct KeepAwake {
    /// Not `Send`: dropping it on another thread would leave the request in place.
    _this_thread: std::marker::PhantomData<*const ()>,
}

impl KeepAwake {
    pub(crate) fn new() -> Self {
        #[cfg(windows)]
        set(windows_sys::Win32::System::Power::ES_SYSTEM_REQUIRED);
        Self { _this_thread: std::marker::PhantomData }
    }
}

impl Drop for KeepAwake {
    fn drop(&mut self) {
        #[cfg(windows)]
        set(0);
    }
}

#[cfg(windows)]
fn set(state: u32) {
    use windows_sys::Win32::System::Power::{ES_CONTINUOUS, SetThreadExecutionState};
    // SAFETY: plain flags. A refusal (0) only means the computer may sleep as usual.
    if unsafe { SetThreadExecutionState(ES_CONTINUOUS | state) } == 0 {
        tracing::info!("the computer can't be kept awake for a long operation");
    }
}
