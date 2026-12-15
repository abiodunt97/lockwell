//! When the OS asks the controller to stop (plan sections 6.4 and 9.1).
//!
//! * macOS and Linux: SIGTERM (logout and shutdown send it to every process, and so does
//!   `kill`), SIGHUP and SIGINT (Ctrl-C when it runs in a terminal's foreground).
//! * Windows: Ctrl-C, Ctrl-Break and closing its console, the console's logoff and shutdown
//!   events, and `WM_QUERYENDSESSION` / `WM_ENDSESSION` to a hidden window. A process that
//!   loads `user32.dll`, as the controller does, gets the console's logoff and shutdown events
//!   only as a service, so the window is how an interactive logoff reaches it. Its
//!   `WM_ENDSESSION` waits while the controller locks, because Windows may end the process
//!   as soon as it returns.
//!
//! The server then locks every item it can and exits ([`crate::server`]). A source that can't
//! be set up is logged and left out: the controller still runs.
//!
//! Closing the console window of a foreground controller on Windows ([`CONSOLE_CLOSE`]) leaves
//! it about 5 seconds before Windows ends the process, however long its locks take. It locks
//! what it can in that time and keeps a notice for the rest, whose drives then close without
//! a clean lock once their files close. Nothing can make Windows wait longer. Stop a foreground
//! controller with Ctrl-C or `lockwell shutdown` instead.

use std::future::Future;
use std::pin::Pin;

/// What [`requested`] resolves with when the console window of the controller closes
/// (Windows only).
pub const CONSOLE_CLOSE: &str = "console close";
/// The reasons a logoff or a shutdown of Windows gives.
#[cfg(windows)]
const SESSION_END: [&str; 3] = ["logoff", "shutdown", "session end"];

/// True for a reason after which Windows ends the controller within about 5 seconds. Never on
/// macOS and Linux, which give more.
pub fn is_hurried(why: &str) -> bool {
    #[cfg(windows)]
    let session_end = SESSION_END.contains(&why);
    #[cfg(not(windows))]
    let session_end = false;
    session_end || why == CONSOLE_CLOSE
}

/// Resolves when the OS asks the controller to stop, with the name of what asked.
pub fn requested() -> Pin<Box<dyn Future<Output = &'static str> + Send>> {
    platform::requested()
}

#[cfg(unix)]
mod platform {
    use std::future::Future;
    use std::pin::Pin;

    use tokio::signal::unix::{Signal, SignalKind, signal};

    pub(super) fn requested() -> Pin<Box<dyn Future<Output = &'static str> + Send>> {
        let listen = |kind: SignalKind, name: &str| match signal(kind) {
            Ok(stream) => Some(stream),
            Err(error) => {
                tracing::warn!(os_error = error.raw_os_error(), signal = name, "a termination signal can't be watched");
                None
            }
        };
        let mut term = listen(SignalKind::terminate(), "SIGTERM");
        let mut hup = listen(SignalKind::hangup(), "SIGHUP");
        let mut int = listen(SignalKind::interrupt(), "SIGINT");
        Box::pin(async move {
            tokio::select! {
                () = next(&mut term) => "SIGTERM",
                () = next(&mut hup) => "SIGHUP",
                () = next(&mut int) => "SIGINT",
            }
        })
    }

    /// The next delivery of `signal`. Never, when it isn't watched.
    async fn next(signal: &mut Option<Signal>) {
        if let Some(stream) = signal
            && stream.recv().await.is_some()
        {
            return;
        }
        std::future::pending().await
    }
}

#[cfg(windows)]
mod platform {
    use std::future::Future;
    use std::pin::Pin;

    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};

    pub(super) fn requested() -> Pin<Box<dyn Future<Output = &'static str> + Send>> {
        fn watched<T>(what: &str, made: std::io::Result<T>) -> Option<T> {
            made.map_err(|error| {
                tracing::warn!(os_error = error.raw_os_error(), event = what, "a console event can't be watched")
            })
            .ok()
        }
        // The next event of a watched source. Never, for one that isn't watched.
        macro_rules! next {
            ($source:expr) => {
                async {
                    match $source.as_mut() {
                        Some(source) => {
                            source.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                }
            };
        }
        let mut c = watched("Ctrl-C", ctrl_c());
        let mut brk = watched("Ctrl-Break", ctrl_break());
        let mut close = watched("close", ctrl_close());
        let mut logoff = watched("logoff", ctrl_logoff());
        let mut shutdown = watched("shutdown", ctrl_shutdown());
        let session_end = super::window::watch();
        Box::pin(async move {
            let session_end = async {
                match session_end {
                    Some(notify) => notify.notified().await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = next!(c) => "Ctrl-C",
                () = next!(brk) => "Ctrl-Break",
                () = next!(close) => super::CONSOLE_CLOSE,
                () = next!(logoff) => "logoff",
                () = next!(shutdown) => "shutdown",
                () = session_end => "session end",
            }
        })
    }
}

/// The hidden top-level window that gets `WM_QUERYENDSESSION` and `WM_ENDSESSION` at logoff
/// and shutdown. A message-only window doesn't get them, so it's an ordinary window that is
/// never shown.
#[cfg(windows)]
mod window {
    use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
    use std::time::Duration;

    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Shutdown::{ShutdownBlockReasonCreate, ShutdownBlockReasonDestroy};
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW, TranslateMessage,
        WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW,
    };

    /// The longest `WM_ENDSESSION` waits for the locks. Windows ends a program without a visible
    /// window after about 5 seconds, so the controller is done before that
    /// ([`super::is_hurried`]). This only bounds the wait where Windows gives more.
    const END_SESSION_WAIT: Duration = Duration::from_secs(20);

    /// Windows ends programs in the order of these levels, highest first. Apps have 0x280, so
    /// they save and close their files on the drives before the controller locks. The engine's
    /// workers have 0x180 (`Hardening.java`), so they're still there to unmount.
    const SHUTDOWN_LEVEL: u32 = 0x200;

    struct Ending {
        notify: Arc<Notify>,
        /// Set once the controller is done ([`super::finished`]).
        done: Mutex<bool>,
        changed: Condvar,
    }

    static ENDING: OnceLock<Ending> = OnceLock::new();

    /// Start the window on a thread of its own. `None` when it can't be made.
    pub(super) fn watch() -> Option<Arc<Notify>> {
        let notify = Arc::new(Notify::new());
        ENDING.set(Ending { notify: Arc::clone(&notify), done: Mutex::new(false), changed: Condvar::new() }).ok()?;
        let started = std::thread::Builder::new().name("lockwell-session-end".into()).spawn(run);
        match started {
            Ok(_) => Some(notify),
            Err(_) => {
                tracing::warn!("the logoff and shutdown window can't be started");
                None
            }
        }
    }

    /// Called when the controller is done locking, so a waiting `WM_ENDSESSION` returns.
    pub(super) fn finished() {
        if let Some(ending) = ENDING.get() {
            *ending.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
            ending.changed.notify_all();
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn run() {
        // SAFETY: plain numbers. A refusal leaves the default order.
        if unsafe { SetProcessShutdownParameters(SHUTDOWN_LEVEL, 0) } == 0 {
            tracing::warn!("Windows may end Lockwell before the apps that use its drives");
        }
        let class = wide("LockwellControllerSessionEnd");
        // SAFETY: a null module name asks for this program's own module handle.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        // SAFETY: WNDCLASSW is plain data, and all zeros is its documented empty value.
        let mut window_class: WNDCLASSW = unsafe { std::mem::zeroed() };
        window_class.lpfnWndProc = Some(window_proc);
        window_class.hInstance = instance;
        window_class.lpszClassName = class.as_ptr();
        // SAFETY: the class structure is filled in and its name outlives the window, which
        // lives as long as this thread.
        if unsafe { RegisterClassW(&window_class) } == 0 {
            tracing::warn!("the logoff and shutdown window class can't be registered");
            return;
        }
        let title = wide("Lockwell");
        // SAFETY: a top-level window of the class registered above, never shown. A null
        // parent (not HWND_MESSAGE) so that logoff and shutdown messages reach it.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if window.is_null() {
            tracing::warn!("the logoff and shutdown window can't be made");
            return;
        }
        // SAFETY: a zeroed MSG is a valid place for GetMessageW to write to.
        let mut message: MSG = unsafe { std::mem::zeroed() };
        // SAFETY: the loop of the thread that made the window. GetMessageW returns 0 for
        // WM_QUIT and -1 on an error, which both end it.
        while unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) } > 0 {
            // SAFETY: the message GetMessageW just filled in.
            unsafe {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }

    unsafe extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match message {
            // Never refuse: locking is what happens next, and the user can still cancel.
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION if wparam != 0 => {
                if let Some(ending) = ENDING.get() {
                    let reason = wide("Locking your Lockwell items");
                    // SAFETY: this window belongs to this thread, and the reason is a valid
                    // NUL-terminated string. Failing only means Windows shows no reason.
                    unsafe { ShutdownBlockReasonCreate(window, reason.as_ptr()) };
                    ending.notify.notify_one();
                    let done = ending.done.lock().unwrap_or_else(PoisonError::into_inner);
                    let _ = ending.changed.wait_timeout_while(done, END_SESSION_WAIT, |done| !*done);
                    // SAFETY: as above.
                    unsafe { ShutdownBlockReasonDestroy(window) };
                }
                0
            }
            // SAFETY: every other message goes to the default handler, as Windows expects.
            _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
        }
    }
}

/// Call once the controller is done after a stop request, so that a logoff that waits for it
/// can go on. Nothing to do on macOS and Linux.
pub fn finished() {
    #[cfg(windows)]
    window::finished();
}
