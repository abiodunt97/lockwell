use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lockwell_core::{ErrorCode, LwError, LwResult};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::framing::{FRAME_TIMEOUT, FrameError, read_frame, write_frame};
use crate::protocol::{Command, Event, PROTOCOL_VERSION, Reply, Request, ServerFrame, ServerMessage};
use crate::transport::{ConnectError, Endpoint, connect};

/// Starts the controller when nothing listens on its endpoint.
type Starter = Box<dyn Fn() -> LwResult<()> + Send + Sync>;

/// Connects to the authenticated local endpoint. Every request starts on a new connection.
pub struct Client {
    endpoint: Endpoint,
    start: Option<Starter>,
}

impl Client {
    pub fn new(endpoint: Endpoint) -> Self {
        Self { endpoint, start: None }
    }

    /// A client that starts the controller with `start` when nothing listens, for example
    /// because it exited by itself after being idle. The request is sent only once the
    /// new controller answers, so it still runs exactly once.
    pub fn starting_with(endpoint: Endpoint, start: impl Fn() -> LwResult<()> + Send + Sync + 'static) -> Self {
        Self { endpoint, start: Some(Box::new(start)) }
    }

    pub async fn wait_ready(&self, start: impl FnOnce() -> LwResult<()>) -> LwResult<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut start = Some(start);
        loop {
            match connect(&self.endpoint).await {
                Ok(_) => return Ok(()),
                Err(ConnectError::Failed(error)) => return Err(error),
                Err(ConnectError::NotListening) => {
                    if let Some(start) = start.take() {
                        start()?;
                    }
                }
                Err(ConnectError::Busy) => {}
            }
            if Instant::now() >= deadline {
                return Err(LwError::new(ErrorCode::DependencyMissing, "the local controller did not become ready"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Send `command` and wait for its answer, with the events before it.
    ///
    /// When the controller isn't running, or goes away before it took the request (it
    /// exited after being idle, for example), a client made with
    /// [`Client::starting_with`] starts it once and sends the request again. That's safe:
    /// a request that never fully reached the controller never ran.
    pub async fn call(&self, command: Command, on_event: &mut impl FnMut(Event)) -> LwResult<Reply> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut request = Some(Request::new(1, command));
        let mut restarted = false;
        loop {
            // Only these 2 failures leave the request unsent and the controller possibly gone.
            let error = match connect(&self.endpoint).await {
                Ok(mut stream) => match exchange(&mut stream, &mut request, on_event).await {
                    Ok(reply) => return Ok(reply),
                    Err(Failed::NotSent(error)) => error,
                    Err(Failed::Other(error)) => return Err(error),
                },
                Err(ConnectError::NotListening) => ConnectError::NotListening.into_lw_error(),
                Err(ConnectError::Busy) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                Err(error) => return Err(error.into_lw_error()),
            };
            match &self.start {
                Some(start) if !restarted => {
                    restarted = true;
                    self.wait_ready(start).await?;
                }
                _ => return Err(error),
            }
        }
    }
}

/// Start the controller in the background: `<program> controller`, where `program` is
/// `file_name` in the folder of this executable, or this executable itself when
/// `file_name` is `None`. The CLI starts itself, the desktop app starts `lockwell.exe`
/// beside it. Both use this, so both get the same handle fix.
///
/// The controller inherits this process's environment (`LOCKWELL_HOME` and, in debug
/// builds, `LOCKWELL_DEBUG_CRASH_AT` included) and runs in the program's folder, so it
/// never keeps the caller's working folder in use. Its standard handles are null. On macOS
/// and Linux it runs in a session of its own, away from the caller's terminal.
pub fn start_controller_beside(file_name: Option<&str>) -> LwResult<()> {
    start_controller_at(&controller_program(file_name)?)
}

/// The program [`start_controller_beside`] starts.
fn controller_program(file_name: Option<&str>) -> LwResult<PathBuf> {
    let executable = std::env::current_exe()
        .map_err(|error| LwError::from_io(ErrorCode::DependencyMissing, "locating the Lockwell executable", &error))?;
    Ok(match file_name {
        Some(name) => executable.with_file_name(name),
        None => executable,
    })
}

/// Start `<program> controller` in the background. See [`start_controller_beside`].
fn start_controller_at(program: &Path) -> LwResult<()> {
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command.arg("controller").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(dir) = program.parent() {
        command.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        keep_std_handles_out_of_children();
    }
    #[cfg(unix)]
    in_own_session(&mut command);
    command
        .spawn()
        .map_err(|error| LwError::from_io(ErrorCode::DependencyMissing, "starting the local controller", &error))?;
    Ok(())
}

/// Start the process in a session (and process group) of its own, without a terminal. The
/// controller outlives the command that started it, and it must never get the terminal's
/// signals: Ctrl-C after `lockwell protect` started it, or closing the terminal that started
/// the desktop app, would otherwise stop it with its workers, halfway through an import or
/// with items still mounted.
#[cfg(unix)]
fn in_own_session(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are allowed. It makes 1 such call, setsid, which can only fail
    // when the child already leads a process group. A fresh child never does, and a failure
    // is reported to `spawn` as an error instead of being ignored.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Windows hands every inheritable handle of a process to the processes it starts, and
/// this process's standard handles usually are inheritable (they were inherited). The
/// controller outlives its caller, so it would keep the caller's output pipes open, and a
/// script reading the caller's output would wait for the controller to exit. The
/// controller gets its own null handles instead.
#[cfg(windows)]
fn keep_std_handles_out_of_children() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation};
    let handles =
        [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()];
    for handle in handles {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        // SAFETY: the handle is this process's standard handle, which stays open. The call
        // only clears its inherit flag. A failure (for example on a console pseudo handle)
        // is harmless and ignored.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Why an exchange failed.
enum Failed {
    /// The request didn't fully reach the controller, so it never ran. `ITEM_BUSY`.
    NotSent(LwError),
    Other(LwError),
}

/// Send the request and read the answer. The request is dropped (and its secrets wiped)
/// as soon as it was sent, and kept for another try when it couldn't be sent.
///
/// A request that didn't fully reach the controller can't have run: that's `ITEM_BUSY`
/// (safe to retry). Once it was sent, a connection that ends before the final message
/// leaves the outcome open: `WRITE_OUTCOME_UNKNOWN`.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &mut Option<Request>,
    on_event: &mut impl FnMut(Event),
) -> Result<Reply, Failed> {
    let sending = request.as_ref().ok_or_else(|| Failed::Other(LwError::internal("the request was already sent")))?;
    write_frame(stream, sending, FRAME_TIMEOUT).await.map_err(|error| match error {
        FrameError::Encode | FrameError::Oversize(_) | FrameError::Empty => {
            Failed::Other(LwError::internal(format!("could not send controller request: {error}")))
        }
        FrameError::Closed | FrameError::Truncated | FrameError::Timeout | FrameError::Io(_) => {
            Failed::NotSent(LwError::new(
                ErrorCode::ItemBusy,
                format!("the controller didn't take the request, so nothing ran ({error}). Try again"),
            ))
        }
    })?;
    *request = None;
    loop {
        let raw = read_frame(stream, None, FRAME_TIMEOUT).await.map_err(|error| {
            Failed::Other(LwError::new(
                ErrorCode::WriteOutcomeUnknown,
                format!("controller reply interrupted: {error}"),
            ))
        })?;
        let frame: ServerFrame = serde_json::from_slice(&raw)
            .map_err(|_| Failed::Other(LwError::internal("controller returned an invalid message")))?;
        if frame.v != PROTOCOL_VERSION || frame.id != 1 {
            return Err(Failed::Other(LwError::internal(
                "controller returned an unexpected protocol version or request ID",
            )));
        }
        match frame.message {
            ServerMessage::Event(event) => on_event(event),
            ServerMessage::Ok(reply) => return Ok(*reply),
            ServerMessage::Error(error) => return Err(Failed::Other(error.to_lw_error())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_the_controller_never_took_is_busy_not_unknown() {
        let (mut ours, theirs) = tokio::io::duplex(64);
        drop(theirs);
        let mut request = Some(Request::new(1, Command::Ping {}));
        let Err(Failed::NotSent(error)) = exchange(&mut ours, &mut request, &mut |_| {}).await else {
            panic!("expected a request that wasn't sent");
        };
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(request.is_some(), "kept for another try");
    }

    #[tokio::test]
    async fn a_sent_request_without_an_answer_stays_unknown() {
        let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let controller = tokio::spawn(async move {
            // Read the whole request, then go away without answering.
            read_frame(&mut theirs, Some(Duration::from_secs(5)), Duration::from_secs(5)).await.unwrap();
        });
        let mut request = Some(Request::new(1, Command::Ping {}));
        let Err(Failed::Other(error)) = exchange(&mut ours, &mut request, &mut |_| {}).await else {
            panic!("expected an interrupted reply");
        };
        controller.await.unwrap();
        assert_eq!(error.code, ErrorCode::WriteOutcomeUnknown, "{error}");
        assert!(request.is_none(), "a sent request is never sent again");
    }

    #[test]
    fn the_controller_program_is_this_executable_or_a_sibling() {
        let this = std::env::current_exe().unwrap();
        assert_eq!(controller_program(None).unwrap(), this);
        let sibling = controller_program(Some("lockwell.exe")).unwrap();
        assert_eq!(sibling.parent(), this.parent());
        assert_eq!(sibling.file_name().unwrap(), "lockwell.exe");
    }

    /// A controller started from a terminal must not share its session or process group, or
    /// Ctrl-C and a closed terminal would stop it.
    #[cfg(unix)]
    #[test]
    fn a_started_process_runs_in_a_session_of_its_own() {
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("5");
        in_own_session(&mut command);
        let mut child = command.spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        // SAFETY: plain queries by process ID. 0 means this process.
        let (ours, theirs) = unsafe { ((libc::getsid(0), libc::getpgid(0)), (libc::getsid(pid), libc::getpgid(pid))) };
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(theirs.0, -1, "the child's session can be read");
        assert_eq!(theirs, (pid, pid), "the child leads its own session and process group");
        assert_ne!(theirs.0, ours.0);
        assert_ne!(theirs.1, ours.1);
    }

    #[test]
    fn a_missing_controller_program_is_a_missing_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let error = start_controller_at(&dir.path().join("no-such-lockwell.exe")).unwrap_err();
        assert_eq!(error.code, ErrorCode::DependencyMissing, "{error}");
    }
}
