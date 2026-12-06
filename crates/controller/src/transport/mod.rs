//! Per-user local endpoint (plan sections 3.1 and 4.4).
//!
//! * Windows: a named pipe with a new random name each time the controller starts,
//!   `\\.\pipe\lockwell-<32 hex>`, created with `FILE_FLAG_FIRST_PIPE_INSTANCE`. Pipe names
//!   are global, so a fixed name could be taken first by another account, which would keep
//!   the controller from starting. The controller publishes the name in `control.pipe` in
//!   the private runtime folder (only the user and SYSTEM can open it), and holds
//!   `control.lock` there while it runs, so only 1 controller runs. Clients read the name
//!   from that file. A file left by a controller that's gone names a pipe nobody serves, or
//!   one another account made since, which then fails the checks below: either way it's
//!   treated as no controller running. The pipe's DACL grants access to the user's SID only,
//!   and remote clients are rejected. Every client's process must run as the same user at the
//!   controller's integrity level or higher, and clients check the controller's process the
//!   same way (user, and the client's integrity level or higher) before they send anything.
//! * macOS and Linux: a Unix socket `control.sock` in the private (0700) runtime folder.
//!   A stale socket is removed only if it's a socket owned by this user that nobody
//!   answers on. Every peer's uid must equal ours.
//!
//! Same-user compromise is out of scope (plan section 4.4): these checks keep other users
//! and remote machines out, not other programs of the same user.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use lockwell_core::{ErrorCode, LwError, LwResult};
use lockwell_platform::{AppDirs, HOME_OVERRIDE_ENV};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::Listener;
#[cfg(windows)]
pub use windows::{Listener, OwnedSid, process_user_matches};

/// The single-instance lock of an endpoint: `<name>.lock` beside it in the runtime folder,
/// held by the listener while it runs.
fn lock_path(endpoint_file: &std::path::Path) -> std::path::PathBuf {
    endpoint_file.with_extension("lock")
}

/// Take the endpoint lock in `file`, trying again for up to `retry_for` while someone else
/// holds it. `ITEM_BUSY` when it's still held then: another controller runs.
#[cfg(any(windows, test))]
fn lock_endpoint(file: &std::fs::File, retry_for: std::time::Duration) -> LwResult<()> {
    use std::fs::TryLockError;
    let deadline = std::time::Instant::now() + retry_for;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(LwError::new(ErrorCode::ItemBusy, "another controller holds the endpoint"));
            }
            Err(TryLockError::Error(error)) => {
                return Err(LwError::from_io(ErrorCode::Internal, "locking the controller endpoint", &error));
            }
        }
    }
}

/// Longest endpoint suffix accepted by [`Endpoint::for_user_with_suffix`].
pub const MAX_SUFFIX_CHARS: usize = 32;

/// Where the controller listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The private runtime folder.
    dir: std::path::PathBuf,
    /// The file that holds the current pipe name.
    #[cfg(windows)]
    name_file: std::path::PathBuf,
    #[cfg(unix)]
    socket: std::path::PathBuf,
}

/// First 16 hex characters of SHA-256 of the user identity (SID or uid).
pub fn identity_hash(identity: &str) -> String {
    let digest = Sha256::digest(identity.as_bytes());
    hex::encode(&digest[..8])
}

/// Text for a base folder that doesn't depend on how it was spelled: separators unified,
/// `.` parts and trailing separators dropped and, on Windows, case folded. So
/// `C:\Tmp\Home\` and `c:/tmp/home` name the same controller.
fn home_key(path: &std::path::Path) -> String {
    let normal: std::path::PathBuf = path.components().collect();
    let text = normal.to_string_lossy().into_owned();
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text
    }
}

impl Endpoint {
    /// The endpoint that the CLI and the controller agree on for `dirs`, which must come
    /// from [`AppDirs::resolve`]. Without `LOCKWELL_HOME` (or with it empty, which
    /// [`AppDirs::resolve`] ignores) it's [`Endpoint::for_user`]. With it, it's
    /// [`Endpoint::for_home`], so a test or portable setup never reaches the controller of
    /// the normal profile or of another base.
    pub fn resolve(dirs: &AppDirs) -> LwResult<Endpoint> {
        if std::env::var_os(HOME_OVERRIDE_ENV).is_some_and(|value| !value.is_empty()) {
            Self::for_home(dirs)
        } else {
            Self::for_user(dirs)
        }
    }

    /// The endpoint of a controller whose app data lives under `dirs.data_dir` (a
    /// `LOCKWELL_HOME` base). The name holds a hash of that base, never the path.
    pub fn for_home(dirs: &AppDirs) -> LwResult<Endpoint> {
        Self::for_user_with_suffix(dirs, &identity_hash(&home_key(&dirs.data_dir)))
    }

    /// The endpoint of the current user's controller.
    pub fn for_user(dirs: &AppDirs) -> LwResult<Endpoint> {
        Self::build(dirs, None)
    }

    /// A separate endpoint for the same user, for tests and side-by-side instances.
    /// `suffix` is 1 to 32 characters of `a-z 0-9 -`.
    pub fn for_user_with_suffix(dirs: &AppDirs, suffix: &str) -> LwResult<Endpoint> {
        let ok = !suffix.is_empty()
            && suffix.len() <= MAX_SUFFIX_CHARS
            && suffix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the endpoint suffix must be 1 to 32 of a-z, 0-9 and -"));
        }
        Self::build(dirs, Some(suffix))
    }

    #[cfg(windows)]
    fn build(dirs: &AppDirs, suffix: Option<&str>) -> LwResult<Endpoint> {
        let name = match suffix {
            Some(s) => format!("control-{s}.pipe"),
            None => "control.pipe".to_owned(),
        };
        Ok(Endpoint { dir: dirs.runtime_dir.clone(), name_file: dirs.runtime_dir.join(name) })
    }

    #[cfg(unix)]
    fn build(dirs: &AppDirs, suffix: Option<&str>) -> LwResult<Endpoint> {
        let name = match suffix {
            Some(s) => format!("control-{s}.sock"),
            None => "control.sock".to_owned(),
        };
        Self::socket_in(dirs, &name)
    }

    #[cfg(unix)]
    fn socket_in(dirs: &AppDirs, file_name: &str) -> LwResult<Endpoint> {
        let socket = dirs.runtime_dir.join(file_name);
        // sun_path holds 104 (macOS) or 108 (Linux) bytes including the terminator.
        if socket.as_os_str().len() >= 104 {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the runtime folder path is too long for a local socket"));
        }
        Ok(Endpoint { dir: dirs.runtime_dir.clone(), socket })
    }

    /// The socket `<program>.sock` of another Lockwell program in the private runtime folder
    /// of `dirs`, with the controller's protections: a private (0700) folder, a stale socket
    /// removed only when it's this user's and nobody answers, 1 listener at a time, and both
    /// sides checking that the other runs as this user. The macOS desktop app uses it to hand
    /// a second launch to the first. `program` follows the suffix rules of
    /// [`Endpoint::for_user_with_suffix`] and can't start with `control`.
    #[cfg(unix)]
    pub fn for_program(dirs: &AppDirs, program: &str) -> LwResult<Endpoint> {
        let ok = !program.is_empty()
            && program.len() <= MAX_SUFFIX_CHARS
            && !program.starts_with("control")
            && program.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(LwError::new(
                ErrorCode::PathUnsafe,
                "a program endpoint name must be 1 to 32 of a-z, 0-9 and -",
            ));
        }
        Self::socket_in(dirs, &format!("{program}.sock"))
    }

    /// The file in the runtime folder that holds the current pipe name.
    #[cfg(windows)]
    pub fn name_file(&self) -> &std::path::Path {
        &self.name_file
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket
    }

    pub(crate) fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// Short text for logs. Paths are shown as tags.
    pub fn describe(&self) -> String {
        #[cfg(windows)]
        {
            format!("pipe named in {}", lockwell_core::layout::path_tag(&self.name_file))
        }
        #[cfg(unix)]
        {
            format!("socket {}", lockwell_core::layout::path_tag(&self.socket))
        }
    }
}

/// Outcome of a client connection attempt.
#[derive(Debug)]
pub enum ConnectError {
    /// Nothing listens on the endpoint.
    NotListening,
    /// Something listens but couldn't take the connection right now.
    Busy,
    /// Anything else, including a server that failed the identity check.
    Failed(LwError),
}

impl ConnectError {
    pub fn into_lw_error(self) -> LwError {
        match self {
            ConnectError::NotListening => {
                LwError::new(ErrorCode::DependencyMissing, "the Lockwell controller isn't running")
            }
            ConnectError::Busy => LwError::new(ErrorCode::ItemBusy, "the Lockwell controller is busy"),
            ConnectError::Failed(e) => e,
        }
    }
}

/// Connect to a controller and check that it runs as the current user.
pub async fn connect(endpoint: &Endpoint) -> Result<Connection, ConnectError> {
    #[cfg(windows)]
    {
        windows::connect(endpoint).await
    }
    #[cfg(unix)]
    {
        unix::connect(endpoint).await
    }
}

/// An established, identity-checked connection (either side).
pub struct Connection {
    inner: Inner,
}

enum Inner {
    #[cfg(windows)]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection")
    }
}

macro_rules! delegate {
    ($self:ident, $s:ident => $e:expr) => {
        match &mut $self.get_mut().inner {
            #[cfg(windows)]
            Inner::PipeServer($s) => $e,
            #[cfg(windows)]
            Inner::PipeClient($s) => $e,
            #[cfg(unix)]
            Inner::Unix($s) => $e,
        }
    };
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        delegate!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_hash_is_16_lowercase_hex_and_stable() {
        let h = identity_hash("S-1-5-21-1-2-3-1001");
        assert_eq!(h.len(), 16);
        assert!(h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(h, identity_hash("S-1-5-21-1-2-3-1001"));
        assert_ne!(h, identity_hash("S-1-5-21-1-2-3-1002"));
    }

    #[test]
    fn endpoint_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let a = Endpoint::for_user(&dirs).unwrap();
        let b = Endpoint::for_user_with_suffix(&dirs, "test-1").unwrap();
        assert_ne!(a, b);
        for bad in ["", "UPPER", "a/b", "a\\b", "x".repeat(33).as_str(), "dot.dot"] {
            assert_eq!(Endpoint::for_user_with_suffix(&dirs, bad).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
        }
        #[cfg(windows)]
        {
            assert_eq!(a.name_file(), dirs.runtime_dir.join("control.pipe"));
            assert_eq!(b.name_file(), dirs.runtime_dir.join("control-test-1.pipe"));
            assert_eq!(lock_path(a.name_file()), dirs.runtime_dir.join("control.lock"));
        }
        #[cfg(unix)]
        {
            assert_eq!(a.socket_path(), dirs.runtime_dir.join("control.sock"));
            assert_eq!(b.socket_path(), dirs.runtime_dir.join("control-test-1.sock"));
            let desktop = Endpoint::for_program(&dirs, "desktop").unwrap();
            assert_eq!(desktop.socket_path(), dirs.runtime_dir.join("desktop.sock"));
            assert_ne!(desktop, a);
            for bad in ["", "control", "control-x", "Desk", "a/b", "../x"] {
                assert_eq!(Endpoint::for_program(&dirs, bad).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
            }
        }
    }

    /// A client that holds the lock for a moment (to see whether a controller runs) doesn't
    /// stop a controller that starts right then. One that keeps it is another controller.
    #[test]
    fn a_lock_held_for_a_moment_is_waited_for_and_one_held_on_is_busy() {
        use std::time::Duration;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("control.lock");
        let open =
            || std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).unwrap();
        let (probe, starting) = (open(), open());
        probe.try_lock().unwrap();
        let released = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(probe);
        });
        lock_endpoint(&starting, Duration::from_millis(2000)).unwrap();
        released.join().unwrap();
        // Now this one holds it like a running controller: the next start gives up in time.
        let started = std::time::Instant::now();
        let error = lock_endpoint(&open(), Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(starting);
        lock_endpoint(&open(), Duration::ZERO).unwrap();
    }

    #[test]
    fn home_override_gets_its_own_endpoint_whatever_the_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("Home");
        let home = Endpoint::for_home(&AppDirs::under_base(&base).unwrap()).unwrap();
        #[cfg(windows)]
        {
            std::fs::create_dir_all(&home.dir).unwrap();
            std::fs::write(home.dir.join("fixture"), b"same runtime folder").unwrap();
        }
        let other = Endpoint::for_home(&AppDirs::under_base(&tmp.path().join("Other")).unwrap()).unwrap();
        assert_ne!(home, other);
        assert_ne!(home, Endpoint::for_user(&AppDirs::under_base(&base).unwrap()).unwrap());
        let text = base.to_string_lossy().into_owned();
        let mut spellings = vec![format!("{text}{}", std::path::MAIN_SEPARATOR), format!("{text}/./")];
        if cfg!(windows) {
            spellings.push(text.to_uppercase());
            spellings.push(text.replace('\\', "/"));
        }
        for spelling in spellings {
            let dirs = AppDirs::under_base(std::path::Path::new(&spelling)).unwrap();
            let endpoint = Endpoint::for_home(&dirs).unwrap();
            #[cfg(unix)]
            assert_eq!(endpoint, home, "{spelling}");
            #[cfg(windows)]
            {
                // Windows retains the supplied case in PathBuf. Check the pipe name
                // and confirm that both spellings reach the same runtime folder.
                assert_eq!(endpoint.name_file.file_name(), home.name_file.file_name(), "{spelling}");
                assert_eq!(std::fs::read(endpoint.dir.join("fixture")).unwrap(), b"same runtime folder", "{spelling}");
            }
        }
        assert!(!home.describe().contains("Home"), "the endpoint description must not show the path");
    }
}
