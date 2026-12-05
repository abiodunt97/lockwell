//! Per-user local endpoint (plan sections 3.1 and 4.4).
//!
//! * Windows: a named pipe `\\.\pipe\lockwell-<16 hex>`, where the hex is the start of
//!   the SHA-256 of the user's SID. The pipe's DACL grants access to that SID only, the
//!   first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` so a squatter makes
//!   startup fail, and remote clients are rejected. Every client's process token user must
//!   equal the server's, and clients check the server's process the same way before they
//!   send anything.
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

/// Longest endpoint suffix accepted by [`Endpoint::for_user_with_suffix`].
pub const MAX_SUFFIX_CHARS: usize = 32;

/// Where the controller listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(unix)]
    dir: std::path::PathBuf,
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
    fn build(_dirs: &AppDirs, suffix: Option<&str>) -> LwResult<Endpoint> {
        let hash = identity_hash(&lockwell_platform::user_identity()?);
        let pipe_name = match suffix {
            Some(s) => format!(r"\\.\pipe\lockwell-{hash}-{s}"),
            None => format!(r"\\.\pipe\lockwell-{hash}"),
        };
        Ok(Endpoint { pipe_name })
    }

    #[cfg(unix)]
    fn build(dirs: &AppDirs, suffix: Option<&str>) -> LwResult<Endpoint> {
        let name = match suffix {
            Some(s) => format!("control-{s}.sock"),
            None => "control.sock".to_owned(),
        };
        let socket = dirs.runtime_dir.join(name);
        // sun_path holds 104 (macOS) or 108 (Linux) bytes including the terminator.
        if socket.as_os_str().len() >= 104 {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the runtime folder path is too long for a local socket"));
        }
        Ok(Endpoint { dir: dirs.runtime_dir.clone(), socket })
    }

    /// The pipe name, for example `\\.\pipe\lockwell-0123456789abcdef`.
    #[cfg(windows)]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket
    }

    #[cfg(unix)]
    pub(crate) fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// Short text for logs. The pipe name only holds a hash. A socket path is shown as a tag.
    pub fn describe(&self) -> String {
        #[cfg(windows)]
        {
            self.pipe_name.clone()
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
            let hash = identity_hash(&lockwell_platform::user_identity().unwrap());
            assert_eq!(a.pipe_name(), format!(r"\\.\pipe\lockwell-{hash}"));
            assert_eq!(b.pipe_name(), format!(r"\\.\pipe\lockwell-{hash}-test-1"));
        }
        #[cfg(unix)]
        {
            assert_eq!(a.socket_path(), dirs.runtime_dir.join("control.sock"));
            assert_eq!(b.socket_path(), dirs.runtime_dir.join("control-test-1.sock"));
        }
    }

    #[test]
    fn home_override_gets_its_own_endpoint_whatever_the_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("Home");
        let home = Endpoint::for_home(&AppDirs::under_base(&base).unwrap()).unwrap();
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
            assert_eq!(Endpoint::for_home(&dirs).unwrap(), home, "{spelling}");
        }
        #[cfg(windows)]
        assert!(!home.pipe_name().contains("Home"), "the endpoint name must not show the path");
    }
}
