//! Unix socket transport (macOS and Linux). Compile-checked on Windows hosts only through
//! cross targets. It hasn't run on those systems yet.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use lockwell_core::{ErrorCode, LwError, LwResult};
use tokio::net::{UnixListener, UnixStream};

use super::{ConnectError, Connection, Endpoint, Inner};

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments, can't fail and has no side effects.
    unsafe { libc::geteuid() }
}

/// The listening socket. Removed on drop if it's still the one this listener created.
pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
    uid: u32,
    identity: (u64, u64),
    _endpoint_lock: File,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

impl Listener {
    /// Create the private runtime folder (0700), clear a stale socket of ours and bind.
    /// `ITEM_BUSY` when another controller answers on the socket. `PATH_UNSAFE` when
    /// something that isn't our socket sits at the path.
    pub fn bind(endpoint: &Endpoint) -> LwResult<Listener> {
        lockwell_platform::ensure_private_dir(endpoint.dir())?;
        let path = endpoint.socket_path().to_path_buf();
        // Serialize stale-socket inspection and bind across concurrent cold starts.
        let endpoint_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))
            .map_err(|error| LwError::from_io(ErrorCode::Internal, "opening the controller endpoint lock", &error))?;
        match endpoint_lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(LwError::new(ErrorCode::ItemBusy, "another controller holds the endpoint"));
            }
            Err(TryLockError::Error(error)) => {
                return Err(LwError::from_io(ErrorCode::Internal, "locking the controller endpoint", &error));
            }
        }
        let uid = euid();
        remove_stale(&path, uid)?;
        let listener = UnixListener::bind(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse {
                LwError::new(ErrorCode::ItemBusy, "another controller already listens on the socket")
            } else {
                LwError::from_io(ErrorCode::Internal, "binding the controller socket", &e)
            }
        })?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "restricting the controller socket", &e))?;
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "reading the controller socket", &e))?;
        Ok(Listener { listener, path, uid, identity: (md.dev(), md.ino()), _endpoint_lock: endpoint_lock })
    }

    /// Wait for the next client running as the current user. Others are dropped and logged.
    pub async fn accept(&mut self) -> LwResult<Connection> {
        loop {
            let (stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|e| LwError::from_io(ErrorCode::Internal, "accepting a socket client", &e))?;
            match stream.peer_cred() {
                Ok(cred) if cred.uid() == self.uid => return Ok(Connection { inner: Inner::Unix(stream) }),
                Ok(_) => tracing::warn!("refused a socket client that runs as another user"),
                Err(e) => tracing::warn!(os_error = e.raw_os_error(), "couldn't read a socket client's identity"),
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(md) = std::fs::symlink_metadata(&self.path)
            && md.file_type().is_socket()
            && md.uid() == self.uid
            && (md.dev(), md.ino()) == self.identity
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn remove_stale(path: &Path, uid: u32) -> LwResult<()> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(LwError::from_io(ErrorCode::PermissionDenied, "checking the controller socket", &e)),
    };
    if !md.file_type().is_socket() || md.uid() != uid {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            "something other than this user's socket is at the endpoint path",
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(LwError::new(ErrorCode::ItemBusy, "another controller already listens on the socket")),
        Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound) => {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "removing a stale controller socket", &e)),
            }
        }
        Err(e) => Err(LwError::from_io(ErrorCode::Internal, "probing the controller socket", &e)),
    }
}

pub(super) async fn connect(endpoint: &Endpoint) -> Result<Connection, ConnectError> {
    match UnixStream::connect(endpoint.socket_path()).await {
        Ok(stream) => {
            let cred = stream.peer_cred().map_err(|e| {
                ConnectError::Failed(LwError::from_io(
                    ErrorCode::PermissionDenied,
                    "reading the controller's identity",
                    &e,
                ))
            })?;
            if cred.uid() != euid() {
                return Err(ConnectError::Failed(LwError::new(
                    ErrorCode::PermissionDenied,
                    "the controller socket is held by another user",
                )));
            }
            Ok(Connection { inner: Inner::Unix(stream) })
        }
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
            Err(ConnectError::NotListening)
        }
        Err(e) => Err(ConnectError::Failed(LwError::from_io(ErrorCode::Internal, "connecting to the controller", &e))),
    }
}
