//! Named pipe transport (Windows). See the module docs of `transport` for how the pipe gets
//! a fresh random name and how clients find it.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use lockwell_core::{ErrorCode, LwError, LwResult};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
    TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{ConnectError, Connection, Endpoint, Inner};

/// How long a client keeps retrying while every pipe instance is busy.
const BUSY_RETRY_FOR: Duration = Duration::from_secs(2);
/// The start of every controller pipe name. 32 random hex characters follow.
const PIPE_PREFIX: &str = r"\\.\pipe\lockwell-";
/// Hex characters of randomness in a pipe name (128 bits).
const PIPE_RANDOM_CHARS: usize = 32;
/// New names tried when the first one is taken, which in practice never happens.
const NAME_TRIES: usize = 4;

/// A new pipe name nobody can guess: [`PIPE_PREFIX`] and 128 random bits.
fn random_pipe_name() -> String {
    let random = lockwell_core::ClaimToken::new_random().to_hex();
    format!("{PIPE_PREFIX}{}", &random[..PIPE_RANDOM_CHARS])
}

/// True for a name [`random_pipe_name`] makes, and nothing else.
fn valid_pipe_name(name: &str) -> bool {
    name.strip_prefix(PIPE_PREFIX).is_some_and(|random| {
        random.len() == PIPE_RANDOM_CHARS && random.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Write `name` to `file` so that a reader sees the old content or the new one, never a
/// mix: a sibling file is written and renamed over it. The folder is the private runtime
/// folder, and the caller holds the endpoint lock, so nothing else writes there meanwhile.
fn publish_name(file: &Path, name: &str) -> io::Result<()> {
    let mut staged = file.as_os_str().to_owned();
    staged.push(".new");
    let staged = PathBuf::from(staged);
    let written = (|| {
        let mut out = File::create(&staged)?;
        out.write_all(name.as_bytes())?;
        out.sync_all()
    })();
    match written.and_then(|()| std::fs::rename(&staged, file)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&staged);
            Err(error)
        }
    }
}

/// The pipe name in `file`. `None` when there's no file or it doesn't hold a valid name:
/// then no controller has published one.
fn published_name(file: &Path) -> io::Result<Option<String>> {
    let mut text = String::new();
    match File::open(file) {
        Ok(opened) => {
            // Longer than any valid name, so a longer file is refused, not cut.
            let limit = (PIPE_PREFIX.len() + PIPE_RANDOM_CHARS + 1) as u64;
            if opened.take(limit).read_to_string(&mut text).is_err() {
                return Ok(None);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    Ok(valid_pipe_name(&text).then_some(text))
}

/// How long a starting controller keeps trying for the endpoint lock.
const LOCK_RETRY_FOR: Duration = Duration::from_millis(500);

/// True when a controller holds the endpoint lock, so it's running. When nobody does, this
/// takes the lock for a moment: a controller that starts right then waits for it
/// ([`LOCK_RETRY_FOR`]) instead of taking this for another controller.
fn controller_holds_lock(endpoint: &Endpoint) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(super::lock_path(endpoint.name_file())) else {
        return false;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

/// A kernel handle closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcess or OpenProcessToken, is non-null and is
        // closed exactly once, here.
        unsafe { CloseHandle(self.0) };
    }
}

/// A copy of a SID in a 4-byte aligned buffer, as the SID structure needs.
pub struct OwnedSid {
    buf: Vec<u32>,
}

impl std::fmt::Debug for OwnedSid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedSid")
    }
}

impl OwnedSid {
    /// The token user of this process.
    pub fn current_user() -> LwResult<OwnedSid> {
        let mut raw: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing. `raw`
        // receives a new token handle, owned by the guard below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 || raw.is_null() {
            return Err(LwError::internal(format!(
                "couldn't open this process's token: {}",
                io::Error::last_os_error()
            )));
        }
        let token = Handle(raw);
        Self::from_token(&token)
    }

    /// The token user of another process.
    pub fn of_process(pid: u32) -> LwResult<OwnedSid> {
        Self::from_token(&process_token(pid)?)
    }

    fn from_token(token: &Handle) -> LwResult<OwnedSid> {
        let mut needed: u32 = 0;
        // SAFETY: a size query with a null buffer of length 0. Only `needed` is written.
        let ok = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
        // SAFETY: reads the calling thread's last error code.
        if ok != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
            return Err(LwError::internal("couldn't size the token user information"));
        }
        // u64 elements keep the buffer aligned for TOKEN_USER and the SID after it.
        let mut info = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `info` is writable and at least `needed` bytes long.
        let ok = unsafe { GetTokenInformation(token.0, TokenUser, info.as_mut_ptr().cast(), needed, &mut needed) };
        if ok == 0 {
            return Err(LwError::internal(format!("couldn't read the token user: {}", io::Error::last_os_error())));
        }
        // SAFETY: on success the buffer starts with an initialised, aligned TOKEN_USER whose
        // SID pointer points into the same buffer, which stays alive until the copy is made.
        let sid = unsafe { (*(info.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: `sid` points to the SID inside `info`, which is still alive.
        unsafe { Self::copy_from(sid) }
    }

    /// Copy a SID.
    ///
    /// # Safety
    /// `sid` must be null or point to readable memory holding a SID.
    unsafe fn copy_from(sid: PSID) -> LwResult<OwnedSid> {
        // SAFETY: the caller guarantees `sid` is readable. IsValidSid checks the structure
        // before GetLengthSid trusts its sub-authority count.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(LwError::internal("the token holds an invalid SID"));
        }
        // SAFETY: `sid` is a valid SID, checked above.
        let len = unsafe { GetLengthSid(sid) } as usize;
        if len == 0 || len > 256 {
            return Err(LwError::internal("the token holds a SID of unexpected length"));
        }
        let mut buf = vec![0u32; len.div_ceil(4)];
        // SAFETY: `sid` is readable for `len` bytes (its own length), `buf` is writable for
        // at least `len` bytes, and the 2 regions don't overlap.
        unsafe { ptr::copy_nonoverlapping(sid as *const u8, buf.as_mut_ptr() as *mut u8, len) };
        Ok(OwnedSid { buf })
    }

    /// Parse a string SID such as `S-1-5-18`.
    pub fn from_string_sid(text: &str) -> LwResult<OwnedSid> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        let wide = wide(text)?;
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated. `sid` receives a LocalAlloc buffer freed below.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 || sid.is_null() {
            return Err(LwError::internal("not a valid SID string"));
        }
        // SAFETY: `sid` is a valid SID allocated by ConvertStringSidToSidW.
        let result = unsafe { Self::copy_from(sid) };
        // SAFETY: `sid` was allocated by ConvertStringSidToSidW and is freed exactly once.
        unsafe { LocalFree(sid) };
        result
    }

    fn as_psid(&self) -> PSID {
        self.buf.as_ptr() as PSID
    }

    /// `EqualSid` on 2 copied SIDs.
    pub fn equals(&self, other: &OwnedSid) -> bool {
        // SAFETY: both buffers hold valid SIDs (checked when they were copied) and stay
        // alive for the call. EqualSid only reads through the pointers.
        unsafe { EqualSid(self.as_psid(), other.as_psid()) != 0 }
    }
}

/// The token of process `pid`, opened for queries. `PERMISSION_DENIED` when it can't be.
fn process_token(pid: u32) -> LwResult<Handle> {
    let denied = |what: &str| {
        LwError::new(
            ErrorCode::PermissionDenied,
            format!("{what} of the peer process: {:?}", io::Error::last_os_error().kind()),
        )
    };
    if pid == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "the peer process ID is 0"));
    }
    // SAFETY: a simple call with a process ID. A null result is handled below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(denied("couldn't open"));
    }
    let process = Handle(process);
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a valid process handle opened above. `raw` receives a new token
    // handle, owned by the guard returned.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut raw) } == 0 || raw.is_null() {
        return Err(denied("couldn't open the token"));
    }
    Ok(Handle(raw))
}

/// The integrity level of a token: the last sub-authority of its mandatory label, such as
/// `0x2000` for medium and `0x3000` for high (an elevated program).
fn token_integrity(token: &Handle) -> LwResult<u32> {
    let mut needed: u32 = 0;
    // SAFETY: a size query with a null buffer of length 0. Only `needed` is written.
    let ok = unsafe { GetTokenInformation(token.0, TokenIntegrityLevel, ptr::null_mut(), 0, &mut needed) };
    // SAFETY: reads the calling thread's last error code.
    if ok != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "couldn't size the token integrity level"));
    }
    let mut info = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `info` is writable and at least `needed` bytes long.
    let ok =
        unsafe { GetTokenInformation(token.0, TokenIntegrityLevel, info.as_mut_ptr().cast(), needed, &mut needed) };
    if ok == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "couldn't read the token integrity level"));
    }
    // SAFETY: on success the buffer starts with an initialised, aligned TOKEN_MANDATORY_LABEL
    // whose SID points into the same buffer, which stays alive for the reads below.
    let sid = unsafe { (*(info.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid };
    // SAFETY: `sid` points into `info` and IsValidSid only reads it.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "the token has an invalid integrity label"));
    }
    // SAFETY: `sid` is a valid SID, so its sub-authority count can be read.
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    if count == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "the token has an empty integrity label"));
    }
    // SAFETY: the index is below the SID's own sub-authority count.
    Ok(unsafe { *GetSidSubAuthority(sid, u32::from(count) - 1) })
}

/// The integrity level of this process ([`token_integrity`]).
pub fn current_integrity() -> LwResult<u32> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing. `raw`
    // receives a new token handle, owned by the guard below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 || raw.is_null() {
        return Err(LwError::internal("couldn't open this process's token"));
    }
    token_integrity(&Handle(raw))
}

/// `Ok` when process `pid` runs at `minimum` integrity or higher. A program of the same
/// user at a lower level (a normal window talking to a controller started as administrator,
/// or a sandboxed one) is `PERMISSION_DENIED`: it must never steer a more privileged
/// controller, which would start the worker and handle passwords on its behalf.
pub fn process_integrity_at_least(pid: u32, minimum: u32) -> LwResult<()> {
    if token_integrity(&process_token(pid)?)? >= minimum {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PermissionDenied, "the peer process runs at a lower integrity level"))
    }
}

/// `Ok` when process `pid` runs as the user whose SID is `expected`. `PERMISSION_DENIED`
/// when it runs as someone else or can't be inspected.
pub fn process_user_matches(pid: u32, expected: &OwnedSid) -> LwResult<()> {
    let sid = OwnedSid::of_process(pid)?;
    if sid.equals(expected) {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PermissionDenied, "the peer process runs as another user"))
    }
}

fn wide(text: &str) -> LwResult<Vec<u16>> {
    if text.contains('\0') {
        return Err(LwError::internal("text contains a NUL character"));
    }
    Ok(text.encode_utf16().chain(std::iter::once(0)).collect())
}

/// A self-relative security descriptor whose DACL grants access to 1 SID only.
struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is created once, never changed afterwards and only read by
// CreateNamedPipeW, so sharing the pointer between threads is sound. It's freed exactly
// once, in Drop.
unsafe impl Send for PipeSecurity {}
// SAFETY: see Send. All access is read-only.
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    /// `D:P(A;;GA;;;<sid>)`: a protected DACL (nothing inherited) with 1 entry giving
    /// `sid` generic all access. Nobody else, SYSTEM and Administrators included, can open
    /// the pipe.
    fn for_user(sid: &str) -> LwResult<PipeSecurity> {
        let valid = sid.starts_with("S-1-") && sid.bytes().all(|b| b.is_ascii_digit() || b == b'S' || b == b'-');
        if !valid {
            return Err(LwError::internal("the user SID has an unexpected format"));
        }
        let sddl = wide(&format!("D:P(A;;GA;;;{sid})"))?;
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated. `descriptor` receives a LocalAlloc buffer that
        // the returned value frees in Drop. The size output is optional and passed as null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(LwError::internal(format!(
                "couldn't build the pipe security descriptor: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(PipeSecurity { descriptor })
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor,
            bInheritHandle: 0,
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW and freed
        // exactly once, here.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// The listening side: always keeps 1 instance waiting, so the pipe name never lapses
/// while the controller runs.
pub struct Listener {
    name: String,
    /// Where the name is published. Removed when the listener goes.
    name_file: PathBuf,
    security: PipeSecurity,
    own_sid: OwnedSid,
    /// This controller's integrity level. Clients must run at it or higher.
    own_integrity: u32,
    pending: Option<NamedPipeServer>,
    /// Held while the listener lives: only 1 controller per endpoint.
    _endpoint_lock: File,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

impl Listener {
    /// Take the endpoint lock, create the first instance of a pipe with a new random name
    /// and publish the name. `ITEM_BUSY` when another controller holds the endpoint.
    /// Nothing another account does can stop this: it can't guess the name.
    pub fn bind(endpoint: &Endpoint) -> LwResult<Listener> {
        lockwell_platform::ensure_private_dir(endpoint.dir())?;
        let endpoint_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(super::lock_path(endpoint.name_file()))
            .map_err(|error| LwError::from_io(ErrorCode::Internal, "opening the controller endpoint lock", &error))?;
        // A client that looks whether a controller runs holds the lock for a moment
        // ([`controller_holds_lock`]), so a start that meets it waits instead of failing.
        super::lock_endpoint(&endpoint_lock, LOCK_RETRY_FOR)?;
        let sid = lockwell_platform::user_identity()?;
        let mut listener = Listener {
            name: String::new(),
            name_file: endpoint.name_file().to_path_buf(),
            security: PipeSecurity::for_user(&sid)?,
            own_sid: OwnedSid::current_user()?,
            own_integrity: current_integrity()?,
            pending: None,
            _endpoint_lock: endpoint_lock,
        };
        let mut tries = 0;
        let first = loop {
            listener.name = random_pipe_name();
            match listener.create_instance(true) {
                Ok(first) => break first,
                // The name exists already. With 128 random bits that's never a guess, but a
                // new name costs nothing.
                Err(e)
                    if tries + 1 < NAME_TRIES
                        && matches!(e.raw_os_error(), Some(code) if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_PIPE_BUSY as i32) =>
                {
                    tries += 1;
                }
                Err(e) => return Err(LwError::from_io(ErrorCode::Internal, "creating the controller pipe", &e)),
            }
        };
        listener.pending = Some(first);
        publish_name(&listener.name_file, &listener.name)
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "publishing the controller pipe name", &e))?;
        Ok(listener)
    }

    /// The pipe's current name (tests).
    #[cfg(test)]
    fn pipe_name(&self) -> &str {
        &self.name
    }

    fn create_instance(&self, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = self.security.attributes();
        let mut options = ServerOptions::new();
        options.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES on this stack frame, and its
        // descriptor is owned by `self.security`, which outlives the call. CreateNamedPipeW
        // copies what it needs and keeps no pointer to either.
        unsafe {
            options.create_with_security_attributes_raw(&self.name, (&mut attrs as *mut SECURITY_ATTRIBUTES).cast())
        }
    }

    /// Wait for the next client whose process runs as the current user. Clients of other
    /// users are disconnected and logged. Cancel safe: dropping the future keeps the
    /// waiting instance.
    pub async fn accept(&mut self) -> LwResult<Connection> {
        loop {
            if self.pending.is_none() {
                let next = self
                    .create_instance(false)
                    .map_err(|e| LwError::from_io(ErrorCode::Internal, "creating a pipe instance", &e))?;
                self.pending = Some(next);
            }
            let connected = self.pending.as_ref().expect("a pending instance").connect().await;
            let server = self.pending.take().expect("a pending instance");
            // Keep the name alive before anything else happens with this client.
            match self.create_instance(false) {
                Ok(next) => self.pending = Some(next),
                Err(e) => tracing::warn!(os_error = e.raw_os_error(), "couldn't create the next pipe instance"),
            }
            match connected {
                Ok(()) => {}
                // The client connected and left before we looked.
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => continue,
                Err(e) => return Err(LwError::from_io(ErrorCode::Internal, "waiting for a pipe client", &e)),
            }
            match peer_pid(server.as_raw_handle() as HANDLE, Side::Client).and_then(|pid| {
                process_user_matches(pid, &self.own_sid)?;
                process_integrity_at_least(pid, self.own_integrity)
            }) {
                Ok(()) => return Ok(Connection { inner: Inner::PipeServer(server) }),
                Err(e) => {
                    tracing::warn!(code = %e.code, "refused a pipe client that failed the identity check");
                    let _ = server.disconnect();
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The endpoint lock is still held here, so the file is still this listener's.
        let _ = std::fs::remove_file(&self.name_file);
    }
}

#[derive(Clone, Copy)]
enum Side {
    Client,
    Server,
}

fn peer_pid(handle: HANDLE, side: Side) -> LwResult<u32> {
    let mut pid: u32 = 0;
    // SAFETY: `handle` is a live pipe handle owned by the caller's pipe object. Only `pid`
    // is written.
    let ok = unsafe {
        match side {
            Side::Client => GetNamedPipeClientProcessId(handle, &mut pid),
            Side::Server => GetNamedPipeServerProcessId(handle, &mut pid),
        }
    };
    if ok == 0 || pid == 0 {
        return Err(LwError::new(ErrorCode::PermissionDenied, "couldn't identify the process on the other end"));
    }
    Ok(pid)
}

pub(super) async fn connect(endpoint: &Endpoint) -> Result<Connection, ConnectError> {
    let own = OwnedSid::current_user().map_err(ConnectError::Failed)?;
    let own_integrity = current_integrity().map_err(ConnectError::Failed)?;
    let deadline = tokio::time::Instant::now() + BUSY_RETRY_FOR;
    loop {
        let name = match published_name(endpoint.name_file()) {
            Ok(Some(name)) => name,
            Ok(None) => return Err(ConnectError::NotListening),
            Err(e) => {
                return Err(ConnectError::Failed(LwError::from_io(
                    ErrorCode::PermissionDenied,
                    "reading the controller pipe name",
                    &e,
                )));
            }
        };
        // The default security QoS is SECURITY_IDENTIFICATION, so the server can't
        // impersonate this client.
        let refused = match ClientOptions::new().open(&name) {
            Ok(client) => {
                // Never send anything (a password included) to a pipe held by another user,
                // or by a program of this user at a lower integrity level.
                let checked = peer_pid(client.as_raw_handle() as HANDLE, Side::Server).and_then(|pid| {
                    process_user_matches(pid, &own)?;
                    process_integrity_at_least(pid, own_integrity)
                });
                match checked {
                    Ok(()) => return Ok(Connection { inner: Inner::PipeClient(client) }),
                    Err(e) => ConnectError::Failed(LwError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "the controller endpoint is held by a process that failed the identity check: {}",
                            e.message
                        ),
                    )),
                }
            }
            // A name left by a controller that's gone.
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => return Err(ConnectError::NotListening),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                ConnectError::Busy
            }
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => ConnectError::Failed(LwError::new(
                ErrorCode::PermissionDenied,
                "the controller endpoint exists but doesn't allow this user",
            )),
            Err(e) => {
                return Err(ConnectError::Failed(LwError::from_io(
                    ErrorCode::Internal,
                    "connecting to the controller",
                    &e,
                )));
            }
        };
        // Only a running controller holds the endpoint lock. Without one, the name is left
        // from a controller that's gone, and another program took it since: that's no
        // controller running, so a new one starts and publishes a new name.
        return Err(if controller_holds_lock(endpoint) {
            refused
        } else {
            ConnectError::NotListening
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_matches_itself() {
        let own = OwnedSid::current_user().unwrap();
        process_user_matches(std::process::id(), &own).unwrap();
    }

    #[test]
    fn child_process_of_the_same_user_matches() {
        let own = OwnedSid::current_user().unwrap();
        let system_root = std::env::var_os("SystemRoot").unwrap();
        let ping = std::path::Path::new(&system_root).join("System32").join("ping.exe");
        let mut child = std::process::Command::new(ping)
            .args(["-n", "3", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let result = process_user_matches(child.id(), &own);
        let _ = child.kill();
        let _ = child.wait();
        result.unwrap();
    }

    #[test]
    fn other_users_and_unknown_processes_are_refused() {
        let own = OwnedSid::current_user().unwrap();
        let system = OwnedSid::from_string_sid("S-1-5-18").unwrap();
        assert!(!own.equals(&system));
        assert!(system.equals(&OwnedSid::from_string_sid("S-1-5-18").unwrap()));
        // The process runs as us, so it doesn't match LocalSystem.
        assert_eq!(process_user_matches(std::process::id(), &system).unwrap_err().code, ErrorCode::PermissionDenied);
        // PID 0 and PID 4 (the System process) can't be inspected by a standard user.
        assert_eq!(process_user_matches(0, &own).unwrap_err().code, ErrorCode::PermissionDenied);
        assert!(process_user_matches(4, &own).is_err());
        assert!(OwnedSid::from_string_sid("not a sid").is_err());
    }

    #[test]
    fn own_sid_matches_platform_identity() {
        let text = lockwell_platform::user_identity().unwrap();
        let parsed = OwnedSid::from_string_sid(&text).unwrap();
        assert!(parsed.equals(&OwnedSid::current_user().unwrap()));
    }

    fn test_endpoint() -> (tempfile::TempDir, Endpoint) {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = lockwell_platform::AppDirs::under_base(tmp.path()).unwrap();
        let suffix = super::super::identity_hash(&tmp.path().to_string_lossy());
        let endpoint = Endpoint::for_user_with_suffix(&dirs, &suffix).unwrap();
        (tmp, endpoint)
    }

    /// The DACL of the pipe behind `handle`: whether it's protected from inheritance, then
    /// every ACE as (type, access mask, SID).
    fn pipe_dacl(handle: HANDLE) -> (bool, Vec<(u8, u32, OwnedSid)>) {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl, SE_DACL_PROTECTED,
        };
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is a live pipe handle opened with read access. `dacl` points into
        // `sd`, a LocalAlloc buffer freed at the end of this function.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetSecurityInfo failed");
        assert!(!dacl.is_null(), "a missing DACL would let everyone in");
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: `sd` is the valid descriptor returned above.
        assert_ne!(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) }, 0);
        let mut aces = Vec::new();
        // SAFETY: `dacl` is a valid ACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        for i in 0..u32::from(count) {
            let mut ace: *mut std::ffi::c_void = ptr::null_mut();
            // SAFETY: `i` is below the ACE count of this valid ACL.
            assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
            // SAFETY: every ACE starts with a header. Allowed and denied ACEs continue with
            // the mask and then the SID, which is all that's read here.
            let (kind, mask, sid) = unsafe {
                let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                (allowed.Header.AceType, allowed.Mask, &allowed.SidStart as *const u32 as PSID)
            };
            // SAFETY: `sid` points to the SID inside the ACE, alive until `sd` is freed.
            aces.push((kind, mask, unsafe { OwnedSid::copy_from(sid) }.unwrap()));
        }
        // SAFETY: `sd` was allocated by GetSecurityInfo and is freed once.
        unsafe { LocalFree(sd) };
        (control & SE_DACL_PROTECTED != 0, aces)
    }

    #[tokio::test]
    async fn the_live_pipe_grants_access_to_the_current_user_only() {
        const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
        let (_tmp, endpoint) = test_endpoint();
        let listener = Listener::bind(&endpoint).unwrap();
        let client = ClientOptions::new().open(listener.pipe_name()).unwrap();
        let (protected, aces) = pipe_dacl(client.as_raw_handle() as HANDLE);
        assert!(protected, "the DACL must not inherit anything");
        assert_eq!(aces.len(), 1, "exactly 1 entry: the current user");
        let (kind, mask, sid) = &aces[0];
        assert_eq!(*kind, ACCESS_ALLOWED_ACE_TYPE);
        assert!(*mask == GENERIC_ALL || *mask == FILE_ALL_ACCESS, "mask {mask:#x}");
        assert!(sid.equals(&OwnedSid::current_user().unwrap()));
        for other in ["S-1-1-0", "S-1-5-18", "S-1-5-32-544", "S-1-5-11", "S-1-5-2", "S-1-15-2-1"] {
            assert!(!sid.equals(&OwnedSid::from_string_sid(other).unwrap()), "{other} has access");
        }
    }

    #[tokio::test]
    async fn a_second_controller_is_refused_and_a_squatter_changes_nothing() {
        let (_tmp, endpoint) = test_endpoint();
        // Another program holds the name a fixed scheme would have used, and the old style
        // of name: neither stops the controller, whose name is new and random each time.
        let hash = super::super::identity_hash(&lockwell_platform::user_identity().unwrap());
        let _old_style =
            ServerOptions::new().first_pipe_instance(true).create(format!(r"\\.\pipe\lockwell-{hash}")).unwrap();
        let listener = Listener::bind(&endpoint).unwrap();
        assert!(valid_pipe_name(listener.pipe_name()), "{}", listener.pipe_name());
        assert_eq!(published_name(endpoint.name_file()).unwrap().as_deref(), Some(listener.pipe_name()));
        assert_eq!(Listener::bind(&endpoint).unwrap_err().code, ErrorCode::ItemBusy, "1 controller at a time");
        let first = listener.pipe_name().to_owned();
        drop(listener);
        assert_eq!(published_name(endpoint.name_file()).unwrap(), None, "the name goes with the controller");
        let listener = Listener::bind(&endpoint).unwrap();
        assert_ne!(listener.pipe_name(), first, "every start gets a new name");
    }

    /// A client's look at the lock, just as the controller starts (a cold start), doesn't
    /// make the start fail.
    #[tokio::test]
    async fn a_controller_starting_during_a_clients_look_at_the_lock_still_starts() {
        let (_tmp, endpoint) = test_endpoint();
        lockwell_platform::ensure_private_dir(endpoint.dir()).unwrap();
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(super::super::lock_path(endpoint.name_file()))
            .unwrap();
        probe.try_lock().unwrap();
        let released = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(probe);
        });
        let listener = Listener::bind(&endpoint).unwrap();
        released.join().unwrap();
        assert!(controller_holds_lock(&endpoint));
        // Many looks while it runs never take its lock away or stop it.
        for _ in 0..50 {
            assert!(controller_holds_lock(&endpoint));
        }
        drop(listener);
        assert!(!controller_holds_lock(&endpoint));
    }

    #[tokio::test]
    async fn a_name_left_by_a_controller_thats_gone_means_none_is_running() {
        let (_tmp, endpoint) = test_endpoint();
        lockwell_platform::ensure_private_dir(endpoint.dir()).unwrap();
        // A controller that crashed left its name, and nothing serves it.
        publish_name(endpoint.name_file(), &random_pipe_name()).unwrap();
        assert!(matches!(connect(&endpoint).await, Err(ConnectError::NotListening)));
        // Another program of this user serves that name now, but no controller runs.
        let stale = random_pipe_name();
        publish_name(endpoint.name_file(), &stale).unwrap();
        let _squatter = ServerOptions::new().first_pipe_instance(true).create(&stale).unwrap();
        assert!(!controller_holds_lock(&endpoint));
        // Garbage, or a name that isn't one Lockwell makes, is no name at all.
        for junk in ["", "not a pipe", r"\\.\pipe\other", r"\\server\pipe\lockwell-0123456789abcdef0123456789abcdef"] {
            std::fs::write(endpoint.name_file(), junk).unwrap();
            assert!(matches!(connect(&endpoint).await, Err(ConnectError::NotListening)), "{junk}");
        }
        std::fs::write(endpoint.name_file(), format!("{stale}{}", "0".repeat(100))).unwrap();
        assert_eq!(published_name(endpoint.name_file()).unwrap(), None, "too long");
        // A new controller replaces the stale name and is reached.
        let mut listener = Listener::bind(&endpoint).unwrap();
        assert!(controller_holds_lock(&endpoint));
        assert_ne!(listener.pipe_name(), stale);
        let (accepted, connected) = tokio::join!(listener.accept(), connect(&endpoint));
        accepted.unwrap();
        connected.unwrap();
    }

    #[tokio::test]
    async fn clients_through_the_network_redirector_are_refused() {
        let (_tmp, endpoint) = test_endpoint();
        let listener = Listener::bind(&endpoint).unwrap();
        let remote = |local: &str| local.replacen(r"\\.\pipe\", r"\\localhost\pipe\", 1);
        // A pipe without the flag shows whether loopback SMB works on this machine at all.
        let control_name = format!("{}-control", listener.pipe_name());
        let _control = ServerOptions::new().first_pipe_instance(true).create(&control_name).unwrap();
        let loopback_works = ClientOptions::new().open(remote(&control_name)).is_ok();
        let refused = ClientOptions::new().open(remote(listener.pipe_name()));
        assert!(refused.is_err(), "a remote client reached the controller pipe");
        if !loopback_works {
            eprintln!("loopback SMB isn't available here, so this only shows the pipe can't be reached remotely");
        }
        // The same pipe still takes local clients.
        ClientOptions::new().open(listener.pipe_name()).unwrap();
    }

    #[tokio::test]
    async fn a_local_client_of_the_same_user_is_accepted_and_checks_the_server() {
        let (_tmp, endpoint) = test_endpoint();
        let mut listener = Listener::bind(&endpoint).unwrap();
        let (accepted, connected) = tokio::join!(listener.accept(), connect(&endpoint));
        accepted.unwrap();
        connected.unwrap();
    }

    #[test]
    fn security_descriptor_is_built_for_the_user_only() {
        let sid = lockwell_platform::user_identity().unwrap();
        let sd = PipeSecurity::for_user(&sid).unwrap();
        let attrs = sd.attributes();
        assert!(!attrs.lpSecurityDescriptor.is_null());
        assert_eq!(attrs.bInheritHandle, 0);
        assert!(PipeSecurity::for_user("S-1-5-21-1;(A;;GA;;;WD)").is_err());
        assert!(PipeSecurity::for_user("WD").is_err());
    }
}
