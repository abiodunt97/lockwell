//! 1 desktop app per user on macOS. Windows and Linux use the single-instance plugin, which
//! talks over a per-user channel there (a named mutex and window message on Windows, the
//! user's D-Bus session bus on Linux). On macOS the plugin uses a socket with a fixed name in
//! the shared `/tmp`, which another account can create first: it would then get the item
//! path of every launch, the controller's warnings before an automatic lock included, and
//! the app would quit each time.
//!
//! Here the socket is `desktop.sock` in Lockwell's private (0700) runtime folder, through the
//! controller's own Unix transport: a stale socket is removed only when it's this user's and
//! nobody answers, and both sides check that the other runs as this user before anything is
//! sent. The first launch listens there. A later one sends its working folder and arguments,
//! waits for the answer and quits. Documents and URLs that macOS opens never start a second
//! process: they reach the running app as an event (`RunEvent::Opened`).

use std::path::PathBuf;
use std::time::Duration;

use lockwell_controller::framing::{read_frame, write_frame};
use lockwell_controller::transport::{Endpoint, Listener, connect};
use lockwell_core::{ErrorCode, LwError, LwResult};
use lockwell_platform::AppDirs;
use serde::{Deserialize, Serialize};

/// The socket's name in the runtime folder: `desktop.sock`.
const PROGRAM: &str = "desktop";
/// How long a launch tries to reach the first one, and how long each message may take.
const WAIT: Duration = Duration::from_secs(5);
/// Pause between tries while the first launch is still starting.
const RETRY: Duration = Duration::from_millis(50);

/// What a later launch hands to the first: where it was started and its arguments, without
/// the program name. `None` for arguments that aren't text, which make an invalid request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub cwd: PathBuf,
    pub args: Option<Vec<String>>,
}

impl Launch {
    /// This process's launch.
    pub fn this() -> Self {
        let args: Result<Vec<String>, _> = std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect();
        Self { cwd: std::env::current_dir().unwrap_or_default(), args: args.ok() }
    }
}

/// How this launch goes on.
pub enum Start {
    /// It's the first: it serves later launches with this listener ([`serve`]).
    First(Listener),
    /// The first launch took the request, so this one quits.
    HandedOver,
    /// Neither worked (an unusable runtime folder, for example), so it runs on its own.
    Alone,
}

/// The endpoint in `dirs`' runtime folder.
pub fn endpoint(dirs: &AppDirs) -> LwResult<Endpoint> {
    Endpoint::for_program(dirs, PROGRAM)
}

/// Become the first launch, or hand `launch` to the running one. Needs a Tokio runtime.
pub async fn start(endpoint: &Endpoint, launch: &Launch) -> Start {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match Listener::bind(endpoint) {
            Ok(listener) => return Start::First(listener),
            // Another launch holds the endpoint.
            Err(error) if error.code == ErrorCode::ItemBusy => {}
            Err(error) => {
                eprintln!("Lockwell runs without the single-instance check: {error}");
                return Start::Alone;
            }
        }
        match hand_over(endpoint, launch).await {
            Ok(()) => return Start::HandedOver,
            // The first launch is still starting, or just quit.
            Err(_) if tokio::time::Instant::now() < deadline => tokio::time::sleep(RETRY).await,
            Err(error) => {
                eprintln!("Lockwell couldn't reach the window that's already open: {error}");
                return Start::Alone;
            }
        }
    }
}

/// Send `launch` to the first launch and wait until it took it.
async fn hand_over(endpoint: &Endpoint, launch: &Launch) -> LwResult<()> {
    let mut connection = connect(endpoint).await.map_err(|error| error.into_lw_error())?;
    let failed = |what: &str| LwError::new(ErrorCode::ItemBusy, format!("the running app didn't {what}"));
    write_frame(&mut connection, launch, WAIT).await.map_err(|_| failed("take the request"))?;
    read_frame(&mut connection, Some(WAIT), WAIT).await.map_err(|_| failed("answer"))?;
    Ok(())
}

/// Serve later launches: each one's request goes to `on_launch`, 1 at a time. Only
/// processes of this user get through ([`Listener::accept`]).
pub async fn serve(mut listener: Listener, on_launch: impl Fn(Launch)) {
    loop {
        let mut connection = match listener.accept().await {
            Ok(connection) => connection,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let Ok(bytes) = read_frame(&mut connection, Some(WAIT), WAIT).await else { continue };
        let Ok(launch) = serde_json::from_slice::<Launch>(&bytes) else { continue };
        // The answer only says the request arrived.
        let _ = write_frame(&mut connection, &true, WAIT).await;
        on_launch(launch);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A base folder short enough for a socket path.
    fn base() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("lw").tempdir_in("/tmp").unwrap()
    }

    fn launch(args: &[&str]) -> Launch {
        Launch { cwd: PathBuf::from("/Users/sam"), args: Some(args.iter().map(|arg| (*arg).to_owned()).collect()) }
    }

    #[tokio::test]
    async fn a_later_launch_is_handed_to_the_first_through_the_private_folder() {
        let tmp = base();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let endpoint = endpoint(&dirs).unwrap();
        assert_eq!(endpoint.socket_path(), dirs.runtime_dir.join("desktop.sock"));
        assert!(!endpoint.socket_path().starts_with("/tmp/app_"), "not the plugin's shared socket");
        let Start::First(listener) = start(&endpoint, &launch(&[])).await else { panic!("the first launch listens") };
        let folder = std::fs::metadata(&dirs.runtime_dir).unwrap();
        assert_eq!(folder.mode() & 0o777, 0o700, "only this user can reach the socket");
        assert_eq!(folder.uid(), std::fs::metadata(tmp.path()).unwrap().uid());
        let socket = std::fs::symlink_metadata(endpoint.socket_path()).unwrap();
        assert_eq!(socket.permissions().mode() & 0o777, 0o600);

        let received = Arc::new(Mutex::new(Vec::new()));
        let server = {
            let received = Arc::clone(&received);
            tokio::spawn(serve(listener, move |launch| received.lock().unwrap().push(launch)))
        };
        let later = launch(&["auto-lock", "/Users/sam/Tax 2026 & receipts.lwfolder"]);
        assert!(matches!(start(&endpoint, &later).await, Start::HandedOver));
        let other = Launch { cwd: PathBuf::from("/"), args: None };
        assert!(matches!(start(&endpoint, &other).await, Start::HandedOver));
        assert_eq!(*received.lock().unwrap(), vec![later, other]);
        server.abort();
    }

    #[tokio::test]
    async fn a_socket_left_by_a_first_launch_that_crashed_is_replaced() {
        let tmp = base();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let endpoint = endpoint(&dirs).unwrap();
        lockwell_platform::ensure_private_dir(&dirs.runtime_dir).unwrap();
        drop(std::os::unix::net::UnixListener::bind(endpoint.socket_path()).unwrap());
        assert!(endpoint.socket_path().exists(), "a stale socket");
        assert!(matches!(start(&endpoint, &launch(&[])).await, Start::First(_)));
    }

    #[tokio::test]
    async fn something_else_at_the_socket_path_gets_nothing() {
        let tmp = base();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let endpoint = endpoint(&dirs).unwrap();
        lockwell_platform::ensure_private_dir(&dirs.runtime_dir).unwrap();
        std::fs::write(endpoint.socket_path(), b"planted").unwrap();
        // Not a socket of this user: the launch runs on its own and sends nothing anywhere.
        assert!(matches!(start(&endpoint, &launch(&["open", "/a/b.lwfolder"])).await, Start::Alone));
        assert_eq!(std::fs::read(endpoint.socket_path()).unwrap(), b"planted");
    }

    #[test]
    fn a_launch_travels_unchanged_and_nothing_else_is_taken() {
        let with_args = launch(&["open", "Finance.lwfolder"]);
        let json = serde_json::to_vec(&with_args).unwrap();
        assert_eq!(serde_json::from_slice::<Launch>(&json).unwrap(), with_args);
        assert!(serde_json::from_slice::<Launch>(br#"{"cwd":"/","args":[],"extra":1}"#).is_err());
    }
}
