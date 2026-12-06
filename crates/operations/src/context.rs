//! Everything a workflow needs from the outside world, behind traits so tests can replace it.

use std::path::Path;
#[cfg(any(test, feature = "testing"))]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(test, feature = "testing"))]
use std::sync::Mutex;

use lockwell_core::{ErrorCode, LwError, LwResult, SessionId};
use lockwell_engine_api::{MountTarget, VaultEngine, WorkerConfig, WorkerEngine};
use lockwell_platform::MountTargetSpec;
use lockwell_storage::ScanPolicy;

use crate::journal::Journal;

/// Starts engine workers. One worker per operation or unlock session.
pub trait EngineFactory: Send + Sync {
    fn spawn(&self) -> LwResult<Box<dyn VaultEngine>>;
}

/// Spawns the real Java worker.
pub struct WorkerEngineFactory {
    pub config: WorkerConfig,
}

impl EngineFactory for WorkerEngineFactory {
    fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
        Ok(Box::new(WorkerEngine::spawn(&self.config)?))
    }
}

/// OS integration used by workflows.
pub trait PlatformHooks: Send + Sync {
    /// `INVALID_SELECTION` for drive roots, system locations and Lockwell's own folders.
    fn check_selectable(&self, path: &Path) -> LwResult<()>;
    /// Pick a private mount location for a new session.
    fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget>;
    /// Give a mount location back after a verified unmount. Never deletes non-empty folders.
    fn release_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()>;
    /// Detach the mount of a session whose engine process has exited (a FUSE mount on macOS
    /// and Linux outlives it). Nothing to do for a Windows drive or a directory that isn't
    /// a mount point.
    fn detach_dead_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()>;
    /// Show a folder in the native file manager.
    fn open_folder(&self, path: &Path) -> LwResult<()>;
    /// Open a regular file with the user's default app for its type (a protected file after
    /// unlock). Programs, scripts and other types that would run code are refused with
    /// `INVALID_SELECTION` and never started.
    fn open_file(&self, path: &Path) -> LwResult<()>;
}

/// The real platform layer.
pub struct RealPlatform;

impl PlatformHooks for RealPlatform {
    fn check_selectable(&self, path: &Path) -> LwResult<()> {
        lockwell_platform::check_selectable(path)
    }

    fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget> {
        Ok(match lockwell_platform::allocate_mount_target(session)? {
            MountTargetSpec::DriveLetter { letter, .. } => MountTarget::DriveLetter(letter),
            MountTargetSpec::Directory { path, .. } => MountTarget::Directory(path),
        })
    }

    fn release_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
        let spec = match target {
            MountTarget::DriveLetter(letter) => MountTargetSpec::DriveLetter { session_id: session, letter: *letter },
            MountTarget::Directory(path) => MountTargetSpec::Directory { session_id: session, path: path.clone() },
        };
        lockwell_platform::release_mount_target(&spec)
    }

    fn detach_dead_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
        let spec = match target {
            MountTarget::DriveLetter(letter) => MountTargetSpec::DriveLetter { session_id: session, letter: *letter },
            MountTarget::Directory(path) => MountTargetSpec::Directory { session_id: session, path: path.clone() },
        };
        lockwell_platform::detach_dead_mount(&spec)
    }

    fn open_folder(&self, path: &Path) -> LwResult<()> {
        lockwell_platform::open_folder(path)
    }

    fn open_file(&self, path: &Path) -> LwResult<()> {
        lockwell_platform::open_with_default_app(path)
    }
}

/// What an injected fault does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Simulate a process crash or power loss: the workflow must return at once without
    /// running any compensation, exactly as if it had died at this point.
    Crash,
    /// Simulate an ordinary failure (disk full, permission denied, network drop) at this
    /// point. Normal error handling runs.
    Fail(ErrorCode),
}

/// Deterministic fault injection at named points (plan section 14.2 "Failures").
pub trait FaultInjector: Send + Sync {
    /// Called at every fault point. `None` means carry on.
    fn at(&self, point: &str) -> Option<Fault>;
}

/// Production injector: never injects anything.
pub struct NoFaults;

impl FaultInjector for NoFaults {
    fn at(&self, _point: &str) -> Option<Fault> {
        None
    }
}

const INJECTED_CRASH_PREFIX: &str = "injected crash at ";

/// True when `err` came from [`Fault::Crash`]. Workflows must not run compensation for it.
pub fn is_injected_crash(err: &LwError) -> bool {
    err.code == ErrorCode::Internal && err.message.starts_with(INJECTED_CRASH_PREFIX)
}

/// Shared state for running workflows.
pub struct OpContext {
    pub engines: Arc<dyn EngineFactory>,
    pub journal: Journal,
    pub platform: Arc<dyn PlatformHooks>,
    pub faults: Arc<dyn FaultInjector>,
    pub scan_policy: ScanPolicy,
    /// Optional user-chosen device label written into claims. Never a host name by default.
    pub device_label: Option<String>,
}

impl OpContext {
    /// Check a fault point. Every workflow calls this before and after each step that
    /// changes durable state, with a stable point name such as `protect:before-retire`.
    pub fn fault(&self, point: &str) -> LwResult<()> {
        match self.faults.at(point) {
            None => Ok(()),
            Some(Fault::Crash) => Err(LwError::new(ErrorCode::Internal, format!("{INJECTED_CRASH_PREFIX}{point}"))),
            Some(Fault::Fail(code)) => Err(LwError::new(code, format!("injected failure at {point}"))),
        }
    }
}

/// Scripted fault injector for tests. Records every point it sees, so a test can first
/// run a workflow once to enumerate its points and then crash at each one in turn.
#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
pub struct ScriptedFaults {
    state: Mutex<ScriptedState>,
}

#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
struct ScriptedState {
    /// Point, how many more times it must be reached before the fault fires, fault.
    rules: Vec<(String, usize, Fault)>,
    seen: Vec<String>,
}

#[cfg(any(test, feature = "testing"))]
impl ScriptedFaults {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject `fault` the next time `point` is reached.
    pub fn inject(&self, point: &str, fault: Fault) {
        self.inject_nth(point, 1, fault);
    }

    /// Inject `fault` the `occurrence`-th time (counting from 1) `point` is reached from
    /// now on. Each rule fires once.
    pub fn inject_nth(&self, point: &str, occurrence: usize, fault: Fault) {
        assert!(occurrence >= 1, "occurrences count from 1");
        self.state.lock().expect("fault state").rules.push((point.to_string(), occurrence, fault));
    }

    /// True when every injected fault has fired.
    pub fn fired(&self) -> bool {
        self.state.lock().expect("fault state").rules.is_empty()
    }

    /// Every point reached so far, in order.
    pub fn seen(&self) -> Vec<String> {
        self.state.lock().expect("fault state").seen.clone()
    }
}

#[cfg(any(test, feature = "testing"))]
impl FaultInjector for ScriptedFaults {
    fn at(&self, point: &str) -> Option<Fault> {
        let mut st = self.state.lock().expect("fault state");
        st.seen.push(point.to_string());
        let idx = st.rules.iter().position(|(p, _, _)| p == point)?;
        if st.rules[idx].1 > 1 {
            st.rules[idx].1 -= 1;
            return None;
        }
        Some(st.rules.remove(idx).2)
    }
}

/// Platform hooks for tests: everything is selectable unless listed, mounts go to fresh
/// directories under a temp root, and opening a folder or a file only records the request.
/// Never starts a program.
#[cfg(any(test, feature = "testing"))]
pub struct FakePlatform {
    pub mount_root: PathBuf,
    pub refused: Mutex<Vec<PathBuf>>,
    pub opened: Mutex<Vec<PathBuf>>,
    /// Files [`PlatformHooks::open_file`] was asked to open and would have opened.
    pub opened_files: Mutex<Vec<PathBuf>>,
}

#[cfg(any(test, feature = "testing"))]
impl FakePlatform {
    pub fn new(mount_root: &Path) -> Self {
        Self {
            mount_root: mount_root.to_path_buf(),
            refused: Mutex::default(),
            opened: Mutex::default(),
            opened_files: Mutex::default(),
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl PlatformHooks for FakePlatform {
    fn check_selectable(&self, path: &Path) -> LwResult<()> {
        if self.refused.lock().expect("refused").iter().any(|p| p == path) {
            return Err(LwError::new(ErrorCode::InvalidSelection, "refused by test platform"));
        }
        Ok(())
    }

    fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget> {
        let dir = self.mount_root.join(session.to_canonical());
        std::fs::create_dir_all(&dir).map_err(|e| LwError::from_io(ErrorCode::MountFailed, "test mount dir", &e))?;
        Ok(MountTarget::Directory(dir))
    }

    fn release_mount(&self, _session: SessionId, target: &MountTarget) -> LwResult<()> {
        if let MountTarget::Directory(dir) = target {
            let _ = std::fs::remove_dir(dir);
        }
        Ok(())
    }

    /// The fake mount is a plain directory, so there's nothing to detach.
    fn detach_dead_mount(&self, _session: SessionId, _target: &MountTarget) -> LwResult<()> {
        Ok(())
    }

    fn open_folder(&self, path: &Path) -> LwResult<()> {
        self.opened.lock().expect("opened").push(path.to_path_buf());
        Ok(())
    }

    /// Refuses what Windows refuses to open automatically, judged by name only (the real
    /// check also asks the shell), and records everything else.
    fn open_file(&self, path: &Path) -> LwResult<()> {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        if lockwell_platform::open::windows_refuses_auto_open(name, None) {
            return Err(LwError::new(ErrorCode::InvalidSelection, "refused by test platform: a program or script"));
        }
        self.opened_files.lock().expect("opened files").push(path.to_path_buf());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_faults_fire_once_and_record() {
        let f = ScriptedFaults::new();
        f.inject("b", Fault::Crash);
        assert_eq!(f.at("a"), None);
        assert_eq!(f.at("b"), Some(Fault::Crash));
        assert_eq!(f.at("b"), None);
        assert_eq!(f.seen(), vec!["a", "b", "b"]);
        assert!(f.fired());
    }

    #[test]
    fn scripted_faults_can_target_a_later_occurrence() {
        let f = ScriptedFaults::new();
        f.inject_nth("p", 2, Fault::Fail(ErrorCode::NetworkUnavailable));
        assert_eq!(f.at("p"), None);
        assert!(!f.fired());
        assert_eq!(f.at("p"), Some(Fault::Fail(ErrorCode::NetworkUnavailable)));
        assert_eq!(f.at("p"), None);
        assert!(f.fired());
    }

    #[test]
    fn injected_crash_is_recognisable() {
        let e = LwError::new(ErrorCode::Internal, format!("{INJECTED_CRASH_PREFIX}x"));
        assert!(is_injected_crash(&e));
        assert!(!is_injected_crash(&LwError::internal("other")));
    }
}
