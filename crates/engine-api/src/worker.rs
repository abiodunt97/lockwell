//! [`WorkerEngine`]: the real [`VaultEngine`], backed by the Java worker process
//! (`docs/engine-worker-protocol.md` section 1).
//!
//! * The worker is started with an argument array, never a shell string. Paths and
//!   passwords travel only on stdin.
//! * stdout is read by a thread inside [`ProtocolClient`]. stderr is drained by another
//!   thread into a 64 KiB ring buffer that is only exposed through
//!   [`WorkerEngine::stderr_tail`], never copied into errors or logs.
//! * The worker is never killed while a mount may be active. Dropping the engine closes
//!   stdin, so the worker closes its vaults, retries graceful unmounts and exits by itself.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use lockwell_core::layout::ENGINE_CRYPTOMATOR_V8;
use lockwell_core::{
    AccessMode, CancelToken, EngineVaultId, ErrorCode, LwError, LwResult, OperationId, Progress, ProgressPhase,
    ProgressSink, Secret,
};
use serde::de::DeserializeOwned;

use crate::client::{ClientState, ClientTimings, ProtocolClient};
use crate::engine::{
    CloseReport, EngineCapabilities, EngineInfo, MountActivity, MountInfo, MountTarget, RewrapStatus, TreeEntry,
    TreeEntryKind, TreeSummary, UnmountOutcome, VaultAudit, VaultEngine, VaultHandle, absolute_utf8,
    check_metadata_path, check_password, check_portable_vault_path, check_vault_path, check_volume_name,
    metadata_json_problem, next_engine_instance,
};
use crate::protocol::{
    AuditVaultResult, AuthenticateResult, EmptyResult, EntryEvent, Event, HelloResult, InitializeResult, InnerStr,
    MountActivityResult, MountResult, PROTOCOL_VERSION, ReadMetadataResult, RequestOp, RewrapFinishResult,
    RewrapStatusResult, SecretStr, TreeResult, UnmountResult, UnmountStatus, WireEntryKind, is_valid_handle,
    is_valid_vault_path, parse_sha256_hex,
};

/// Size of the stderr ring buffer.
pub const STDERR_RING_BYTES: usize = 64 * 1024;
/// How long `Drop` waits for the worker to exit after closing its stdin.
pub const DROP_EXIT_WAIT: Duration = Duration::from_secs(5);
/// How long `shutdown` waits for the worker to exit after it answered.
const SHUTDOWN_EXIT_WAIT: Duration = Duration::from_secs(10);
/// How long to wait for an exit status after the worker's stdout closed.
const EXIT_STATUS_WAIT: Duration = Duration::from_secs(2);

/// The only variables of the controller's environment the worker gets. The JVM, the C library
/// and the dynamic linker read many others that load code or change how the worker runs
/// (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`, `_JAVA_SPLASH_FILE`,
/// `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `LOCPATH`, `GCONV_PATH`, `MALLOC_*`), so the list
/// names what's needed instead of what's dangerous:
///
/// * the search path for the helpers the mount layers start (`fusermount3` is looked for in
///   fixed folders first), the home and temporary folders, and the user's names,
/// * the locale, which on Linux sets the character set of file names,
/// * `XDG_RUNTIME_DIR` on Linux,
/// * on Windows the system folders and settings that system libraries, the temporary folder
///   and child processes expect. Windows compares these names without regard to case.
///
/// The FUSE layers need nothing else: libfuse sets the variables its mount helpers read
/// (`_FUSE_COMMFD` and others) itself.
const WORKER_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_COLLATE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_ADDRESS",
    "LC_IDENTIFICATION",
    "LC_MEASUREMENT",
    "LC_NAME",
    "LC_PAPER",
    "LC_TELEPHONE",
    "XDG_RUNTIME_DIR",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "ComSpec",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

/// True when `name` is on [`WORKER_ENV`]. Windows ignores the case of variable names.
fn worker_env_allows(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    WORKER_ENV.iter().any(|allowed| {
        if cfg!(windows) {
            allowed.eq_ignore_ascii_case(name)
        } else {
            *allowed == name
        }
    })
}

/// The worker's environment: the variables of `vars` that are on [`WORKER_ENV`].
fn worker_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    vars.into_iter().filter(|(name, _)| worker_env_allows(name)).collect()
}

/// Windows `CREATE_NO_WINDOW` process creation flag.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// True when the locale that sets the character set names UTF-8. POSIX order: the first of
/// `LC_ALL`, `LC_CTYPE` and `LANG` that's set and not empty counts. Nothing set is the
/// `C` locale, which is ASCII.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn locale_is_utf8(lookup: impl Fn(&str) -> Option<OsString>) -> bool {
    for name in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Some(value) = lookup(name).filter(|value| !value.is_empty()) {
            let value = value.to_string_lossy().to_ascii_lowercase();
            return value.contains("utf-8") || value.contains("utf8");
        }
    }
    false
}

/// How to start the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    /// The Java launcher (`java` or `java.exe`) of the bundled runtime.
    pub java: PathBuf,
    /// `lockwell-worker.jar`.
    pub jar: PathBuf,
    /// Private per-user directory for JVM crash files (`hs_err_<pid>.log` and the JIT replay
    /// file `replay_pid<pid>.log`).
    pub error_dir: PathBuf,
    /// Time without any output from the worker before the running request is cancelled.
    pub op_inactivity_timeout: Duration,
    /// Time the worker gets to answer its first `hello` after it was started. A worker that
    /// hasn't answered by then is killed and the start fails with `DEPENDENCY_MISSING`.
    pub start_timeout: Duration,
}

impl WorkerConfig {
    pub const ENV_JAVA: &'static str = "LOCKWELL_JAVA";
    pub const ENV_WORKER_JAR: &'static str = "LOCKWELL_WORKER_JAR";
    pub const JAR_FILE_NAME: &'static str = "lockwell-worker.jar";
    pub const DEFAULT_OP_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(300);
    pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(30);

    pub fn new(java: impl Into<PathBuf>, jar: impl Into<PathBuf>, error_dir: impl Into<PathBuf>) -> Self {
        Self {
            java: java.into(),
            jar: jar.into(),
            error_dir: error_dir.into(),
            op_inactivity_timeout: Self::DEFAULT_OP_INACTIVITY_TIMEOUT,
            start_timeout: Self::DEFAULT_START_TIMEOUT,
        }
    }

    /// Find the runtime and the worker jar: in debug builds `LOCKWELL_JAVA` and
    /// `LOCKWELL_WORKER_JAR` first, then `<base>/runtime/bin/java(.exe)` and
    /// `<base>/engine/lockwell-worker.jar`. The base is the program's folder, or in a macOS
    /// app bundle its `Contents/Resources` (see [`bundled_base`]). `DEPENDENCY_MISSING` if a file
    /// isn't there. A variable that is set must name an existing absolute file: there is no
    /// silent fallback.
    ///
    /// Release builds ignore both variables and only ever start the runtime and the worker
    /// installed next to them. The worker receives every password, so a variable left in
    /// the environment (or set by another program) must never be able to swap it.
    pub fn discover(error_dir: impl Into<PathBuf>) -> LwResult<Self> {
        // The real program, not a link to it ([`program_path`]): the runtime and the worker
        // installed with it, never what someone put next to a link.
        let exe_dir = program_path().ok().and_then(|p| p.parent().map(Path::to_path_buf));
        let from_env = |name: &str| {
            if cfg!(debug_assertions) {
                std::env::var_os(name)
            } else {
                None
            }
        };
        Self::discover_from(
            from_env(Self::ENV_JAVA),
            from_env(Self::ENV_WORKER_JAR),
            exe_dir.as_deref(),
            error_dir.into(),
        )
        .map_err(after_update)
    }

    fn discover_from(
        env_java: Option<OsString>,
        env_jar: Option<OsString>,
        exe_dir: Option<&Path>,
        error_dir: PathBuf,
    ) -> LwResult<Self> {
        let java_name = if cfg!(windows) { "java.exe" } else { "java" };
        let base = exe_dir.map(bundled_base);
        let java = pick_file(
            env_java,
            Self::ENV_JAVA,
            base.as_ref().map(|d| d.join("runtime").join("bin").join(java_name)),
            "the bundled Java runtime",
        )?;
        let jar = pick_file(
            env_jar,
            Self::ENV_WORKER_JAR,
            base.as_ref().map(|d| d.join("engine").join(Self::JAR_FILE_NAME)),
            "the engine worker",
        )?;
        Ok(Self::new(java, jar, error_dir))
    }

    /// The exact JVM argument array: the hardening flags from protocol section 1, then
    /// `-jar <jar>`. Nothing else.
    ///
    /// The JVM writes its own output to stdout by default: unified logging warnings and errors
    /// (`-Xlog` starts as `all=warning:stdout`) and other VM messages such as crash banners.
    /// stdout is the protocol channel, so one such line would break the protocol and stop the
    /// worker, also while it serves a mount. `-XX:+DisplayVMOutputToStderr`, `-Xlog:disable` and
    /// `-Xlog:all=warning:stderr` send all of it to stderr.
    pub fn jvm_args(&self) -> LwResult<Vec<OsString>> {
        let dir = absolute_utf8(&self.error_dir, "worker error directory")
            .map_err(|e| LwError::new(ErrorCode::DependencyMissing, e.message))?;
        // The JVM expands %p in ErrorFile and ReplayDataFile. A literal % must be written as %%.
        let escaped_dir = dir.replace('%', "%%");
        let error_file = Path::new(&escaped_dir).join("hs_err_%p.log");
        let mut error_arg = OsString::from("-XX:ErrorFile=");
        error_arg.push(error_file.as_os_str());
        // A JIT compiler crash writes a replay file as well (DumpReplayDataOnError is on by
        // default), into the working directory or else the temp directory, which is shared on
        // Linux. It belongs in the private directory with the crash log.
        let replay_file = Path::new(&escaped_dir).join("replay_pid%p.log");
        let mut replay_arg = OsString::from("-XX:ReplayDataFile=");
        replay_arg.push(replay_file.as_os_str());
        let mut args: Vec<OsString> = vec![
            "-XX:+DisableAttachMechanism".into(),
            "-XX:-CreateCoredumpOnCrash".into(),
            "-XX:+DisplayVMOutputToStderr".into(),
            "-Xlog:disable".into(),
            "-Xlog:all=warning:stderr".into(),
            error_arg,
            replay_arg,
            "-Xmx512m".into(),
            "-Xss2m".into(),
            "-XX:+UseSerialGC".into(),
            "--enable-native-access=ALL-UNNAMED".into(),
            "-Dfile.encoding=UTF-8".into(),
            "-Dstdout.encoding=UTF-8".into(),
        ];
        // macOS and Linux: the JVM leaves SIGHUP, SIGINT and SIGTERM alone, so the worker keeps
        // the dispositions it was started with: ignored ([`ignore_termination_signals`]). At
        // logout and shutdown every process gets SIGTERM at once, and the controller still
        // needs its workers to lock their items cleanly.
        if cfg!(unix) {
            args.push("-Xrs".into());
        }
        if let Some(cache) = self.aot_cache() {
            let mut arg = OsString::from("-XX:AOTCache=");
            arg.push(cache.as_os_str());
            args.push(arg);
        }
        args.push("-jar".into());
        args.push(self.jar.clone().into_os_string());
        Ok(args)
    }

    /// The worker's startup cache, `lockwell-worker.aot` beside the jar, when it's there. The
    /// build makes it from a training run of this jar on this runtime (`scripts/worker_aot.py`),
    /// so Java starts with the worker's classes already loaded and linked: about half a second
    /// less for each lock and unlock. It's as trusted as the jar beside it. Java checks that it
    /// was made from this runtime and this jar, with these options, and starts without it when
    /// it wasn't (a warning on stderr), so a stale cache only costs speed.
    pub fn aot_cache(&self) -> Option<PathBuf> {
        let cache = self.jar.with_extension("aot");
        cache.is_file().then_some(cache)
    }
}

/// This program's own path with every link resolved on macOS and Linux, where a program can
/// be started through a link (`/usr/local/bin/lockwell` to the app bundle). Everything Lockwell
/// looks for next to itself (the runtime, the worker, the desktop app, the controller) is then
/// found next to the real program, never next to the link. Windows keeps the path as Windows
/// gives it: a canonical path there has a `\\?\` prefix that Java's launcher can't use.
///
/// Linux: once the installed program was replaced or removed while this process runs (a
/// package upgrade), the kernel names it `<path> (deleted)`, which doesn't exist. The path it
/// was started from is used then: the new version's siblings are there, or nothing is, and
/// [`program_replaced`] tells the caller so it can say "restart Lockwell".
pub fn program_path() -> io::Result<PathBuf> {
    let path = std::env::current_exe()?;
    if !cfg!(unix) {
        return Ok(path);
    }
    match fs::canonicalize(&path) {
        Ok(real) => Ok(real),
        Err(error) => match without_deleted_suffix(&path) {
            // The kernel's path has no link in it. Where the new version is a link, follow it.
            Some(started_from) => Ok(fs::canonicalize(&started_from).unwrap_or(started_from)),
            None => Err(error),
        },
    }
}

/// True when the program file this process was started from was replaced or removed since
/// (Linux: an upgrade while Lockwell runs). The runtime, the worker and the other programs
/// next to it are then of another version, or gone. Always false elsewhere: macOS and Windows
/// keep naming the path the program was started from.
pub fn program_replaced() -> bool {
    cfg!(target_os = "linux") && std::env::current_exe().is_ok_and(|path| without_deleted_suffix(&path).is_some())
}

/// What a user is told to do when [`program_replaced`] says this program is of an older
/// version than the files next to it.
pub const RESTART_AFTER_UPDATE: &str =
    "Lockwell was updated while it was running. Lock every item, then quit Lockwell and start it again";

/// `error` with [`RESTART_AFTER_UPDATE`] added when [`program_replaced`]: a sibling that's
/// missing or of another version is then why it failed.
pub fn after_update(error: LwError) -> LwError {
    if !program_replaced() {
        return error;
    }
    let message = format!("{}. {RESTART_AFTER_UPDATE}", error.message);
    LwError::new(error.code, message)
}

/// `path` without the ` (deleted)` that Linux adds to a program's path in `/proc/self/exe`
/// once its file is gone. `None` for any other path, and for one that exists as it is.
fn without_deleted_suffix(path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let kept = bytes.strip_suffix(b" (deleted)")?;
        if kept.is_empty() || fs::symlink_metadata(path).is_ok() {
            return None;
        }
        Some(PathBuf::from(OsStr::from_bytes(kept)))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Start the worker with SIGHUP, SIGINT and SIGTERM ignored. Together with `-Xrs` the JVM
/// keeps them ignored. The controller stops workers through the protocol (stdin), never by
/// signal, and a worker whose controller is gone ends by itself once its stdin closes.
#[cfg(unix)]
fn ignore_termination_signals(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are allowed. `signal` is one, and it can only fail for an
    // invalid signal number, which these aren't. Ignored dispositions survive exec.
    unsafe {
        cmd.pre_exec(|| {
            for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
                libc::signal(signal, libc::SIG_IGN);
            }
            Ok(())
        });
    }
}

/// Windows: start the worker outside the job object this process is in, where the job allows
/// it ([`spawn_breaking_away`]).
#[cfg(windows)]
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

/// Start `cmd`. On Windows it breaks away from the job object this process is in: hosts such as
/// SSH sessions and CI runners close their job when they're done, and that kills every process
/// in it, a worker that serves a drive included. A job that doesn't allow breaking away refuses
/// the flag (access denied), and the start is tried again without it.
pub fn spawn_breaking_away(cmd: &mut Command, base_flags: u32) -> io::Result<Child> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(base_flags | CREATE_BREAKAWAY_FROM_JOB);
        match cmd.spawn() {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                cmd.creation_flags(base_flags);
                cmd.spawn()
            }
            other => other,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = base_flags;
        cmd.spawn()
    }
}

/// Where the bundled runtime and worker live for a program in `exe_dir`. In a macOS app
/// bundle the program is in `Contents/MacOS`, which code signing reserves for signed code, so
/// they're in `Contents/Resources`. Everywhere else they're next to the program.
fn bundled_base(exe_dir: &Path) -> PathBuf {
    let in_app_bundle = cfg!(target_os = "macos")
        && exe_dir.file_name().is_some_and(|name| name == "MacOS")
        && exe_dir.parent().and_then(Path::file_name).is_some_and(|name| name == "Contents");
    match exe_dir.parent() {
        Some(contents) if in_app_bundle => contents.join("Resources"),
        _ => exe_dir.to_path_buf(),
    }
}

fn pick_file(env_value: Option<OsString>, env_name: &str, bundled: Option<PathBuf>, what: &str) -> LwResult<PathBuf> {
    if let Some(value) = env_value.filter(|v| !v.is_empty()) {
        let path = PathBuf::from(value);
        if path.is_absolute() && path.is_file() {
            return Ok(path);
        }
        return Err(LwError::new(
            ErrorCode::DependencyMissing,
            format!("{env_name} is set but doesn't name an existing absolute file"),
        ));
    }
    match bundled {
        Some(path) if path.is_file() => Ok(path),
        _ => Err(LwError::new(ErrorCode::DependencyMissing, format!("{what} wasn't found next to Lockwell"))),
    }
}

/// Windows `java.exe` reads its own location and its arguments in the ANSI code page
/// (protocol section 1). From a runtime folder with a character outside that code page it
/// stops with "could not find java.dll", and such a jar path gives "Unable to access
/// jarfile". Refuse both paths before starting, with a message that says what to do.
///
/// The crash file directory is passed as an argument too, but it isn't checked: the JVM
/// starts anyway and only falls back to another place for its crash files (protocol
/// section 1).
#[cfg(windows)]
fn check_launch_paths(config: &WorkerConfig) -> LwResult<()> {
    let code_page = ansi::active_code_page();
    for (path, what) in [(&config.java, "Java runtime"), (&config.jar, "engine worker")] {
        if !ansi::fits_code_page(code_page, path.as_os_str()) {
            return Err(LwError::new(
                ErrorCode::DependencyMissing,
                format!(
                    "the {what} is in a folder whose path has characters outside the Windows ANSI code page \
                     ({code_page}), and Java can't start from there. Install it in a folder whose path uses only \
                     ASCII characters"
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_launch_paths(_config: &WorkerConfig) -> LwResult<()> {
    Ok(())
}

#[cfg(windows)]
mod ansi {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Globalization::{
        CP_UTF8, GetACP, WC_ERR_INVALID_CHARS, WC_NO_BEST_FIT_CHARS, WideCharToMultiByte,
    };

    /// The active ANSI code page of this process (`GetACP`).
    pub(super) fn active_code_page() -> u32 {
        // SAFETY: GetACP takes no arguments and only reads process state.
        unsafe { GetACP() }
    }

    /// True when every character of `text` has an exact equivalent in `code_page`. No
    /// best-fit mapping counts (it would turn `Ａ` into `A` and name another path), and
    /// neither does a lone surrogate.
    pub(super) fn fits_code_page(code_page: u32, text: &OsStr) -> bool {
        let wide: Vec<u16> = text.encode_wide().collect();
        if wide.is_empty() {
            return true;
        }
        let Ok(wide_len) = i32::try_from(wide.len()) else {
            return false;
        };
        // UTF-8 can't use a default character: only invalid UTF-16 can fail, and
        // WC_ERR_INVALID_CHARS makes it fail instead of writing U+FFFD.
        let utf8 = code_page == CP_UTF8;
        let flags = if utf8 {
            WC_ERR_INVALID_CHARS
        } else {
            WC_NO_BEST_FIT_CHARS
        };
        let mut used_default = 0;
        let used_default_ptr = if utf8 {
            std::ptr::null_mut()
        } else {
            &raw mut used_default
        };
        // SAFETY: `wide` holds `wide_len` UTF-16 units. A null output buffer with size 0
        // asks for the needed size. The default character pointer may be null, and
        // `used_default_ptr` is null or points at a live BOOL.
        let needed = unsafe {
            WideCharToMultiByte(
                code_page,
                flags,
                wide.as_ptr(),
                wide_len,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                used_default_ptr,
            )
        };
        let Ok(size) = usize::try_from(needed) else {
            return false;
        };
        if size == 0 {
            return false;
        }
        let mut out = vec![0u8; size];
        used_default = 0;
        // SAFETY: as above, and `out` is writable for `needed` bytes.
        let written = unsafe {
            WideCharToMultiByte(
                code_page,
                flags,
                wide.as_ptr(),
                wide_len,
                out.as_mut_ptr(),
                needed,
                std::ptr::null(),
                used_default_ptr,
            )
        };
        written == needed && used_default == 0
    }
}

/// Make sure the crash file directory exists and is a real directory, not a link.
fn prepare_error_dir(dir: &Path) -> LwResult<()> {
    if !dir.is_absolute() {
        return Err(LwError::new(ErrorCode::DependencyMissing, "worker error directory must be an absolute path"));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !is_link_or_reparse(&meta) => Ok(()),
        Ok(_) => Err(LwError::new(ErrorCode::PathUnsafe, "worker error directory isn't a real directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "creating the worker error directory", &e))
        }
        Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "checking the worker error directory", &e)),
    }
}

/// True for a symbolic link, and on Windows for anything with a reparse point (junctions,
/// mount points, cloud placeholders), judged from no-follow metadata.
pub(crate) fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || has_reparse_attribute(meta)
}

#[cfg(windows)]
fn has_reparse_attribute(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn has_reparse_attribute(_meta: &fs::Metadata) -> bool {
    false
}

/// Bounded copy of the worker's most recent stderr output.
#[derive(Default)]
struct StderrRing {
    bytes: VecDeque<u8>,
    truncated: bool,
}

impl StderrRing {
    fn push(&mut self, data: &[u8]) {
        self.bytes.extend(data);
        if self.bytes.len() > STDERR_RING_BYTES {
            let excess = self.bytes.len() - STDERR_RING_BYTES;
            self.bytes.drain(..excess);
            self.truncated = true;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn drain_stderr(mut stderr: ChildStderr, ring: Arc<Mutex<StderrRing>>) {
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => lock(&ring).push(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

fn wait_for_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => return None,
        }
    }
}

/// Which entries a tree operation may report.
#[derive(Clone, Copy)]
struct EntryRules {
    hash_required: bool,
    links_allowed: bool,
    damaged_allowed: bool,
}

fn violation(why: &str) -> LwError {
    LwError::internal(format!("engine protocol violation: {why}"))
}

/// Validate one `entry` event and turn it into a [`TreeEntry`]. Messages never include the
/// path, which is a decrypted name.
fn convert_entry(e: EntryEvent, rules: EntryRules) -> LwResult<TreeEntry> {
    if !is_valid_vault_path(&e.path) {
        return Err(violation("entry path breaks the protocol path rules"));
    }
    if e.damaged {
        // A damaged entry goes to its own callback ([`WorkerEngine::tree_op`]).
        return Err(violation("damaged entry reported by an operation that doesn't skip them"));
    }
    let sha256 = match e.sha256.as_deref() {
        Some(text) => {
            Some(parse_sha256_hex(text).ok_or_else(|| violation("entry hash isn't 64 lowercase hex digits"))?)
        }
        None => None,
    };
    let kind = match e.kind {
        WireEntryKind::File => {
            if rules.hash_required && sha256.is_none() {
                return Err(violation("file entry has no hash"));
            }
            TreeEntryKind::File
        }
        WireEntryKind::Dir => TreeEntryKind::Dir,
        WireEntryKind::Symlink => {
            if !rules.links_allowed {
                return Err(violation("link reported by an operation that refuses links"));
            }
            TreeEntryKind::Symlink
        }
    };
    if kind != TreeEntryKind::File && sha256.is_some() {
        return Err(violation("hash reported for something that isn't a file"));
    }
    let size = if kind == TreeEntryKind::Dir {
        0
    } else {
        e.size
    };
    Ok(TreeEntry { path: e.path, kind, size, mtime_ms: e.mtime_ms, sha256 })
}

/// For an operation whose progress nobody shows. Its lines still tell the client that the
/// storage answers, so a long one isn't taken for a stalled one.
fn progress_only(event: Event) -> LwResult<()> {
    match event {
        Event::Progress(_) => Ok(()),
        Event::Entry(_) => Err(violation("entry sent for an operation that has none")),
    }
}

fn reject_events(_: Event) -> LwResult<()> {
    Err(violation("event sent for an operation that has no events"))
}

/// The real engine: one Java worker process.
pub struct WorkerEngine {
    child: Child,
    client: ProtocolClient<ChildStdin>,
    stderr: Arc<Mutex<StderrRing>>,
    instance: u64,
    info: EngineInfo,
    /// Handles that are mounted or may be (a mount request that didn't answer cleanly).
    mounted: HashSet<String>,
    /// The worker said it couldn't remove a mount (shutdown answered `OPEN_HANDLES`).
    mount_uncertain: bool,
    /// Shutdown completed: the process is gone and `Drop` has nothing to do.
    finished: bool,
}

impl WorkerEngine {
    /// Start a worker with the default timings and check `hello`. `DEPENDENCY_MISSING` if
    /// the runtime or jar can't be started, or if the worker doesn't answer the first
    /// `hello` within `config.start_timeout` (it's killed then). `UNSUPPORTED_FORMAT` if the
    /// worker speaks another protocol version or serves another vault format than
    /// `cryptomator-v8`.
    ///
    /// After an upgrade while Lockwell runs ([`program_replaced`]), a failure says to restart
    /// Lockwell: the runtime and worker next to it are the new version's.
    pub fn spawn(config: &WorkerConfig) -> LwResult<Self> {
        Self::spawn_with_timings(config, ClientTimings::with_inactivity_timeout(config.op_inactivity_timeout))
            .map_err(after_update)
    }

    /// Like [`WorkerEngine::spawn`] with explicit timings for requests
    /// (`config.op_inactivity_timeout` is ignored, `config.start_timeout` still bounds the
    /// first `hello`). Meant for tests and tuning.
    pub fn spawn_with_timings(config: &WorkerConfig, timings: ClientTimings) -> LwResult<Self> {
        check_launch_paths(config)?;
        prepare_error_dir(&config.error_dir)?;
        let args = config.jvm_args()?;
        let mut cmd = Command::new(&config.java);
        cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.env_clear().envs(worker_env(std::env::vars_os()));
        // Java on Linux reads and writes file names in the locale's character set. Without a
        // UTF-8 locale (LANG unset, as in some services, SSH sessions and minimal desktops)
        // that's ASCII, and every name outside it fails with PATH_UNSAFE. macOS always uses
        // UTF-8 for file names.
        #[cfg(all(unix, not(target_os = "macos")))]
        if !locale_is_utf8(|name| std::env::var_os(name)) {
            cmd.env("LC_ALL", "C.UTF-8");
        }
        if let Some(dir) = config.jar.parent().filter(|d| d.is_absolute() && d.is_dir()) {
            cmd.current_dir(dir);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        // A process group of its own: Ctrl-C or a hang-up in the terminal that started the
        // controller goes to the terminal's foreground group and would otherwise end the
        // worker through the JVM's signal handler, with no graceful unmount of the mounts it
        // serves. The controller stops workers through the protocol (stdin), never by signal.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(unix)]
        ignore_termination_signals(&mut cmd);
        #[cfg(windows)]
        let window_flags = CREATE_NO_WINDOW;
        #[cfg(not(windows))]
        let window_flags = 0;
        let mut child = spawn_breaking_away(&mut cmd, window_flags)
            .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "starting the engine worker", &e))?;

        let (Some(stdin), Some(stdout), Some(stderr)) = (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LwError::internal("engine worker pipes weren't created"));
        };

        let ring = Arc::new(Mutex::new(StderrRing::default()));
        let ring_for_thread = Arc::clone(&ring);
        let stderr_thread = thread::Builder::new()
            .name("lockwell-engine-stderr".into())
            .spawn(move || drain_stderr(stderr, ring_for_thread));
        let client = match stderr_thread {
            Ok(_) => ProtocolClient::new(BufReader::with_capacity(64 * 1024, stdout), stdin, timings),
            Err(e) => Err(LwError::from_io(ErrorCode::Internal, "starting the engine stderr thread", &e)),
        };
        let client = match client {
            Ok(client) => client,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let mut engine = WorkerEngine {
            child,
            client,
            stderr: ring,
            instance: next_engine_instance(),
            info: EngineInfo {
                protocol_version: 0,
                engine: String::new(),
                engine_version: String::new(),
                runtime_version: String::new(),
                capabilities: EngineCapabilities::default(),
            },
            mounted: HashSet::new(),
            mount_uncertain: false,
            finished: false,
        };
        match engine.hello_inner(Some(config.start_timeout)) {
            Ok(info) => {
                engine.info = info;
                Ok(engine)
            }
            // Dropping the engine closes stdin, then waits and kills (no mount can exist).
            Err(e) if e.code == ErrorCode::UnsupportedFormat => Err(e),
            // `run` has killed the worker already: no mount can exist yet.
            Err(_) if engine.client.state() == ClientState::Unresponsive => Err(LwError::new(
                ErrorCode::DependencyMissing,
                format!(
                    "the engine worker didn't answer within {} seconds of starting and was stopped",
                    config.start_timeout.as_secs_f64()
                ),
            )),
            Err(e) => Err(LwError::new(
                ErrorCode::DependencyMissing,
                format!("the engine worker didn't start correctly ({})", e.code),
            )),
        }
    }

    /// Identity and capabilities from the last `hello`.
    pub fn info(&self) -> &EngineInfo {
        &self.info
    }

    /// The most recent worker stderr output (at most 64 KiB), for diagnostics shown on
    /// explicit request only. Don't write it to shared storage.
    pub fn stderr_tail(&self) -> String {
        let ring = lock(&self.stderr);
        let bytes: Vec<u8> = ring.bytes.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The worker's process ID.
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    pub fn client_state(&self) -> ClientState {
        self.client.state()
    }

    /// True while a mount exists or may exist. The worker is never killed in that state.
    pub fn mount_possibly_active(&self) -> bool {
        !self.mounted.is_empty() || self.mount_uncertain
    }

    /// Send `hello` and check the answer. With `limit`, the answer must arrive within that
    /// time in total (the first `hello` after a start). Otherwise the normal timings apply.
    fn hello_inner(&mut self, limit: Option<Duration>) -> LwResult<EngineInfo> {
        let answer = match limit {
            Some(limit) => self.client.call_within(RequestOp::Hello, limit, &mut reject_events),
            None => self.client.call(RequestOp::Hello, None, &mut reject_events),
        };
        let hello: HelloResult = answer.map_err(|e| self.after_failure(e))?;
        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(LwError::new(
                ErrorCode::UnsupportedFormat,
                format!(
                    "engine worker speaks protocol version {}, expected {PROTOCOL_VERSION}",
                    hello.protocol_version
                ),
            ));
        }
        // Descriptors only name this format, and the recovery runbook depends on it. A worker
        // for another format (a wrong jar) must never create or open a vault.
        if hello.engine != ENGINE_CRYPTOMATOR_V8 {
            return Err(LwError::new(
                ErrorCode::UnsupportedFormat,
                format!("engine worker serves another vault format, expected {ENGINE_CRYPTOMATOR_V8}"),
            ));
        }
        let c = hello.capabilities;
        Ok(EngineInfo {
            protocol_version: hello.protocol_version,
            engine: hello.engine,
            engine_version: hello.engine_version,
            runtime_version: hello.java_version,
            capabilities: EngineCapabilities {
                initialize: c.initialize,
                authenticate: c.authenticate,
                import_tree: c.import_tree,
                list_tree: c.list_tree,
                export_tree: c.export_tree,
                rewrap: c.rewrap,
                import_file: c.import_file,
                export_file: c.export_file,
                metadata: c.metadata,
                mount_root: c.mount_root,
                audit_vault: c.audit_vault,
                mount_activity: c.mount_activity,
                failed_writes: c.failed_writes,
                read_only_switch: c.read_only_switch,
                skip_damaged: c.skip_damaged,
                mount: c.mount,
                mount_providers: c.mount_providers,
            },
        })
    }

    /// Send one request. On failure, apply the process rules for the client's new state.
    fn run<T: DeserializeOwned>(
        &mut self,
        op: RequestOp<'_>,
        cancel: Option<&CancelToken>,
        on_event: &mut dyn FnMut(Event) -> LwResult<()>,
    ) -> LwResult<T> {
        match self.client.call(op, cancel, on_event) {
            Ok(value) => Ok(value),
            Err(e) => Err(self.after_failure(e)),
        }
    }

    fn after_failure(&mut self, err: LwError) -> LwError {
        match self.client.state() {
            ClientState::Ready => err,
            ClientState::Broken | ClientState::Unresponsive => {
                self.client.close_writer();
                if !self.mount_possibly_active() {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
                err
            }
            ClientState::Exited => match wait_for_exit(&mut self.child, EXIT_STATUS_WAIT) {
                Some(status) => {
                    let with_status = LwError::new(err.code, format!("{} (worker {status})", err.message));
                    match err.entry() {
                        Some(entry) => with_status.with_entry(entry.clone()),
                        None => with_status,
                    }
                }
                None => {
                    if !self.mount_possibly_active() {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                    }
                    err
                }
            },
        }
    }

    /// The client found a contract breach outside the framing layer. Stop trusting the
    /// worker and return the error.
    fn fail_contract(&mut self, why: &str) -> LwError {
        self.client.mark_broken();
        self.after_failure(violation(why))
    }

    fn require(&self, supported: bool, what: &str) -> LwResult<()> {
        if supported {
            Ok(())
        } else {
            Err(LwError::new(
                ErrorCode::DependencyMissing,
                format!("the engine doesn't support {what} on this machine"),
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tree_op(
        &mut self,
        op: RequestOp<'_>,
        phase: ProgressPhase,
        rules: EntryRules,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let mut seen = TreeSummary::default();
        let (mut damaged, mut damaged_files, mut damaged_dirs) = (0u64, 0u64, 0u64);
        let result: TreeResult = {
            let mut handler = |event: Event| -> LwResult<()> {
                match event {
                    Event::Progress(p) => {
                        progress.report(Progress {
                            phase,
                            files_done: p.files_done,
                            files_total: p.files_total,
                            bytes_done: p.bytes_done,
                            bytes_total: p.bytes_total,
                        });
                        Ok(())
                    }
                    Event::Entry(e) if e.damaged && rules.damaged_allowed => {
                        if !is_valid_vault_path(&e.path) || e.sha256.is_some() {
                            return Err(violation("damaged entry breaks the protocol rules"));
                        }
                        damaged += 1;
                        match e.kind {
                            WireEntryKind::Dir => damaged_dirs += 1,
                            _ => damaged_files += 1,
                        }
                        on_damaged(e.path);
                        Ok(())
                    }
                    Event::Entry(e) => {
                        let entry = convert_entry(e, rules)?;
                        match entry.kind {
                            TreeEntryKind::File => {
                                seen.files += 1;
                                seen.bytes = seen
                                    .bytes
                                    .checked_add(entry.size)
                                    .ok_or_else(|| violation("file sizes overflow"))?;
                            }
                            TreeEntryKind::Dir => seen.dirs += 1,
                            TreeEntryKind::Symlink => {}
                        }
                        on_entry(entry);
                        Ok(())
                    }
                }
            };
            self.run(op, Some(cancel), &mut handler)?
        };
        // The worker's counts include the damaged entries, without a size. The caller gets the
        // counts of what it can use.
        if (result.files, result.dirs, result.bytes, result.damaged_entries)
            != (seen.files + damaged_files, seen.dirs + damaged_dirs, seen.bytes, damaged)
        {
            return Err(self.fail_contract("tree summary doesn't match the entries reported"));
        }
        Ok(seen)
    }

    /// Run `importFile` or `exportFile`: exactly one file entry, for `expected_path`, with a
    /// hash, and a summary of 1 file of that size.
    fn file_op(
        &mut self,
        op: RequestOp<'_>,
        phase: ProgressPhase,
        expected_path: &str,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        let rules = EntryRules { hash_required: true, links_allowed: false, damaged_allowed: false };
        let mut found: Option<TreeEntry> = None;
        let result: TreeResult = {
            let mut handler = |event: Event| -> LwResult<()> {
                match event {
                    Event::Progress(p) => {
                        progress.report(Progress {
                            phase,
                            files_done: p.files_done,
                            files_total: p.files_total,
                            bytes_done: p.bytes_done,
                            bytes_total: p.bytes_total,
                        });
                        Ok(())
                    }
                    Event::Entry(e) => {
                        let entry = convert_entry(e, rules)?;
                        if found.is_some() {
                            return Err(violation("more than one entry for a single file"));
                        }
                        if entry.kind != TreeEntryKind::File || entry.path != expected_path {
                            return Err(violation("the entry doesn't describe the requested file"));
                        }
                        found = Some(entry);
                        Ok(())
                    }
                }
            };
            self.run(op, Some(cancel), &mut handler)?
        };
        match found {
            Some(entry) if result.files == 1 && result.dirs == 0 && result.bytes == entry.size => Ok(entry),
            Some(_) => Err(self.fail_contract("file summary doesn't match the entry reported")),
            None => Err(self.fail_contract("no entry for the copied file")),
        }
    }

    fn mount_inner(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        mode: AccessMode,
        volume_name: &str,
        root: Option<&str>,
    ) -> LwResult<MountInfo> {
        vault.check_owner(self.instance)?;
        if !self.info.capabilities.mount {
            return Err(LwError::new(
                ErrorCode::DependencyMissing,
                format!("no local mount provider is available. {}", lockwell_core::error::MOUNT_PROVIDER_NEEDED),
            ));
        }
        if root.is_some() {
            self.require(self.info.capabilities.mount_root, "mounting a vault folder")?;
        }
        let mount_point = target.to_wire()?;
        check_volume_name(volume_name)?;
        if let Some(root) = root {
            check_vault_path(root, "the mount root")?;
        }
        // A second mount of a mounted handle is refused here. If it reached the worker, its
        // clean ITEM_BUSY answer must not make this engine forget the mount that exists.
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "the vault is already mounted"));
        }
        // Count the mount as possibly active before asking for it, so a stalled or broken
        // request never leads to killing a worker that may be serving a mount.
        self.mounted.insert(vault.wire().to_string());
        let request = RequestOp::Mount {
            handle: vault.wire(),
            mount_point: &mount_point,
            read_only: mode == AccessMode::ReadOnly,
            volume_name,
            root: root.map(InnerStr),
        };
        match self.run::<MountResult>(request, None, &mut reject_events) {
            Ok(r) => Ok(MountInfo { mount_point: PathBuf::from(r.mount_point), provider: r.provider }),
            Err(e) => {
                if self.client.state() == ClientState::Ready && e.code != ErrorCode::ItemBusy {
                    // A clean error answer: the worker says nothing was mounted. ITEM_BUSY
                    // means the handle is mounted already, so it stays counted.
                    self.mounted.remove(vault.wire());
                }
                Err(e)
            }
        }
    }
}

impl VaultEngine for WorkerEngine {
    fn hello(&mut self) -> LwResult<EngineInfo> {
        let info = self.hello_inner(None)?;
        self.info = info.clone();
        Ok(info)
    }

    fn initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId> {
        self.require(self.info.capabilities.initialize, "creating vaults")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        check_password(password)?;
        let r: InitializeResult =
            self.run(RequestOp::Initialize { vault_dir, password: SecretStr(password) }, None, &mut reject_events)?;
        Ok(r.engine_vault_id)
    }

    fn authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle> {
        self.require(self.info.capabilities.authenticate, "opening vaults")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        check_password(password)?;
        let r: AuthenticateResult =
            self.run(RequestOp::Authenticate { vault_dir, password: SecretStr(password) }, None, &mut reject_events)?;
        if !is_valid_handle(&r.handle) {
            return Err(self.fail_contract("handle isn't 32 lowercase hex digits"));
        }
        Ok(VaultHandle::new(r.handle, r.engine_vault_id, self.instance).with_key_file_restored(r.key_file_restored))
    }

    fn import_tree(
        &mut self,
        vault: &VaultHandle,
        source_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.import_tree, "importing")?;
        let source_root = absolute_utf8(source_root, "source folder")?;
        let rules = EntryRules { hash_required: true, links_allowed: false, damaged_allowed: false };
        self.tree_op(
            RequestOp::ImportTree { handle: vault.wire(), source_root },
            ProgressPhase::Encrypting,
            rules,
            on_entry,
            &mut |_| {},
            progress,
            cancel,
        )
    }

    fn list_tree(
        &mut self,
        vault: &VaultHandle,
        hashes: bool,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.list_tree, "listing")?;
        let rules = EntryRules { hash_required: hashes, links_allowed: true, damaged_allowed: false };
        let phase = if hashes {
            ProgressPhase::Verifying
        } else {
            ProgressPhase::Enumerating
        };
        let op = RequestOp::ListTree { handle: vault.wire(), hashes, skip_damaged: false };
        self.tree_op(op, phase, rules, on_entry, &mut |_| {}, progress, cancel)
    }

    fn list_readable(
        &mut self,
        vault: &VaultHandle,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.skip_damaged, "listing past damaged items")?;
        let rules = EntryRules { hash_required: true, links_allowed: true, damaged_allowed: true };
        let op = RequestOp::ListTree { handle: vault.wire(), hashes: true, skip_damaged: true };
        self.tree_op(op, ProgressPhase::Verifying, rules, on_entry, on_damaged, progress, cancel)
    }

    fn export_readable(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.skip_damaged, "exporting past damaged items")?;
        let dest_root = absolute_utf8(dest_root, "destination folder")?;
        let rules = EntryRules { hash_required: true, links_allowed: false, damaged_allowed: true };
        let op = RequestOp::ExportTree { handle: vault.wire(), dest_root, skip_damaged: true };
        self.tree_op(op, ProgressPhase::Decrypting, rules, on_entry, on_damaged, progress, cancel)
    }

    fn export_tree(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.export_tree, "exporting")?;
        let dest_root = absolute_utf8(dest_root, "destination folder")?;
        let rules = EntryRules { hash_required: true, links_allowed: false, damaged_allowed: false };
        self.tree_op(
            RequestOp::ExportTree { handle: vault.wire(), dest_root, skip_damaged: false },
            ProgressPhase::Decrypting,
            rules,
            on_entry,
            &mut |_| {},
            progress,
            cancel,
        )
    }

    fn close(&mut self, vault: VaultHandle) -> LwResult<()> {
        vault.check_owner(self.instance)?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "unmount the vault before closing it"));
        }
        let _: EmptyResult = self.run(RequestOp::Close { handle: vault.wire() }, None, &mut reject_events)?;
        Ok(())
    }

    fn rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()> {
        self.require(self.info.capabilities.rewrap, "password changes")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        check_password(old)?;
        check_password(new)?;
        let request = RequestOp::RewrapStage {
            vault_dir,
            operation_id: op,
            old_password: SecretStr(old),
            new_password: SecretStr(new),
        };
        let _: EmptyResult = self.run(request, None, &mut reject_events)?;
        Ok(())
    }

    fn rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()> {
        self.require(self.info.capabilities.rewrap, "password changes")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        check_password(new)?;
        let request = RequestOp::RewrapCommit { vault_dir, operation_id: op, new_password: SecretStr(new) };
        let _: EmptyResult = self.run(request, None, &mut reject_events)?;
        Ok(())
    }

    fn rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool> {
        self.require(self.info.capabilities.rewrap, "password changes")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        check_password(new)?;
        check_password(old)?;
        let request = RequestOp::RewrapFinish {
            vault_dir,
            operation_id: op,
            new_password: SecretStr(new),
            old_password: SecretStr(old),
        };
        let r: RewrapFinishResult = self.run(request, None, &mut reject_events)?;
        Ok(r.old_password_rejected)
    }

    fn rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()> {
        self.require(self.info.capabilities.rewrap, "password changes")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        let _: EmptyResult =
            self.run(RequestOp::RewrapAbort { vault_dir, operation_id: op }, None, &mut reject_events)?;
        Ok(())
    }

    fn rewrap_status(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<RewrapStatus> {
        self.require(self.info.capabilities.rewrap, "password changes")?;
        let vault_dir = absolute_utf8(vault_dir, "vault directory")?;
        let r: RewrapStatusResult =
            self.run(RequestOp::RewrapStatus { vault_dir, operation_id: op }, None, &mut reject_events)?;
        Ok(RewrapStatus { live: r.live, staged: r.staged, backup: r.backup })
    }

    fn mount(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        mode: AccessMode,
        volume_name: &str,
    ) -> LwResult<MountInfo> {
        self.mount_inner(vault, target, mode, volume_name, None)
    }

    fn mount_with_root(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        mode: AccessMode,
        volume_name: &str,
        root: Option<&str>,
    ) -> LwResult<MountInfo> {
        self.mount_inner(vault, target, mode, volume_name, root)
    }

    fn import_file(
        &mut self,
        vault: &VaultHandle,
        source_file: &Path,
        dest_path: &str,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.import_file, "importing single files")?;
        let source_file = absolute_utf8(source_file, "source file")?;
        check_portable_vault_path(dest_path, "the destination path")?;
        let request = RequestOp::ImportFile { handle: vault.wire(), source_file, dest_path: InnerStr(dest_path) };
        self.file_op(request, ProgressPhase::Encrypting, dest_path, progress, cancel)
    }

    fn export_file(
        &mut self,
        vault: &VaultHandle,
        src_path: &str,
        dest_file: &Path,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.export_file, "exporting single files")?;
        check_vault_path(src_path, "the source path")?;
        let dest_file = absolute_utf8(dest_file, "destination file")?;
        let request = RequestOp::ExportFile { handle: vault.wire(), src_path: InnerStr(src_path), dest_file };
        self.file_op(request, ProgressPhase::Decrypting, src_path, progress, cancel)
    }

    fn write_metadata(&mut self, vault: &VaultHandle, path: &str, json: &str) -> LwResult<()> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.metadata, "metadata")?;
        check_metadata_path(path)?;
        if let Some(problem) = metadata_json_problem(json) {
            return Err(LwError::internal(format!("engine: metadata refused before sending: {problem}")));
        }
        let request = RequestOp::WriteMetadata { handle: vault.wire(), path: InnerStr(path), json: InnerStr(json) };
        let _: EmptyResult = self.run(request, None, &mut reject_events)?;
        Ok(())
    }

    fn read_metadata(&mut self, vault: &VaultHandle, path: &str) -> LwResult<Option<String>> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.metadata, "metadata")?;
        check_metadata_path(path)?;
        let r: ReadMetadataResult =
            self.run(RequestOp::ReadMetadata { handle: vault.wire(), path: InnerStr(path) }, None, &mut reject_events)?;
        match r.json {
            // The worker checks the same rule, so this only fires if the two rules ever
            // disagree. That's a damaged document from the caller's point of view, not a reason
            // to stop trusting the worker.
            Some(json) if metadata_json_problem(&json).is_some() => Err(LwError::new(
                ErrorCode::UnsupportedFormat,
                "engine: the metadata document isn't a valid JSON object",
            )),
            other => Ok(other),
        }
    }

    fn audit_vault(&mut self, vault: &VaultHandle, cancel: &CancelToken) -> LwResult<VaultAudit> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.audit_vault, "auditing vaults")?;
        let r: AuditVaultResult =
            self.run(RequestOp::AuditVault { handle: vault.wire() }, Some(cancel), &mut progress_only)?;
        Ok(VaultAudit { listed_items: r.listed_items, stored_items: r.stored_items, hidden_items: r.hidden_items })
    }

    fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    fn mount_activity(&mut self, vault: &VaultHandle) -> LwResult<MountActivity> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.mount_activity, "reporting mount activity")?;
        let r: MountActivityResult =
            self.run(RequestOp::MountActivity { handle: vault.wire() }, None, &mut reject_events)?;
        Ok(MountActivity {
            open_handles: r.open_handles,
            idle: Duration::from_millis(r.idle_millis),
            failed_writes: r.failed_writes,
        })
    }

    fn set_read_only(&mut self, vault: &VaultHandle) -> LwResult<()> {
        vault.check_owner(self.instance)?;
        self.require(self.info.capabilities.read_only_switch, "switching a drive to read-only")?;
        let _: EmptyResult = self.run(RequestOp::SetReadOnly { handle: vault.wire() }, None, &mut reject_events)?;
        Ok(())
    }

    fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport> {
        self.unmount_outcome(vault).map(|outcome| outcome.report)
    }

    /// A clean answer, or one that says the mount is gone, stops counting the handle as
    /// mounted: the worker serves nothing there any more.
    fn unmount_outcome(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
        vault.check_owner(self.instance)?;
        let r: UnmountResult = self.run(RequestOp::Unmount { handle: vault.wire() }, None, &mut reject_events)?;
        let report = match r.status {
            UnmountStatus::Clean => CloseReport::Clean,
            UnmountStatus::OpenHandles => CloseReport::OpenHandles,
            UnmountStatus::StorageUnavailable => CloseReport::StorageUnavailable,
            UnmountStatus::Uncertain => CloseReport::Uncertain,
        };
        // A clean answer always means the mount is gone, whatever an odd `mounted` says.
        let mounted = if report == CloseReport::Clean {
            Some(false)
        } else {
            r.mounted
        };
        if mounted == Some(false) {
            self.mounted.remove(vault.wire());
        }
        Ok(UnmountOutcome { report, mounted, failed_writes: r.failed_writes })
    }

    fn shutdown(mut self: Box<Self>) -> LwResult<()> {
        if self.client.state() != ClientState::Ready {
            // Already broken, stalled or gone. Drop applies the kill rules.
            if self.mount_possibly_active() {
                return Err(LwError::new(
                    ErrorCode::WriteOutcomeUnknown,
                    "the engine stopped working while a mount may be active",
                ));
            }
            return Ok(());
        }
        match self.run::<EmptyResult>(RequestOp::Shutdown, None, &mut reject_events) {
            Ok(_) => {
                self.mounted.clear();
                self.mount_uncertain = false;
                self.client.close_writer();
                if wait_for_exit(&mut self.child, SHUTDOWN_EXIT_WAIT).is_none() {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
                self.finished = true;
                Ok(())
            }
            Err(e) => {
                if e.code == ErrorCode::OpenHandles {
                    // The worker stays running and keeps retrying the unmount.
                    self.mount_uncertain = true;
                }
                Err(e)
            }
        }
    }
}

impl Drop for WorkerEngine {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.client.close_writer();
        if wait_for_exit(&mut self.child, DROP_EXIT_WAIT).is_some() {
            return;
        }
        if !self.mount_possibly_active() {
            let _ = self.child.kill();
            let _ = self.child.wait();
            return;
        }
        // With a mount possibly active the process is left running on purpose. It retries a
        // graceful unmount every 10 seconds and exits by itself, and is then waited for, so
        // it doesn't stay behind as a zombie while Lockwell runs.
        reap_in_background(self.child.id());
    }
}

/// Wait for the process `pid`, a child of this process that's left running, on a thread of
/// its own. Nothing else waits for it: `Child` only waits when asked. Windows keeps no zombies.
fn reap_in_background(pid: u32) {
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else { return };
        // A thread that can't be started leaves a zombie until Lockwell exits, nothing worse.
        let _ = thread::Builder::new().name("lockwell-engine-reap".into()).spawn(move || {
            let mut status = 0;
            // SAFETY: waits for 1 child of this process by its ID, which nothing else waits for.
            // The status is written to the local above.
            while unsafe { libc::waitpid(pid, &mut status, 0) } == -1
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
        });
    }
    #[cfg(not(unix))]
    let _ = pid;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worker's environment is an allow-list: what injects code or options into the JVM, the
    /// C library or the dynamic linker never reaches it, whatever its name.
    #[test]
    fn the_worker_gets_only_the_variables_it_needs() {
        let vars = |names: &[&str]| -> Vec<(OsString, OsString)> {
            names.iter().map(|name| (OsString::from(name), OsString::from("value"))).collect()
        };
        let kept =
            ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "XDG_RUNTIME_DIR", "SystemRoot", "TEMP", "TMP"];
        let refused = [
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "JAVA_OPTIONS",
            "CLASSPATH",
            "JAVA_HOME",
            "_JAVA_SPLASH_FILE",
            "_JAVA_SPLASH_JAR",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
            "LOCPATH",
            "GCONV_PATH",
            "MALLOC_CONF",
            "LOCKWELL_JAVA",
            "LOCKWELL_WORKER_JAR",
            "LC_ALL_EXTRA",
            "PATH ",
        ];
        let all: Vec<&str> = kept.iter().chain(refused.iter()).copied().collect();
        let names: Vec<OsString> = worker_env(vars(&all)).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, kept.iter().map(OsString::from).collect::<Vec<_>>());
        // Windows compares names without regard to case, so `Path` is the search path there.
        assert_eq!(worker_env(vars(&["Path", "systemroot"])).len(), if cfg!(windows) { 2 } else { 0 });
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let odd = OsString::from_vec(vec![b'P', b'A', 0xff, b'H']);
            assert!(
                worker_env([(odd, OsString::from("x"))]).is_empty(),
                "a name that isn't UTF-8 is never on the list"
            );
        }
    }

    #[test]
    fn the_locale_counts_as_utf8_only_when_it_names_utf8() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| OsString::from(value))
        };
        assert!(!locale_is_utf8(env(&[])), "nothing set is the C locale");
        assert!(locale_is_utf8(env(&[("LANG", "en_GB.UTF-8")])));
        assert!(locale_is_utf8(env(&[("LANG", "C.utf8")])));
        assert!(!locale_is_utf8(env(&[("LANG", "POSIX")])));
        assert!(!locale_is_utf8(env(&[("LANG", "de_DE.ISO-8859-1")])));
        // LC_ALL wins over LC_CTYPE, which wins over LANG. Empty values don't count.
        assert!(!locale_is_utf8(env(&[("LC_ALL", "C"), ("LANG", "en_US.UTF-8")])));
        assert!(locale_is_utf8(env(&[("LC_ALL", ""), ("LC_CTYPE", "C.UTF-8"), ("LANG", "C")])));
        assert!(!locale_is_utf8(env(&[("LC_CTYPE", "C"), ("LANG", "en_US.UTF-8")])));
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }

    #[test]
    fn discover_prefers_environment() {
        let dir = tempfile::tempdir().unwrap();
        let java = dir.path().join("custom-java");
        let jar = dir.path().join("custom.jar");
        touch(&java);
        touch(&jar);
        let exe_dir = dir.path().join("app");
        let cfg = WorkerConfig::discover_from(
            Some(java.clone().into_os_string()),
            Some(jar.clone().into_os_string()),
            Some(&exe_dir),
            dir.path().join("err"),
        )
        .unwrap();
        assert_eq!(cfg.java, java);
        assert_eq!(cfg.jar, jar);
        assert_eq!(cfg.op_inactivity_timeout, Duration::from_secs(300));
    }

    #[test]
    fn discover_falls_back_to_bundled_layout() {
        let dir = tempfile::tempdir().unwrap();
        let exe_dir = dir.path().join("app");
        let java = exe_dir.join("runtime").join("bin").join(if cfg!(windows) { "java.exe" } else { "java" });
        let jar = exe_dir.join("engine").join(WorkerConfig::JAR_FILE_NAME);
        touch(&java);
        touch(&jar);
        let cfg =
            WorkerConfig::discover_from(None, Some(OsString::new()), Some(&exe_dir), dir.path().join("err")).unwrap();
        assert_eq!(cfg.java, java);
        assert_eq!(cfg.jar, jar);
    }

    #[test]
    fn a_macos_app_bundle_keeps_the_runtime_and_worker_in_its_resources() {
        let dir = tempfile::tempdir().unwrap();
        let contents = dir.path().join("Lockwell.app").join("Contents");
        let exe_dir = contents.join("MacOS");
        let base = if cfg!(target_os = "macos") {
            contents.join("Resources")
        } else {
            exe_dir.clone()
        };
        let java = base.join("runtime").join("bin").join(if cfg!(windows) { "java.exe" } else { "java" });
        let jar = base.join("engine").join(WorkerConfig::JAR_FILE_NAME);
        touch(&java);
        touch(&jar);
        let cfg = WorkerConfig::discover_from(None, None, Some(&exe_dir), dir.path().join("err")).unwrap();
        assert_eq!((cfg.java, cfg.jar), (java, jar));
        // Only a real bundle layout counts: a folder named MacOS elsewhere is a plain folder.
        assert_eq!(bundled_base(&dir.path().join("MacOS")), dir.path().join("MacOS"));
    }

    #[test]
    fn discover_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let exe_dir = dir.path().join("app");
        let err = WorkerConfig::discover_from(None, None, Some(&exe_dir), dir.path().join("err")).unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);
        let err = WorkerConfig::discover_from(None, None, None, dir.path().join("err")).unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);
        // A set variable that points nowhere doesn't fall back to the bundled files.
        let java = exe_dir.join("runtime").join("bin").join(if cfg!(windows) { "java.exe" } else { "java" });
        touch(&java);
        let err = WorkerConfig::discover_from(
            Some(dir.path().join("missing").into_os_string()),
            None,
            Some(&exe_dir),
            dir.path().join("err"),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);
        assert!(err.message.contains("LOCKWELL_JAVA"));
        // Relative paths in the variables are refused.
        let err =
            WorkerConfig::discover_from(Some("java".into()), None, Some(&exe_dir), dir.path().join("err")).unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);
    }

    #[test]
    fn jvm_args_are_exactly_the_hardening_flags() {
        let dir = tempfile::tempdir().unwrap();
        let err_dir = dir.path().join("100% private");
        let cfg = WorkerConfig::new(dir.path().join("java"), dir.path().join("w.jar"), &err_dir);
        let args: Vec<String> = cfg.jvm_args().unwrap().into_iter().map(|a| a.into_string().unwrap()).collect();
        let error_file = Path::new(&err_dir.to_str().unwrap().replace('%', "%%")).join("hs_err_%p.log");
        let replay_file = Path::new(&err_dir.to_str().unwrap().replace('%', "%%")).join("replay_pid%p.log");
        let mut expected = vec![
            "-XX:+DisableAttachMechanism".to_string(),
            "-XX:-CreateCoredumpOnCrash".to_string(),
            "-XX:+DisplayVMOutputToStderr".to_string(),
            "-Xlog:disable".to_string(),
            "-Xlog:all=warning:stderr".to_string(),
            format!("-XX:ErrorFile={}", error_file.display()),
            // A JIT compiler crash also writes a replay file, by default into the working
            // directory or the shared temp directory. It goes to the private directory too.
            format!("-XX:ReplayDataFile={}", replay_file.display()),
            "-Xmx512m".to_string(),
            "-Xss2m".to_string(),
            "-XX:+UseSerialGC".to_string(),
            "--enable-native-access=ALL-UNNAMED".to_string(),
            "-Dfile.encoding=UTF-8".to_string(),
            "-Dstdout.encoding=UTF-8".to_string(),
        ];
        // macOS and Linux: the termination signals the worker is started with stay ignored.
        if cfg!(unix) {
            expected.push("-Xrs".to_string());
        }
        expected.push("-jar".to_string());
        expected.push(dir.path().join("w.jar").to_str().unwrap().to_string());
        assert_eq!(args, expected);
        assert!(args.iter().any(|a| a.starts_with("-XX:ErrorFile=") && a.contains("100%% private")));
        // `-Xlog:disable` clears the default `all=warning:stdout` output, so it must come first.
        let disable = args.iter().position(|a| a == "-Xlog:disable").unwrap();
        let to_stderr = args.iter().position(|a| a == "-Xlog:all=warning:stderr").unwrap();
        assert!(disable < to_stderr);
        assert!(!args.iter().any(|a| a.contains("stdout") && a.starts_with("-Xlog")), "no JVM log goes to stdout");
        let relative = WorkerConfig::new("java", "w.jar", "err");
        assert_eq!(relative.jvm_args().unwrap_err().code, ErrorCode::DependencyMissing);
    }

    /// The startup cache beside the jar goes to Java just before `-jar`, and only when it's
    /// there: a build without one, or a development jar, starts as before.
    #[test]
    fn the_startup_cache_beside_the_jar_is_used_when_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WorkerConfig::new(dir.path().join("java"), dir.path().join("w.jar"), dir.path().join("err"));
        let args = |cfg: &WorkerConfig| -> Vec<String> {
            cfg.jvm_args().unwrap().into_iter().map(|a| a.into_string().unwrap()).collect()
        };
        assert_eq!(cfg.aot_cache(), None);
        let without = args(&cfg);
        assert!(!without.iter().any(|a| a.starts_with("-XX:AOTCache")));
        fs::create_dir(dir.path().join("w.aot")).unwrap();
        assert_eq!(cfg.aot_cache(), None, "a folder isn't a cache");
        fs::remove_dir(dir.path().join("w.aot")).unwrap();
        fs::write(dir.path().join("w.aot"), b"synthetic").unwrap();
        let mut with_cache = args(&cfg);
        let jar = with_cache.iter().position(|a| a == "-jar").unwrap();
        assert_eq!(with_cache.remove(jar - 1), format!("-XX:AOTCache={}", dir.path().join("w.aot").display()));
        assert_eq!(with_cache, without, "the cache adds 1 option and changes nothing else");
    }

    /// Java refuses a startup cache made with other module or garbage collector options than
    /// the worker starts with. The build makes the cache with the options in
    /// `scripts/worker_aot.py`, so every option here must be there too.
    #[test]
    fn the_startup_cache_is_made_with_the_options_the_worker_starts_with() {
        let script =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/worker_aot.py")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg = WorkerConfig::new(dir.path().join("java"), dir.path().join("w.jar"), dir.path().join("err"));
        let args: Vec<String> = cfg.jvm_args().unwrap().into_iter().map(|a| a.into_string().unwrap()).collect();
        let options = args
            .iter()
            .take_while(|a| *a != "-jar")
            .filter(|a| !a.starts_with("-XX:ErrorFile=") && !a.starts_with("-XX:ReplayDataFile="));
        for option in options {
            assert!(
                script.contains(&format!("\"{option}\"")),
                "scripts/worker_aot.py doesn't start Java with {option}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn code_page_check_needs_an_exact_mapping() {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStringExt;

        use super::ansi::fits_code_page;
        let fits = |cp: u32, s: &str| fits_code_page(cp, OsStr::new(s));
        // Western European (1252).
        assert!(fits(1252, r"C:\Program Files\Lockwell\runtime\bin\java.exe"));
        assert!(fits(1252, r"C:\Users\Zoë\Café Müller\java.exe"));
        assert!(fits(1252, ""));
        assert!(!fits(1252, r"C:\Users\Łukasz\java.exe"), "Ł isn't in 1252");
        assert!(!fits(1252, r"C:\データ\java.exe"));
        assert!(!fits(1252, "C:\\Tresor \u{1F512}\\java.exe"));
        // Best-fit mappings would name another path: fullwidth A becomes A, the Roman
        // numeral twelve becomes XII.
        assert!(!fits(1252, "C:\\\u{FF21}pps\\java.exe"));
        assert!(!fits(1252, "C:\\Chapter \u{216B}\\java.exe"));
        // Japanese (932).
        assert!(fits(932, r"C:\データ\java.exe"));
        assert!(!fits(932, "C:\\Tresor \u{1F512}\\java.exe"));
        // UTF-8 (65001) takes every valid string, but not a lone surrogate.
        assert!(fits(65001, "C:\\Tresor \u{1F512}\\\u{0141}ukasz"));
        let lone = OsString::from_wide(&[u16::from(b'C'), 0xD800, u16::from(b'x')]);
        assert!(!fits_code_page(65001, &lone));
        assert!(!fits_code_page(1252, &lone));
    }

    /// Siblings are looked for next to the real program, so the path has no link in it on
    /// macOS and Linux.
    #[test]
    fn the_program_path_is_the_real_program() {
        let path = program_path().unwrap();
        assert!(path.is_absolute() && path.is_file(), "{}", path.display());
        if cfg!(unix) {
            assert_eq!(fs::canonicalize(&path).unwrap(), path);
        }
    }

    /// Audit 2026-12-09 finding 10: after an upgrade replaced the program, Linux names it
    /// `<path> (deleted)`. The path it was started from is used then.
    #[cfg(unix)]
    #[test]
    fn a_replaced_program_is_found_where_it_was_started_from() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("lockwell");
        let gone = dir.path().join("lockwell (deleted)");
        assert_eq!(without_deleted_suffix(&gone).as_deref(), Some(program.as_path()));
        assert_eq!(without_deleted_suffix(&program), None);
        assert_eq!(without_deleted_suffix(Path::new(" (deleted)")), None);
        // A file that really has that name is that file.
        fs::write(&gone, b"synthetic").unwrap();
        assert_eq!(without_deleted_suffix(&gone), None);
        // Nothing was replaced while this test runs.
        assert!(!program_replaced());
        let error =
            LwError::new(ErrorCode::DependencyMissing, "the bundled Java runtime wasn't found next to Lockwell");
        assert_eq!(after_update(error.clone()), error);
    }

    #[test]
    fn error_dir_is_created_and_links_refused() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        prepare_error_dir(&nested).unwrap();
        assert!(nested.is_dir());
        prepare_error_dir(&nested).unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert_eq!(prepare_error_dir(&file).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(prepare_error_dir(Path::new("relative")).is_err());
    }

    #[test]
    fn stderr_ring_keeps_the_tail() {
        let mut ring = StderrRing::default();
        ring.push(&vec![b'a'; STDERR_RING_BYTES]);
        assert!(!ring.truncated);
        ring.push(b"tail");
        assert!(ring.truncated);
        assert_eq!(ring.bytes.len(), STDERR_RING_BYTES);
        let v: Vec<u8> = ring.bytes.iter().copied().collect();
        assert!(v.ends_with(b"aaaatail"));
    }

    #[test]
    fn entry_validation() {
        let hash = "0".repeat(64);
        let file = |path: &str, sha: Option<&str>| EntryEvent {
            path: path.into(),
            kind: WireEntryKind::File,
            size: 3,
            mtime_ms: Some(5),
            sha256: sha.map(str::to_string),
            damaged: false,
        };
        let strict = EntryRules { hash_required: true, links_allowed: false, damaged_allowed: false };
        let lax = EntryRules { hash_required: false, links_allowed: true, damaged_allowed: false };
        let ok = convert_entry(file("a/b", Some(&hash)), strict).unwrap();
        assert_eq!(ok.kind, TreeEntryKind::File);
        assert_eq!(ok.sha256, Some([0u8; 32]));
        assert!(convert_entry(file("a/b", None), strict).is_err());
        assert!(convert_entry(file("a/b", None), lax).is_ok());
        assert!(convert_entry(file("../b", Some(&hash)), strict).is_err());
        assert!(convert_entry(file("a/b", Some(&hash.to_uppercase().replace('0', "A"))), strict).is_err());
        let link = EntryEvent {
            path: "l".into(),
            kind: WireEntryKind::Symlink,
            size: 0,
            mtime_ms: None,
            sha256: None,
            damaged: false,
        };
        assert!(convert_entry(link.clone(), strict).is_err());
        assert_eq!(convert_entry(link, lax).unwrap().kind, TreeEntryKind::Symlink);
        let dir_with_hash = EntryEvent {
            path: "d".into(),
            kind: WireEntryKind::Dir,
            size: 9,
            mtime_ms: None,
            sha256: Some(hash.clone()),
            damaged: false,
        };
        assert!(convert_entry(dir_with_hash, lax).is_err());
        let dir = EntryEvent {
            path: "d".into(),
            kind: WireEntryKind::Dir,
            size: 9,
            mtime_ms: None,
            sha256: None,
            damaged: false,
        };
        assert_eq!(convert_entry(dir, strict).unwrap().size, 0);
        // Messages never repeat the (decrypted) path.
        let err = convert_entry(file("secret-name/../x", Some(&hash)), strict).unwrap_err();
        assert!(!err.message.contains("secret-name"));
    }
}
