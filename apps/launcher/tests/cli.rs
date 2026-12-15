//! Runs the built `lockwell` binary. Every test uses its own `LOCKWELL_HOME` in a temp
//! folder, so the real profile and its controller are never touched.
//!
//! The tests marked "real worker" need `LOCKWELL_JAVA` and `LOCKWELL_WORKER_JAR`. Without
//! them they print why and pass, unless `LOCKWELL_REQUIRE_WORKER=1`, which makes that a
//! failure. The round trip asks `lockwell doctor` whether a mount provider (WinFsp) is
//! installed. With one it really mounts its synthetic temporary vault, checks the drive and
//! locks it again, also when a check fails. Without one it expects `DEPENDENCY_MISSING`.
//! `LOCKWELL_EXPECT_MOUNT=1` makes a missing provider a failure.
//!
//! Every `open` here passes `--no-launch`: no test starts the file manager or a default app.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use lockwell_controller::transport::{ConnectError, Endpoint, connect};
use lockwell_core::ErrorCode;
use lockwell_platform::AppDirs;

const BIN: &str = env!("CARGO_BIN_EXE_lockwell");
/// The action `lock` shows for an item this computer hasn't unlocked.
const NOT_UNLOCKED: &str = "This item isn't unlocked on this computer, so there's nothing to lock.";
const CRASH_ENV: &str = "LOCKWELL_DEBUG_CRASH_AT";
const QUICK: Duration = Duration::from_secs(30);
const SLOW: Duration = Duration::from_secs(180);

// ---------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------

/// A private temp folder with `home/` (the `LOCKWELL_HOME`) and `work/` (fixtures). On macOS
/// `work/` is in a second temp folder in the user's home folder (see [`Home::new`]).
struct Home {
    _tmp: Vec<tempfile::TempDir>,
    home: PathBuf,
    work: PathBuf,
}

#[derive(Debug)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self) -> &Self {
        assert_eq!(self.code, Some(0), "expected success\n{self:?}");
        self
    }

    /// Check the documented error output, with the user action for its code and details, and
    /// return the code.
    fn error(&self) -> ErrorCode {
        let (code, action) = self.error_and_action();
        let details = self.stderr.lines().find_map(|line| line.strip_prefix("Details: ")).unwrap_or_default();
        assert_eq!(action, lockwell_core::error::user_action_for(code, details), "{self:?}");
        code
    }

    /// Check the documented output of a usage error that clap couldn't see (exit code 2), and
    /// return its action, which is about the arguments.
    fn usage_error(&self) -> String {
        assert_eq!(self.code, Some(2), "a usage error\n{self:?}");
        let (_, action) = self.error_line();
        action
    }

    /// The code and the action of the `Error CODE: action` line, after checking that a
    /// `Details:` line follows.
    fn error_line(&self) -> (ErrorCode, String) {
        let mut lines = self.stderr.lines().filter(|line| line.starts_with("Error ") || line.starts_with("Details: "));
        let first = lines.next().unwrap_or_else(|| panic!("no error line\n{self:?}"));
        let (code, action) = first["Error ".len()..].split_once(": ").expect("Error CODE: action");
        let code = *ErrorCode::ALL.iter().find(|c| c.as_str() == code).unwrap_or_else(|| panic!("unknown code {code}"));
        let details = lines.next().unwrap_or_else(|| panic!("no Details line\n{self:?}"));
        assert!(details.len() > "Details: ".len(), "{self:?}");
        (code, action.to_owned())
    }

    /// Check the documented error output and return the code and the action shown with it.
    fn error_and_action(&self) -> (ErrorCode, String) {
        let (code, action) = self.error_line();
        let expected = if matches!(
            code,
            ErrorCode::RecoveryRequired | ErrorCode::PlaintextCleanupIncomplete | ErrorCode::WriteOutcomeUnknown
        ) {
            3
        } else {
            1
        };
        assert_eq!(self.code, Some(expected), "exit code for {code}\n{self:?}");
        (code, action)
    }
}

impl Home {
    fn new() -> Self {
        // On Unix the controller's socket lives under LOCKWELL_HOME, and a socket path has
        // at most 103 bytes. The macOS temp folder (/var/folders/xx/<28 characters>/T) leaves
        // too little room, so use /tmp. Canonical, because /tmp on macOS is a link to
        // /private/tmp and Lockwell refuses links above an item.
        #[cfg(unix)]
        let tmp = tempfile::Builder::new().prefix("lw").tempdir_in("/tmp").unwrap();
        #[cfg(not(unix))]
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let home = root.join("home");
        // macOS counts everything under /private, its temp folders included, as a system
        // location that can't be protected. Items go where a user keeps them: the home folder.
        #[cfg(target_os = "macos")]
        let (work, user_tmp) = {
            let user_home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is set");
            let user_tmp = tempfile::Builder::new().prefix("lockwell-cli-test-").tempdir_in(user_home).unwrap();
            (std::fs::canonicalize(user_tmp.path()).unwrap().join("work"), Some(user_tmp))
        };
        #[cfg(not(target_os = "macos"))]
        let (work, user_tmp) = (root.join("work"), None);
        std::fs::create_dir(&work).unwrap();
        Self { _tmp: std::iter::once(tmp).chain(user_tmp).collect(), home, work }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command.args(args).env("LOCKWELL_HOME", &self.home).env_remove(CRASH_ENV).current_dir(&self.work);
        command
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint::for_home(&AppDirs::under_base(&self.home).unwrap()).unwrap()
    }

    fn run(&self, args: &[&str]) -> Run {
        self.run_with(args, b"", QUICK)
    }

    fn run_with(&self, args: &[&str], stdin: &[u8], limit: Duration) -> Run {
        run_command(&mut self.command(args), stdin, limit)
    }

    fn path(&self, name: &str) -> String {
        self.work.join(name).to_string_lossy().into_owned()
    }

    /// True while something answers on this home's controller endpoint.
    fn listening(&self) -> bool {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        !matches!(runtime.block_on(connect(&self.endpoint())), Err(ConnectError::NotListening))
    }
}

/// Run a command to its end with `stdin` as input. Fails if it runs longer than `limit`,
/// or if its output stays open after it exited (a child process holding the pipes).
fn run_command(command: &mut Command, stdin: &[u8], limit: Duration) -> Run {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    // The process may exit before reading (a usage error, for example).
    let _ = input.write_all(stdin);
    drop(input);
    let stdout = drain(child.stdout.take().unwrap());
    let stderr = drain(child.stderr.take().unwrap());
    let status = wait(&mut child, limit).unwrap_or_else(|| panic!("{command:?} ran longer than {limit:?}"));
    let collect = |rx: mpsc::Receiver<String>, which: &str| {
        rx.recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("the {which} of {command:?} stayed open after it exited"))
    };
    Run { code: status.code(), stdout: collect(stdout, "stdout"), stderr: collect(stderr, "stderr") }
}

fn drain(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        let _ = tx.send(String::from_utf8_lossy(&bytes).into_owned());
    });
    rx
}

fn wait(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A controller run by the test in the foreground, so the test sees how it exits. Dropping
/// it asks it to shut down, and kills it if that fails.
struct Controller<'a> {
    home: &'a Home,
    child: Option<Child>,
}

impl<'a> Controller<'a> {
    fn start(home: &'a Home, crash_at: Option<&str>) -> Self {
        let mut command = home.command(&["controller"]);
        if let Some(point) = crash_at {
            command.env(CRASH_ENV, point);
        }
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + QUICK;
        while !home.listening() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("the controller exited at start with {status}");
            }
            assert!(Instant::now() < deadline, "the controller didn't start listening");
            std::thread::sleep(Duration::from_millis(50));
        }
        Self { home, child: Some(child) }
    }

    /// Wait for the controller to exit and return its exit code.
    fn exit_code(&mut self, limit: Duration) -> Option<i32> {
        let mut child = self.child.take().expect("the controller was started");
        wait(&mut child, limit).expect("the controller didn't exit").code()
    }
}

impl Drop for Controller<'_> {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = run_command(&mut self.home.command(&["shutdown"]), b"", QUICK);
            if wait(&mut child, Duration::from_secs(10)).is_none() {
                eprintln!("the controller didn't shut down and was killed");
            }
        }
    }
}

/// Shuts down a controller the CLI started by itself.
struct AutoStarted<'a>(&'a Home);

impl Drop for AutoStarted<'_> {
    fn drop(&mut self) {
        let _ = run_command(&mut self.0.command(&["shutdown"]), b"", QUICK);
    }
}

fn worker_configured(test: &str) -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    if set("LOCKWELL_JAVA") && set("LOCKWELL_WORKER_JAR") {
        return true;
    }
    assert_ne!(
        std::env::var("LOCKWELL_REQUIRE_WORKER").as_deref(),
        Ok("1"),
        "{test}: LOCKWELL_JAVA and LOCKWELL_WORKER_JAR must be set"
    );
    eprintln!("{test}: skipped because LOCKWELL_JAVA and LOCKWELL_WORKER_JAR aren't both set");
    false
}

/// Write a small synthetic tree and return every file's bytes by relative path.
fn write_fixture(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let files: [(&str, Vec<u8>); 4] = [
        ("notes.txt", b"synthetic fixture text\r\nsecond line\n".to_vec()),
        ("empty.txt", Vec::new()),
        ("name with spaces.txt", "\u{e9}t\u{e9} \u{1F512}".as_bytes().to_vec()),
        ("sub/data.bin", (0..70_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()),
    ];
    let mut expected = BTreeMap::new();
    for (name, bytes) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        expected.insert(name.to_owned(), bytes);
    }
    std::fs::create_dir(root.join("empty dir")).unwrap();
    expected
}

/// Every file under `root` by relative path (with `/`), plus the relative directories.
fn read_tree(root: &Path) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let mut files = BTreeMap::new();
    let mut dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            let kind = entry.file_type().unwrap();
            assert!(!kind.is_symlink(), "unexpected link {relative}");
            // The controller's socket on macOS and Linux. It has no content to read.
            #[cfg(unix)]
            if std::os::unix::fs::FileTypeExt::is_socket(&kind) {
                continue;
            }
            if kind.is_dir() {
                dirs.push(relative);
                stack.push(path);
            } else {
                let bytes =
                    std::fs::read(&path).unwrap_or_else(|error| panic!("couldn't read {}: {error}", path.display()));
                files.insert(relative, bytes);
            }
        }
    }
    dirs.sort();
    (files, dirs)
}

/// No file under `root` holds any of `secrets`, as UTF-8 or UTF-16.
fn assert_no_secret_in(root: &Path, secrets: &[&str]) {
    let (files, _) = read_tree(root);
    assert!(!files.is_empty());
    for (name, bytes) in files {
        for secret in secrets {
            let utf16: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for needle in [secret.as_bytes(), &utf16[..]] {
                assert!(!bytes.windows(needle.len()).any(|window| window == needle), "a password is stored in {name}");
            }
        }
    }
}

/// The first line `open` prints: `<session>  <mount point>`.
fn session_line(run: &Run) -> (&str, &str) {
    run.stdout.lines().next().and_then(|line| line.split_once("  ")).expect("open prints <session>  <mount point>")
}

fn line_after<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines().find_map(|line| line.strip_prefix(prefix)).unwrap_or_else(|| panic!("no '{prefix}' in\n{text}"))
}

// ---------------------------------------------------------------------------------------
// Tests that need no worker
// ---------------------------------------------------------------------------------------

#[test]
fn help_documents_the_automation_flags_and_exit_codes() {
    let home = Home::new();
    let run = home.run(&["--help"]);
    run.ok();
    for text in ["--password-stdin", "--yes", "automation", "LOCKWELL_HOME", "Exit codes", "3 recovery needed"] {
        assert!(run.stdout.contains(text), "--help doesn't mention {text}\n{}", run.stdout);
    }
    // Audit 2026-12-09: it says what Lockwell does, not that it's for development.
    assert!(run.stdout.starts_with("Lock folders and files with a password"), "{}", run.stdout);
    assert!(!run.stdout.to_lowercase().contains("development"), "{}", run.stdout);
    assert!(
        !run.stdout.lines().any(|line| line.trim_start().starts_with("controller")),
        "the controller subcommand stays hidden\n{}",
        run.stdout
    );
    assert!(run.stdout.lines().any(|line| line.trim_start().starts_with("recover-claim")), "{}", run.stdout);
    let recover_claim = home.run(&["recover-claim", "--help"]);
    recover_claim.ok();
    assert!(recover_claim.stdout.contains("--yes"), "{recover_claim:?}");
    let protect = home.run(&["protect", "--help"]);
    protect.ok();
    assert!(protect.stdout.contains("--password-stdin") && protect.stdout.contains("--yes"));
    assert!(run.stdout.lines().any(|line| line.trim_start().starts_with("protect-file")), "{}", run.stdout);
    let protect_file = home.run(&["protect-file", "--help"]);
    protect_file.ok();
    for text in
        ["--keep-original", "--delete-original", "--acknowledge-quiescence", "--yes", "--password-stdin", ".lwfile"]
    {
        assert!(protect_file.stdout.contains(text), "protect-file --help doesn't mention {text}\n{protect_file:?}");
    }
    assert!(
        protect.stdout.contains("--keep-original") && protect.stdout.contains("keep-original setting"),
        "{protect:?}"
    );
    assert!(run.stdout.contains("Originals:") && run.stdout.contains("exit code 2"), "{}", run.stdout);
    let settings = home.run(&["settings", "--help"]);
    for text in ["--keep-original", "--lock-after-sleep", "on|off"] {
        assert!(settings.ok().stdout.contains(text), "settings --help doesn't mention {text}\n{settings:?}");
    }
    assert!(!settings.stdout.contains("--idle-timeout"), "there's no idle timer\n{settings:?}");
    let open = home.run(&["open", "--help"]);
    open.ok();
    assert!(open.stdout.contains("--no-launch") && open.stdout.contains("file"), "{open:?}");
    let restore = home.run(&["restore", "--help"]);
    assert!(restore.ok().stdout.contains(".lockwell-extra-files"), "{restore:?}");
    assert!(!home.home.exists(), "help must not create app data");
}

#[test]
fn usage_errors_exit_with_2() {
    let home = Home::new();
    for args in [
        &["no-such-command"][..],
        &["protect"],
        &["protect", "x", "--no-such-flag"],
        &["protect-file"],
        &["protect-file", "x", "--keep-name"],
        &["protect", "x", "--keep-original", "--delete-original"],
        &["protect-file", "x", "--delete-original", "--keep-original"],
        &["settings", "--keep-original", "maybe"],
        &["settings", "--idle-timeout", "600"],
        &["settings", "--lock-on-session-lock"],
        &["settings", "--lock-after-sleep"],
        // Audit 2026-12-09: what clap can't check is a usage error too, before anything starts.
        &["restore", "x.lwfolder"],
        &["recover", "not-an-operation-id"],
        &["recover-password-change", "not-an-operation-id"],
        &["open", "x", "--no-launch=yes"],
        &["open", "x", "--password", "secret value"],
        &["restore", "x", "--delete-package"],
        &[],
    ] {
        let run = home.run(args);
        assert_eq!(run.code, Some(2), "{args:?}\n{run:?}");
        assert!(!run.stderr.contains("secret value"), "{run:?}");
    }
    assert!(!home.home.exists(), "a usage error must not create app data");
}

/// The line protect prints before the password prompt when the original is kept.
const KEPT_POLICY: &str =
    "The original will be kept next to the launcher. The folder isn't protected until you delete it.";
/// The line protect prints before the password prompt when the original is deleted.
const DELETED_POLICY: &str = "The original will be deleted after verification.";

#[test]
fn settings_show_and_change_the_keep_original_default() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let run = home.run(&["settings"]);
    assert!(run.ok().stdout.starts_with("Keep the original after locking: off\n"), "{run:?}");
    let run = home.run(&["settings", "--keep-original", "on", "--lock-after-sleep", "off"]);
    assert!(!run.stdout.contains("Idle"), "there's no idle timer\n{run:?}");
    for line in [
        "Keep the original after locking: on",
        "Lock items after the computer sleeps: off",
        // The warning the desktop app shows under the same setting, word for word.
        "Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can \
         read your files until you delete it yourself.",
    ] {
        assert!(run.ok().stdout.contains(line), "{line}\n{run:?}");
    }
    let run = home.run(&["settings"]);
    assert!(run.ok().stdout.contains("Keep the original after locking: on"), "the setting is stored\n{run:?}");
    assert!(run.stdout.contains("Lock items after the computer sleeps: off"), "{run:?}");
    let run = home.run(&["settings", "--keep-original", "off"]);
    assert!(run.ok().stdout.contains("Keep the original after locking: off"), "{run:?}");
    assert!(
        run.stdout.contains("Lock items after the computer sleeps: off"),
        "the other settings keep their value\n{run:?}"
    );
    // The setting's older flag still works.
    let run = home.run(&["settings", "--lock-on-session-lock", "on"]);
    assert!(run.ok().stdout.contains("Lock items after the computer sleeps: on"), "{run:?}");
}

/// Without a flag, protect follows the setting, and a flag wins over it. The policy line
/// comes before the password prompt, so 1 password line stops each run before anything
/// changes and no worker is needed.
#[test]
fn protect_says_which_original_policy_applies_before_the_password() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let source = home.work.join("Policy");
    let expected = write_fixture(&source);
    let path = home.path("Policy");
    let attempt = |flags: &[&str]| {
        let mut args = vec!["protect", path.as_str(), "--yes", "--password-stdin"];
        args.extend_from_slice(flags);
        let run = home.run_with(&args, b"only 1 password line\n", QUICK);
        assert_eq!(run.error(), ErrorCode::Cancelled, "{run:?}");
        run.stderr
    };
    assert!(attempt(&[]).contains(DELETED_POLICY), "the default deletes the original");
    assert!(attempt(&["--keep-original"]).contains(KEPT_POLICY));
    home.run(&["settings", "--keep-original", "on"]).ok();
    assert!(attempt(&[]).contains(KEPT_POLICY), "the setting is followed without a flag");
    assert!(attempt(&["--delete-original"]).contains(DELETED_POLICY), "a flag wins over the setting");
    let file = home.work.join("Policy note.txt");
    std::fs::write(&file, b"synthetic note").unwrap();
    let run = home.run_with(
        &["protect-file", &home.path("Policy note.txt"), "--yes", "--password-stdin"],
        b"only 1 password line\n",
        QUICK,
    );
    assert_eq!(run.error(), ErrorCode::Cancelled, "{run:?}");
    assert!(run.stderr.contains("The file isn't protected until you delete it."), "{run:?}");
    assert_eq!(read_tree(&source).0, expected);
    assert_eq!(std::fs::read(&file).unwrap(), b"synthetic note");
    assert_eq!(std::fs::read_dir(&home.work).unwrap().count(), 2, "nothing may be created next to the items");
}

/// Audit 2026-12-08: settings that can't be read never fall back to deleting the original
/// without a word. Keep the original is on, and both `settings` and `protect` say why.
#[test]
fn lost_settings_keep_the_original_and_say_why() {
    let home = Home::new();
    // A folder where the catalogue file belongs: only a temporary catalogue can be used.
    std::fs::create_dir_all(AppDirs::under_base(&home.home).unwrap().catalogue_path).unwrap();
    let _controller = Controller::start(&home, None);
    let run = home.run(&["settings"]);
    assert!(run.ok().stdout.starts_with("Keep the original after locking: on\n"), "{run:?}");
    assert!(run.stdout.contains("can't open its local catalogue"), "{run:?}");
    let source = home.work.join("Unsure");
    write_fixture(&source);
    let run = home.run_with(
        &["protect", &home.path("Unsure"), "--yes", "--password-stdin"],
        b"only 1 password line\n",
        QUICK,
    );
    assert_eq!(run.error(), ErrorCode::Cancelled, "{run:?}");
    assert!(run.stderr.contains(KEPT_POLICY) && run.stderr.contains("can't open its local catalogue"), "{run:?}");
}

/// Audit 2026-12-08 finding 11: a termination signal (logout, shutdown) makes the controller
/// lock what it can and exit cleanly, instead of dying with its items unlocked.
#[cfg(unix)]
#[test]
fn a_termination_signal_stops_the_controller_cleanly() {
    let home = Home::new();
    let mut controller = Controller::start(&home, None);
    let pid = controller.child.as_ref().unwrap().id() as libc::pid_t;
    // SAFETY: a plain signal to the controller this test started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    assert_eq!(controller.exit_code(QUICK), Some(0), "a clean exit");
    assert!(!home.listening());
    let log = std::fs::read_to_string(AppDirs::under_base(&home.home).unwrap().log_dir.join("controller.log")).unwrap();
    assert!(log.contains("the controller was asked to stop"), "{log}");
}

/// Audit 2026-12-08: started through a link, Lockwell looks for its runtime and worker next to
/// the real program, never next to the link, where someone else may have put them.
#[cfg(unix)]
#[test]
fn a_linked_program_looks_for_its_worker_next_to_the_real_program() {
    let home = Home::new();
    let elsewhere = home.work.join("elsewhere");
    for planted in ["runtime/bin/java", "engine/lockwell-worker.jar"] {
        let path = elsewhere.join(planted);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
    }
    let link = elsewhere.join("lockwell");
    std::os::unix::fs::symlink(BIN, &link).unwrap();
    let mut command = Command::new(&link);
    command
        .arg("doctor")
        .env("LOCKWELL_HOME", &home.home)
        .env_remove("LOCKWELL_JAVA")
        .env_remove("LOCKWELL_WORKER_JAR")
        .current_dir(&home.work);
    let run = run_command(&mut command, b"", QUICK);
    assert_eq!(run.error(), ErrorCode::DependencyMissing, "{run:?}");
    assert!(run.stderr.contains("wasn't found next to Lockwell"), "the planted runtime was used\n{run:?}");
}

#[test]
fn shutdown_without_a_controller_succeeds_and_starts_nothing() {
    let home = Home::new();
    let run = home.run(&["shutdown"]);
    run.ok();
    assert!(run.stdout.contains("isn't running"), "{run:?}");
    assert!(!home.listening());
}

/// Audit 2026-12-15, finding 12: the setup programs use this, and fall back to `shutdown`
/// with an older lockwell.exe, which answers an unknown option with exit code 2.
#[test]
fn an_unattended_shutdown_stops_the_controller() {
    let home = Home::new();
    let run = home.run(&["shutdown", "--unattended"]);
    run.ok();
    assert!(run.stdout.contains("isn't running"), "{run:?}");
    let _controller = Controller::start(&home, None);
    home.run(&["shutdown", "--unattended"]).ok();
    let deadline = std::time::Instant::now() + QUICK;
    while home.listening() {
        assert!(std::time::Instant::now() < deadline, "the controller still runs");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn leaving_out_damaged_files_never_goes_with_deleting_the_package() {
    let home = Home::new();
    let both = ["restore", "--acknowledge-plaintext", "--skip-damaged", "--delete-package", "x.lwfolder"];
    let run = home.run(&both);
    assert_eq!(run.code, Some(2), "{run:?}");
    assert!(run.stderr.contains("--delete-package"), "{run:?}");
}

#[test]
fn errors_show_the_code_the_action_and_the_details() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let missing = home.path("Missing.lwfolder");
    let run = home.run(&["inspect", &missing]);
    let code = run.error();
    assert_ne!(code, ErrorCode::Internal, "{run:?}");
    // Audit 2026-12-09: usage mistakes get an action about the arguments and exit code 2,
    // never the action about picking a folder.
    let run = home.run(&["restore", &missing]);
    let action = run.usage_error();
    assert!(action.contains("--acknowledge-plaintext"), "{run:?}");
    let run = home.run(&["recover", "not-an-operation-id"]);
    let action = run.usage_error();
    assert!(action.contains("lockwell pending"), "{run:?}");
    assert_ne!(action, ErrorCode::InvalidSelection.user_action());
}

/// `lock` of something this computer hasn't unlocked says exactly that, not the general
/// action about picking a folder. Still exit code 1.
/// Set the modification time of `path`, a file or a folder, to an hour ago.
fn backdate(path: &Path) {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_WRITE_ATTRIBUTES, and FILE_FLAG_BACKUP_SEMANTICS so a folder opens too.
        options.access_mode(0x100).custom_flags(0x0200_0000);
    }
    #[cfg(not(windows))]
    options.read(true);
    let an_hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    options.open(path).unwrap().set_modified(an_hour_ago).unwrap();
}

/// A protect that stopped while it took its claim left the folder's protect claim without a
/// record. `recover-claim <folder>` shows it, refuses while it's recent or without a
/// confirmation, and clears it with `--yes`.
#[test]
fn recover_claim_with_a_folder_clears_a_protect_claim_left_behind() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let claim = home.work.join(".lockwell-data").join(".conversion").join("claim");
    std::fs::create_dir_all(&claim).unwrap();
    let folder = home.work.to_string_lossy().into_owned();

    // Just written: a protect may be starting there.
    let run = home.run(&["recover-claim", "--yes", &folder]);
    assert_eq!(run.error(), ErrorCode::ItemBusy);
    assert!(run.stderr.contains("seconds ago"), "{run:?}");
    assert!(claim.is_dir());
    backdate(&claim);

    // No terminal and no --yes: shown, then refused as a usage error. Nothing is cleared.
    let run = home.run(&["recover-claim", &folder]);
    let action = run.usage_error();
    assert!(action.contains("no device is protecting anything in the folder") && action.contains("--yes"), "{run:?}");
    assert!(run.stdout.contains(&format!("Folder: {folder}")), "{run:?}");
    assert!(run.stdout.contains("Protect claim: a claim exists but its record is missing"), "{run:?}");
    assert!(claim.is_dir());

    let run = home.run(&["recover-claim", "--yes", &folder]);
    assert!(run.ok().stdout.contains(&format!("Cleared the protect claim in {folder}.")), "{run:?}");
    assert!(!claim.exists());
    let run = home.run(&["recover-claim", &folder]);
    assert!(run.ok().stdout.contains("No protect claim is held in this folder"), "{run:?}");
}

#[test]
fn lock_says_when_nothing_is_unlocked_on_this_computer() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let run = home.run(&["lock", "0b6f3c52-5d0a-4c1e-9d3f-7a2b8c4e1f60"]);
    let (code, action) = run.error_and_action();
    assert_eq!(code, ErrorCode::InvalidSelection, "{run:?}");
    assert_eq!(action, NOT_UNLOCKED, "{run:?}");
    assert!(run.stderr.contains("Details: session 0b6f3c52-5d0a-4c1e-9d3f-7a2b8c4e1f60 isn't unlocked"), "{run:?}");
    assert_eq!(run.stdout.trim(), "", "{run:?}");
}

/// A lock nobody asked for keeps a notice in the catalogue (here written by the test).
/// `lockwell sessions` shows it once, then it's gone.
#[test]
fn sessions_shows_each_lock_notice_once() {
    let home = Home::new();
    let dirs = AppDirs::under_base(&home.home).unwrap();
    dirs.ensure_all().unwrap();
    {
        let catalogue = lockwell_controller::catalogue::Catalogue::open(&dirs.catalogue_path);
        catalogue.record_lock_notice(&lockwell_controller::protocol::LockNotice {
            package_id: lockwell_core::PackageId::new_random(),
            launcher: home.work.join("Personal.lwfolder"),
            display_name: "Personal".into(),
            message: "Personal was locked, but the last changes to 2 files couldn't be saved.".into(),
            at_unix: 1_700_000_000,
        });
    }
    let _controller = Controller::start(&home, None);
    let run = home.run(&["sessions"]);
    assert_eq!(run.ok().stdout.trim(), "", "{run:?}");
    assert!(run.stderr.contains("Notice: Personal was locked, but the last changes to 2 files"), "{run:?}");
    let again = home.run(&["sessions"]);
    assert!(!again.ok().stderr.contains("Notice:"), "{again:?}");
}

#[test]
fn missing_password_lines_stop_protect_before_anything_changes() {
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let source = home.work.join("Unchanged");
    let expected = write_fixture(&source);
    let path = home.path("Unchanged");
    // Without --yes, a non-interactive protect refuses before asking for passwords: a usage
    // error with an action about the confirmation.
    let run = home.run_with(&["protect", &path, "--password-stdin"], b"long enough password\n", QUICK);
    let action = run.usage_error();
    assert!(action.contains("--yes"), "{run:?}");
    assert!(!run.stderr.contains("source writers"), "{run:?}");
    // Only 1 of the 2 lines: cancelled.
    let run = home.run_with(&["--yes", "--password-stdin", "protect", &path], b"long enough password\n", QUICK);
    assert_eq!(run.error(), ErrorCode::Cancelled);
    assert_eq!(read_tree(&source).0, expected);
    assert_eq!(std::fs::read_dir(&home.work).unwrap().count(), 1, "nothing may be created next to the folder");
    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "");
}

#[test]
fn the_home_override_isolates_the_auto_started_controller() {
    let first = Home::new();
    let second = Home::new();
    let _stop_first = AutoStarted(&first);
    let _stop_second = AutoStarted(&second);
    // Output is piped: the run must end even though the controller it started keeps going.
    first.run(&["sessions"]).ok();
    assert!(first.listening());
    assert!(!second.listening(), "another home must not reach this controller");
    for created in [first.home.join("catalogue.sqlite3"), first.home.join("journal")] {
        assert!(created.exists(), "{} wasn't created", created.display());
    }
    assert!(!second.home.exists());
    second.run(&["pending"]).ok();
    assert!(second.listening());
    assert_ne!(first.endpoint(), second.endpoint());

    first.run(&["shutdown"]).ok();
    let deadline = Instant::now() + QUICK;
    while first.listening() {
        assert!(Instant::now() < deadline, "the first controller didn't stop");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(second.listening(), "shutting down 1 home must leave the other running");
    second.run(&["shutdown"]).ok();
}

#[test]
fn a_byte_order_mark_on_a_password_line_gets_its_own_message() {
    let home = Home::new();
    let _stop = AutoStarted(&home);
    let missing = home.path("Missing.lwfolder");
    let run = home.run_with(
        &["restore", &missing, "--acknowledge-plaintext", "--password-stdin"],
        b"\xef\xbb\xbfsynthetic pass phrase\n",
        QUICK,
    );
    // Still refused (exit code 1), but the action is about the input, not about a folder.
    let (code, action) = run.error_and_action();
    assert_eq!(code, ErrorCode::InvalidSelection, "{run:?}");
    assert!(action.contains("byte order mark"), "{run:?}");
    assert_ne!(action, ErrorCode::InvalidSelection.user_action());
    assert!(run.stderr.contains("Details: a password line on standard input starts with"), "{run:?}");
}

/// A process started without a console window still has a hidden console. A password
/// prompt there would wait forever, so the CLI stops at once.
#[cfg(windows)]
#[test]
fn without_a_console_window_a_password_prompt_fails_at_once() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let home = Home::new();
    let _stop = AutoStarted(&home);
    let missing = home.path("Missing.lwfolder");
    let mut command = home.command(&["restore", &missing, "--acknowledge-plaintext"]);
    command.creation_flags(CREATE_NO_WINDOW);
    let started = Instant::now();
    let run = run_command(&mut command, b"", QUICK);
    let (code, action) = run.error_and_action();
    assert_eq!(code, ErrorCode::DependencyMissing, "{run:?}");
    // The desktop app has the password prompt now.
    assert!(action.contains("lockwell-desktop.exe"), "{run:?}");
    assert!(!action.contains("isn't built yet"), "{run:?}");
    assert!(action.contains("--password-stdin"), "{run:?}");
    assert!(started.elapsed() < Duration::from_secs(20), "it didn't fail at once");
    assert!(!home.work.join("Missing").exists());
}

#[test]
fn pending_lists_unreadable_journal_records_next_to_the_readable_ones() {
    use lockwell_core::{OperationId, OperationKind};
    use lockwell_operations::{Journal, JournalRecord};
    let home = Home::new();
    let _controller = Controller::start(&home, None);
    let journal = Journal::open(&AppDirs::under_base(&home.home).unwrap().journal_dir).unwrap();
    let readable =
        JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "copying", &home.work).unwrap();
    journal.begin(&readable).unwrap();
    let corrupt = journal.dir().join(format!("{}.json", OperationId::new_random()));
    std::fs::write(&corrupt, b"{\"schemaVersion\": 1, cut off").unwrap();

    let run = home.run(&["pending"]);
    run.ok();
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{run:?}");
    // The description is the operations' own text: only its place is checked here.
    let readable_line = format!("{}  ", readable.operation_id);
    assert!(lines[0].starts_with(&readable_line) && lines[0].len() > readable_line.len(), "{run:?}");
    let unreadable = format!("Unreadable journal record {} (RECOVERY_REQUIRED): ", corrupt.display());
    assert!(lines[1].starts_with(&unreadable), "{run:?}");
    assert!(corrupt.exists(), "an unreadable record is never deleted");
}

#[test]
fn the_controller_logs_to_a_file_in_the_home_folder() {
    let home = Home::new();
    let mut controller = Controller::start(&home, None);
    home.run(&["sessions"]).ok();
    home.run(&["shutdown"]).ok();
    assert_eq!(controller.exit_code(QUICK), Some(0));
    let log = std::fs::read_to_string(AppDirs::under_base(&home.home).unwrap().log_dir.join("controller.log")).unwrap();
    assert!(log.contains("the controller starts"), "{log}");
    assert!(log.contains("the controller stops after a shutdown request"), "{log}");
    assert!(!log.contains(&*home.work.to_string_lossy()), "no path in the log: {log}");
}

// ---------------------------------------------------------------------------------------
// Real worker
// ---------------------------------------------------------------------------------------

/// True when `lockwell doctor` finds a mount provider. `LOCKWELL_EXPECT_MOUNT=1` requires
/// one.
fn mount_provider(home: &Home) -> bool {
    let run = home.run_with(&["doctor"], b"", SLOW);
    run.ok();
    let found = run.stdout.lines().any(|line| line.starts_with("Mount providers: "));
    assert!(found || run.stdout.contains("No supported mount provider detected"), "{run:?}");
    if std::env::var("LOCKWELL_EXPECT_MOUNT").as_deref() == Ok("1") {
        assert!(found, "LOCKWELL_EXPECT_MOUNT=1, but doctor found no mount provider\n{run:?}");
    }
    found
}

/// Tests that may mount take their turn here first. Each test runs its own controller, and 2
/// controllers can pick the same free drive letter at the same moment, because each knows
/// only its own reservations. The second mount then fails (see docs/limitations.md).
static ONE_MOUNT_AT_A_TIME: Mutex<()> = Mutex::new(());

fn mount_turn() -> MutexGuard<'static, ()> {
    ONE_MOUNT_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits up to 15 seconds for a mount point to disappear. False if it's still there.
fn wait_gone(mount: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while mount.exists() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// A test item mounted through the CLI. Dropping it locks the item if the test didn't (a
/// graceful lock, retried for about 20 seconds), then checks that the mount is gone.
struct Mounted<'a> {
    home: &'a Home,
    launcher: String,
    mount: PathBuf,
    locked: bool,
}

impl Mounted<'_> {
    fn lock(&mut self) -> Run {
        let run = self.home.run_with(&["lock", &self.launcher], b"", SLOW);
        self.locked |= run.code == Some(0);
        run
    }
}

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        for _ in 0..20 {
            if self.locked {
                break;
            }
            let run = self.lock();
            if run.stderr.contains(NOT_UNLOCKED) {
                break;
            }
            eprintln!("cleanup lock of the test item: {run:?}");
            std::thread::sleep(Duration::from_secs(1));
        }
        if !wait_gone(&self.mount) {
            eprintln!("{} is still mounted after the test", self.mount.display());
            assert!(std::thread::panicking(), "{} is still mounted after the test", self.mount.display());
        }
    }
}

/// With a mount provider: open mounts the item, the drive holds every file, the open item's
/// own claim can't be cleared, and lock prints `Locked <name>` and removes the drive.
fn open_check_and_lock(home: &Home, launcher: &str, password: &str, expected: &BTreeMap<String, Vec<u8>>) {
    let run =
        home.run_with(&["open", launcher, "--no-launch", "--password-stdin"], format!("{password}\n").as_bytes(), SLOW);
    run.ok();
    let (session, mount) = session_line(&run);
    assert_eq!(run.stdout.lines().count(), 1, "a folder has no File line\n{run:?}");
    let mut mounted = Mounted { home, launcher: launcher.to_owned(), mount: PathBuf::from(mount), locked: false };
    let mount = mounted.mount.clone();
    assert!(mount.is_dir(), "{run:?}");
    let (files, dirs) = read_tree(&mount);
    assert_eq!(&files, expected, "the decrypted view differs from the original");
    assert_eq!(dirs, ["empty dir", "sub"]);
    let run = home.run(&["sessions"]);
    assert!(run.ok().stdout.contains(&format!("{session}  Fixture Folder  {}", mount.display())), "{run:?}");
    let run = home.run(&["inspect", launcher]);
    assert!(run.ok().stdout.contains("claimed for an unlock session"), "{run:?}");
    // This computer has it open: its claim is never cleared, even with --yes.
    let run = home.run(&["recover-claim", "--yes", launcher]);
    assert_eq!(run.error(), ErrorCode::ItemBusy);
    assert!(run.stderr.contains("lockwell lock"), "{run:?}");
    assert!(home.run(&["inspect", launcher]).ok().stdout.contains("claimed for an unlock session"));

    let run = mounted.lock();
    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(run.stdout.trim(), "Locked Fixture Folder", "{run:?}");
    assert!(wait_gone(&mount), "{} is still there after lock", mount.display());
    assert_eq!(home.run(&["sessions"]).ok().stdout.trim(), "");
    assert!(home.run(&["inspect", launcher]).ok().stdout.contains("no claim is held"));
}

/// A claim another device left behind (a synthetic record written by the test): open says
/// `ITEM_BUSY`, `recover-claim` shows the claim and refuses without a confirmation, and
/// clears it with `--yes`.
fn clear_a_claim_left_by_another_device(home: &Home, launcher: &str, package_id: &str, password: &str) {
    let claim_dir = home.work.join(".lockwell-data").join(package_id).join("coordination").join("claim");
    std::fs::create_dir_all(&claim_dir).unwrap();
    let record = format!(
        r#"{{"schemaVersion":1,"token":"{}","purpose":"session","appVersion":"0.1.0","createdAtUnix":1764882191,"deviceLabel":"Test laptop"}}"#,
        "5a".repeat(32)
    );
    std::fs::write(claim_dir.join("claim.json"), record).unwrap();
    // Left an hour ago: a claim written in the last 3 minutes is never cleared.
    backdate(&claim_dir.join("claim.json"));
    backdate(&claim_dir);
    let run =
        home.run_with(&["open", launcher, "--no-launch", "--password-stdin"], format!("{password}\n").as_bytes(), SLOW);
    assert_eq!(run.error(), ErrorCode::ItemBusy);

    // No terminal and no --yes: shown, then refused as a usage error. Nothing is cleared.
    let run = home.run(&["recover-claim", launcher]);
    let action = run.usage_error();
    assert!(action.contains("no other device has the item open") && action.contains("--yes"), "{run:?}");
    for shown in [
        "Fixture Folder (",
        "Purpose: session",
        "Created: 2025-12-04 21:03:11 UTC (Unix time 1764882191)",
        "Device label: Test laptop",
    ] {
        assert!(run.stdout.contains(shown), "recover-claim doesn't show '{shown}'\n{run:?}");
    }
    assert!(claim_dir.join("claim.json").is_file());

    let run = home.run(&["recover-claim", "--yes", launcher]);
    run.ok();
    assert!(run.stdout.contains("Cleared the claim on Fixture Folder."), "{run:?}");
    assert!(!claim_dir.exists());
    assert!(home.run(&["inspect", launcher]).ok().stdout.contains("no claim is held"));
}

#[test]
fn protect_inspect_open_change_password_and_restore_with_the_real_worker() {
    if !worker_configured("round trip") {
        return;
    }
    let _turn = mount_turn();
    let home = Home::new();
    let mut controller = Controller::start(&home, None);
    let source = home.work.join("Fixture Folder");
    let expected = write_fixture(&source);
    let path = home.path("Fixture Folder");
    // Spaces and a tab around and inside: --password-stdin must keep every one of them.
    let first_pw = "  first pass phrase\twith spaces  ";
    let second_pw = " second\tpass phrase ";

    let run = home.run(&["preflight", &path]);
    run.ok();
    assert!(run.stdout.contains("contains 4 files"), "{run:?}");

    let lines = format!("{first_pw}\r\n{first_pw}\r\n");
    let run =
        home.run_with(&["protect", &path, "--delete-original", "--yes", "--password-stdin"], lines.as_bytes(), SLOW);
    run.ok();
    let launcher = line_after(&run.stdout, "Encrypted package launcher: ").to_owned();
    assert!(Path::new(&launcher).is_file());
    assert!(!source.exists(), "--delete-original removes the verified original");

    let run = home.run(&["inspect", &launcher]);
    run.ok();
    assert!(run.stdout.contains("Fixture Folder (directory, "), "{run:?}");
    assert!(run.stdout.contains("no claim is held"), "{run:?}");
    let package_id = line_after(&run.stdout, "Fixture Folder (directory, ").trim_end_matches(')').to_owned();

    // Nothing to clear on a free item.
    let run = home.run(&["recover-claim", &launcher]);
    assert!(run.ok().stdout.contains("No claim is held, so there's nothing to clear."), "{run:?}");

    if mount_provider(&home) {
        open_check_and_lock(&home, &launcher, first_pw, &expected);
    } else {
        let run = home.run_with(
            &["open", &launcher, "--no-launch", "--password-stdin"],
            format!("{first_pw}\n").as_bytes(),
            SLOW,
        );
        assert_eq!(run.error(), ErrorCode::DependencyMissing);
        let run = home.run(&["inspect", &launcher]);
        assert!(run.ok().stdout.contains("no claim is held"), "the failed open must release its claim\n{run:?}");
        assert_eq!(home.run(&["sessions"]).ok().stdout.trim(), "");
    }
    // Locked again (or never unlocked): lock says the item isn't unlocked here.
    let run = home.run(&["lock", &launcher]);
    let (code, action) = run.error_and_action();
    assert_eq!((code, action.as_str()), (ErrorCode::InvalidSelection, NOT_UNLOCKED), "{run:?}");
    assert!(run.stderr.contains("Details: Fixture Folder isn't unlocked on this computer"), "{run:?}");

    clear_a_claim_left_by_another_device(&home, &launcher, &package_id, first_pw);

    let lines = format!("{first_pw}\n{second_pw}\n{second_pw}\n");
    let run = home.run_with(&["change-password", &launcher, "--password-stdin"], lines.as_bytes(), SLOW);
    run.ok();
    assert!(run.stdout.contains("The new password is active"), "{run:?}");

    // The old password, and the new one trimmed, are both refused.
    for wrong in [first_pw, second_pw.trim()] {
        let run = home.run_with(
            &["restore", &launcher, "--acknowledge-plaintext", "--password-stdin"],
            format!("{wrong}\n").as_bytes(),
            SLOW,
        );
        assert_eq!(run.error(), ErrorCode::AuthFailedOrKeyMetadataInvalid, "{wrong:?}");
    }
    let run = home.run_with(
        &["restore", &launcher, "--acknowledge-plaintext", "--delete-package", "--password-stdin"],
        format!("{second_pw}\n").as_bytes(),
        SLOW,
    );
    run.ok();
    let restored = PathBuf::from(line_after(&run.stdout, "Plaintext restored at "));
    let (files, dirs) = read_tree(&restored);
    assert_eq!(files, expected, "restored bytes differ from the original");
    assert_eq!(dirs, ["empty dir", "sub"]);
    assert!(!Path::new(&launcher).exists(), "--delete-package removes the launcher");

    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "");
    // Windows holds a byte-range lock on the endpoint lock file until the controller exits.
    home.run(&["shutdown"]).ok();
    assert_eq!(controller.exit_code(QUICK), Some(0));
    assert_no_secret_in(&home.home, &[first_pw, second_pw]);
    assert_no_secret_in(&home.work, &[first_pw, second_pw]);
}

#[test]
fn protect_keeping_the_original_says_the_folder_is_not_protected_yet() {
    if !worker_configured("keep original") {
        return;
    }
    let home = Home::new();
    let _stop = AutoStarted(&home);
    let source = home.work.join("Kept Folder");
    let expected = write_fixture(&source);
    let path = home.path("Kept Folder");
    let password = "synthetic keep original password\n";
    let run = home.run_with(
        &["protect", &path, "--keep-original", "--yes", "--password-stdin"],
        password.repeat(2).as_bytes(),
        SLOW,
    );
    run.ok();
    assert!(run.stderr.contains(KEPT_POLICY), "{run:?}");
    // Plan 6.2 step 8: a kept original is "Encrypted copy created, original still exists",
    // never reported as full protection.
    let retired = PathBuf::from(line_after(&run.stdout, "Encrypted copy created. The original still exists at "));
    assert!(run.stdout.contains("The folder isn't protected until that copy is deleted"), "{run:?}");
    assert!(retired.to_string_lossy().contains(".lockwell-retired-"), "{run:?}");
    assert_eq!(read_tree(&retired).0, expected, "the kept original is unchanged");
    assert!(!source.exists());
    assert!(Path::new(line_after(&run.stdout, "Encrypted package launcher: ")).is_file());
    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "", "a kept original isn't a pending operation");
}

/// The single-file commands with the real worker: preflight, protect-file, inspect, open
/// (only the file shows on the drive, and a file saved next to it stays), lock refused while
/// the file is open, change password, and restore with the extra files.
#[test]
fn protect_file_open_lock_change_password_and_restore_with_the_real_worker() {
    if !worker_configured("file round trip") {
        return;
    }
    let _turn = mount_turn();
    let home = Home::new();
    let mut controller = Controller::start(&home, None);
    let name = "Scan 2025 report.pdf";
    let bytes: Vec<u8> =
        b"%PDF-1.7 synthetic ".iter().copied().chain((0..50_000u32).map(|i| (i * 7 % 251) as u8)).collect();
    let source = home.work.join(name);
    std::fs::write(&source, &bytes).unwrap();
    let path = home.path(name);
    let first_pw = "synthetic first file pass phrase";
    let second_pw = "synthetic second file pass phrase";

    // Sizes in units people read (audit 2026-12-09): 50,019 bytes are 48.8 KiB.
    let run = home.run(&["preflight", &path]);
    assert!(run.ok().stdout.contains("is a file of 48.8 KiB"), "{run:?}");
    assert!(run.stdout.contains(" of free space there, a safety margin included ("), "{run:?}");
    // protect, the folder command, refuses a file and changes nothing.
    let lines = format!("{first_pw}\n{first_pw}\n");
    let run = home.run_with(&["protect", &path, "--yes", "--password-stdin"], lines.as_bytes(), SLOW);
    run.error();
    assert_eq!(std::fs::read(&source).unwrap(), bytes);

    let run = home.run_with(
        &["protect-file", &path, "--delete-original", "--yes", "--password-stdin"],
        lines.as_bytes(),
        SLOW,
    );
    run.ok();
    assert!(run.stdout.contains("is a file of 48.8 KiB"), "{run:?}");
    let launcher = line_after(&run.stdout, "Encrypted package launcher: ").to_owned();
    assert_eq!(PathBuf::from(&launcher), home.work.join(format!("{name}.lwfile")));
    assert!(!source.exists(), "--delete-original removes the verified original");
    let run = home.run(&["inspect", &launcher]);
    assert!(run.ok().stdout.contains(&format!("{name} (file, ")), "{run:?}");
    assert!(run.stdout.contains("no claim is held"), "{run:?}");

    let mounts = mount_provider(&home);
    if mounts {
        let run = home.run_with(
            &["open", &launcher, "--no-launch", "--password-stdin"],
            format!("{first_pw}\n").as_bytes(),
            SLOW,
        );
        run.ok();
        let (session, mount) = session_line(&run);
        let session = session.to_owned();
        let mut mounted =
            Mounted { home: &home, launcher: launcher.clone(), mount: PathBuf::from(mount), locked: false };
        let mount = mounted.mount.clone();
        let file = PathBuf::from(line_after(&run.stdout, "File: "));
        assert_eq!(file, mount.join(name), "{run:?}");
        // Only the file shows: the vault's own folders never do.
        let (files, dirs) = read_tree(&mount);
        assert_eq!(files.keys().collect::<Vec<_>>(), [name], "{files:?}");
        assert!(dirs.is_empty(), "{dirs:?}");
        assert_eq!(files[name], bytes, "the decrypted file differs from the original");
        // Opened again while unlocked: no password, the same session, nothing started.
        let run = home.run(&["open", &launcher, "--no-launch"]);
        run.ok();
        assert_eq!(session_line(&run).0, session, "{run:?}");
        assert_eq!(PathBuf::from(line_after(&run.stdout, "File: ")), file);
        // A program saves a file next to it.
        std::fs::write(mount.join("~$Scan 2025 report.tmp"), b"synthetic sidecar").unwrap();
        // While the file is open, lock is refused and the item stays unlocked.
        let handle = std::fs::File::open(&file).unwrap();
        let run = home.run_with(&["lock", &launcher], b"", SLOW);
        assert_eq!(run.error(), ErrorCode::OpenHandles);
        assert!(mount.is_dir());
        drop(handle);
        let run = mounted.lock();
        assert_eq!(run.code, Some(0), "{run:?}");
        assert_eq!(run.stdout.trim(), format!("Locked {name}"), "{run:?}");
        assert!(wait_gone(&mount), "{} is still there after lock", mount.display());
    } else {
        let run = home.run_with(
            &["open", &launcher, "--no-launch", "--password-stdin"],
            format!("{first_pw}\n").as_bytes(),
            SLOW,
        );
        assert_eq!(run.error(), ErrorCode::DependencyMissing);
    }
    assert_eq!(home.run(&["sessions"]).ok().stdout.trim(), "");

    let lines = format!("{first_pw}\n{second_pw}\n{second_pw}\n");
    let run = home.run_with(&["change-password", &launcher, "--password-stdin"], lines.as_bytes(), SLOW);
    assert!(run.ok().stdout.contains("The new password is active"), "{run:?}");
    let run = home.run_with(
        &["restore", &launcher, "--acknowledge-plaintext", "--password-stdin"],
        format!("{first_pw}\n").as_bytes(),
        SLOW,
    );
    assert_eq!(run.error(), ErrorCode::AuthFailedOrKeyMetadataInvalid);
    let run = home.run_with(
        &["restore", &launcher, "--acknowledge-plaintext", "--password-stdin"],
        format!("{second_pw}\n").as_bytes(),
        SLOW,
    );
    run.ok();
    let restored = PathBuf::from(line_after(&run.stdout, "Plaintext restored at "));
    assert_eq!(restored, source);
    assert_eq!(std::fs::read(&restored).unwrap(), bytes, "restored bytes differ from the original");
    assert!(run.stdout.contains("Encrypted package remains at "), "{run:?}");
    let extra = home.work.join(format!("{name}.lockwell-extra-files"));
    if mounts {
        // The file saved next to it is kept in its own folder, never dropped.
        let shown = PathBuf::from(line_after(&run.stdout, "Extra files from the unlocked folder restored at "));
        assert_eq!(shown, extra);
        let (files, _) = read_tree(&extra);
        assert_eq!(files.keys().collect::<Vec<_>>(), ["~$Scan 2025 report.tmp"]);
        assert_eq!(files["~$Scan 2025 report.tmp"], b"synthetic sidecar");
    } else {
        assert!(!run.stdout.contains("Extra files"), "{run:?}");
        assert!(!extra.exists(), "{run:?}");
    }
    assert!(Path::new(&launcher).is_file(), "without --delete-package the package stays");
    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "");
    home.run(&["shutdown"]).ok();
    assert_eq!(controller.exit_code(QUICK), Some(0));
    assert_no_secret_in(&home.home, &[first_pw, second_pw]);
    assert_no_secret_in(&home.work, &[first_pw, second_pw]);
}

#[cfg(debug_assertions)]
#[test]
fn the_crash_variable_reaches_a_controller_the_cli_starts() {
    if !worker_configured("inherited crash point") {
        return;
    }
    let home = Home::new();
    let _stop = AutoStarted(&home);
    let source = home.work.join("Inherited");
    let expected = write_fixture(&source);
    let path = home.path("Inherited");
    let password = "synthetic inherited crash password\n";
    let mut protect = home.command(&["protect", &path, "--yes", "--password-stdin"]);
    protect.env(CRASH_ENV, "protect:after-claimed");
    let run = run_command(&mut protect, password.repeat(2).as_bytes(), SLOW);
    assert_eq!(run.error(), ErrorCode::WriteOutcomeUnknown);
    let deadline = Instant::now() + QUICK;
    while home.listening() {
        assert!(Instant::now() < deadline, "the auto-started controller should have died");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Without the variable, the next command starts a fresh controller that finds the
    // interrupted operation.
    let run = home.run(&["pending"]);
    let operation = run.ok().stdout.split_whitespace().next().expect("1 pending operation").to_owned();
    home.run_with(&["recover", &operation, "--with-password", "--password-stdin"], password.as_bytes(), SLOW).ok();
    assert_eq!(read_tree(&source).0, expected);
    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "");
}

#[cfg(debug_assertions)]
#[test]
fn a_debug_crash_point_kills_the_controller_and_recovery_rolls_back() {
    if !worker_configured("crash point") {
        return;
    }
    let home = Home::new();
    let source = home.work.join("Crash Folder");
    let expected = write_fixture(&source);
    let path = home.path("Crash Folder");
    let password = "synthetic crash test password\n";

    let mut crashing = Controller::start(&home, Some("protect:after-retired"));
    let run = home.run_with(&["protect", &path, "--yes", "--password-stdin"], password.repeat(2).as_bytes(), SLOW);
    // The controller died mid-operation, so the outcome is unknown to the CLI: exit 3.
    assert_eq!(run.error(), ErrorCode::WriteOutcomeUnknown);
    assert_eq!(crashing.exit_code(QUICK), Some(86), "a simulated crash exits with 86");
    assert!(!source.exists(), "the crash point comes after the original was renamed");

    let _controller = Controller::start(&home, None);
    let run = home.run(&["pending"]);
    run.ok();
    let pending: Vec<&str> = run.stdout.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(pending.len(), 1, "{run:?}");
    let operation = pending[0].split_whitespace().next().unwrap().to_owned();

    let run = home.run_with(&["recover", &operation, "--with-password", "--password-stdin"], password.as_bytes(), SLOW);
    run.ok();
    assert_eq!(read_tree(&source).0, expected, "rollback must bring back the original unchanged");
    assert_eq!(home.run(&["pending"]).ok().stdout.trim(), "");
    let leftovers: Vec<String> = std::fs::read_dir(&home.work)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("Crash Folder") && name != "Crash Folder")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
