//! Command-line entry point for the local conversion workflows.
//!
//! Exit codes: 0 success, 1 error, 2 usage error, 3 when the error needs recovery
//! (`RECOVERY_REQUIRED`, `PLAINTEXT_CLEANUP_INCOMPLETE` or `WRITE_OUTCOME_UNKNOWN`), 4 when
//! `lock` or `shutdown` locked the items but changes may be lost: the last changes to some
//! files didn't reach storage, or another device had taken an item over before the lock.
//! `shutdown` exits with 3 when a session ended without a clean lock, and when an item stays
//! unlocked, so the controller keeps running. An error prints `Error CODE: <action>` and then
//! `Details: <message>` on stderr, then, when the error is about 1 file or folder inside the
//! item (a name remove protection can't restore), `Inside the item: <path>`. Exit code 4 prints
//! `Warning: <message>`. The action is the code's user action, or for a problem with the CLI's
//! own input (a refused password line, no console to ask in, a missing confirmation) an action
//! about that input.

#[cfg(debug_assertions)]
mod debug_crash;
mod passwords;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use lockwell_controller::LocalBackend;
use lockwell_controller::catalogue::Catalogue;
use lockwell_controller::client::Client;
use lockwell_controller::hardening::Hardening;
use lockwell_controller::protocol::{self as ipc, Event, Reply};
use lockwell_controller::server::serve_showing_unlocked;
use lockwell_controller::transport::{ConnectError, Endpoint, connect};
use lockwell_core::{CancelToken, ErrorCode, ItemKind, LwError, LwResult, NoProgress, OperationId, SessionId};
use lockwell_engine_api::{VaultEngine, WorkerConfig, WorkerEngine};
use lockwell_operations::{EngineFactory, FaultInjector, Journal, OpContext, RealPlatform};
use lockwell_platform::AppDirs;

use crate::passwords::PasswordSource;

const AUTOMATION_HELP: &str = "\
Automation:
  --password-stdin reads every password from standard input, 1 line each, in the order the
  prompts would appear. Only 1 trailing \\n or \\r\\n is removed, nothing else is trimmed.
  A line that starts with a UTF-8 byte order mark is refused. Without --password-stdin
  and without a console window to type in, a command that needs a password fails at once.
  --yes answers the confirmations: for protect and protect-file, that no program is changing
  the folder or file. For recover-claim, that no other device has the item open, or with a
  folder, that no device is protecting anything in it. Without --yes and without a terminal
  to ask in, these commands stop with exit code 2 before anything changes.
  open --no-launch only unlocks: it starts no file manager and no app, and prints the
  session, the mount point and, for a protected file, the file's path.
  LOCKWELL_HOME=<absolute folder> keeps every local file and the controller endpoint under
  that folder, apart from the normal profile.

Originals:
  protect and protect-file delete the original once the encrypted copy is verified. With
  --keep-original, or with the keep-original setting on (settings --keep-original on), they
  keep it next to the launcher instead, and the item isn't protected until the original is
  deleted. A flag always wins over the setting. With neither flag and a setting that can't
  be read, they stop with exit code 2 before anything changes.

Exit codes: 0 success, 1 error, 2 usage error, 3 recovery needed (RECOVERY_REQUIRED,
PLAINTEXT_CLEANUP_INCOMPLETE or WRITE_OUTCOME_UNKNOWN), or shutdown left an item unlocked,
4 locked, but the last changes to some files didn't reach storage, or another device had
taken an item over before the lock.";

#[derive(Parser)]
#[command(
    version,
    about = "Lock folders and files with a password, open them as a drive, and lock them again",
    after_help = AUTOMATION_HELP
)]
struct Cli {
    /// Read passwords from standard input, 1 per line, instead of the terminal. Meant for
    /// automation and tests. Passwords are never taken from arguments or environment
    /// variables.
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Answer yes to the confirmations. For protect and protect-file: no program is changing
    /// the folder or file, and backups may still hold unencrypted copies (the same as
    /// --acknowledge-quiescence). For recover-claim: no other device has the item open, or
    /// with a folder, no device is protecting anything in it.
    #[arg(long, global = true)]
    yes: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the per-user controller in the foreground (the CLI normally starts it). It exits
    /// by itself after 10 minutes with nothing unlocked, running or connected.
    #[command(hide = true)]
    Controller,
    /// Check a folder or a single file and its storage before conversion.
    Preflight { path: PathBuf },
    /// Create a verified encrypted vault and launcher for a folder. The original is deleted
    /// once the encrypted copy is verified, unless --keep-original is given or the
    /// keep-original setting is on (see settings).
    #[command(visible_alias = "protect-folder")]
    Protect {
        path: PathBuf,
        /// Keep the unencrypted original next to the launcher. The folder isn't protected
        /// until you delete it yourself.
        #[arg(long, conflicts_with = "delete_original")]
        keep_original: bool,
        /// Delete the original after verifying the encrypted copy, whatever the keep-original
        /// setting says.
        #[arg(long)]
        delete_original: bool,
        /// Confirm that no program is changing the folder, and that backups may still hold
        /// unencrypted copies of it (the same as --yes).
        #[arg(long)]
        acknowledge_quiescence: bool,
        /// A password reminder kept with the item, shown on request when the password is asked
        /// for. Anyone who can see the item's folder can read it, so never put the password
        /// or part of it in it.
        #[arg(long, value_name = "TEXT")]
        reminder: Option<String>,
    },
    /// Create a verified encrypted vault and launcher for a single file. The launcher is
    /// "<file name>.lwfile" next to it. The original is deleted once the encrypted copy is
    /// verified, unless --keep-original is given or the keep-original setting is on.
    ProtectFile {
        path: PathBuf,
        /// Keep the unencrypted original next to the launcher. The file isn't protected until
        /// you delete it yourself.
        #[arg(long, conflicts_with = "delete_original")]
        keep_original: bool,
        /// Delete the original after verifying the encrypted copy, whatever the keep-original
        /// setting says.
        #[arg(long)]
        delete_original: bool,
        /// Confirm that no program is changing the file, and that backups may still hold
        /// unencrypted copies of it (the same as --yes).
        #[arg(long)]
        acknowledge_quiescence: bool,
        /// A password reminder kept with the item, shown on request when the password is asked
        /// for. Anyone who can see the item's folder can read it, so never put the password
        /// or part of it in it.
        #[arg(long, value_name = "TEXT")]
        reminder: Option<String>,
    },
    /// Read the launcher (.lwfolder or .lwfile), package details and coordination state.
    Inspect { path: PathBuf },
    /// Unlock a protected folder or file and open it: a folder in the file manager, a file
    /// with its default app. A program or script never starts: its folder opens instead.
    Open {
        path: PathBuf,
        #[arg(long, conflicts_with = "edit")]
        read_only: bool,
        /// For an item in a sync folder while the sync-folders setting is "ask": allow
        /// editing. Without it, such an item opens the way it did last time (read-only the
        /// first time).
        #[arg(long)]
        edit: bool,
        /// Start nothing: only unlock, then print the session and the mount point and, for a
        /// protected file, the file's path.
        #[arg(long)]
        no_launch: bool,
    },
    /// Lock an unlocked item again: its drive closes once no program uses it. Give the item's
    /// launcher, or its session ID from lockwell sessions.
    Lock { session_or_launcher: String },
    /// List the controller's active sessions, then the notices of locks nobody asked for
    /// (inactivity, a lost claim, a shutdown) that the desktop app hasn't shown.
    Sessions,
    /// Lock every unlocked item, then stop Lockwell's background controller. It keeps running
    /// while an item stays unlocked.
    Shutdown {
        /// For setup programs, when nobody reads this command's output: what the locks have to
        /// say (changes that didn't reach storage, an item without a clean lock) is kept, and
        /// the Lockwell app shows it the next time it opens.
        #[arg(long)]
        unattended: bool,
    },
    /// Replace the password without re-encrypting file contents. The old password reminder
    /// is removed: give --reminder for the new password.
    ChangePassword {
        path: PathBuf,
        /// A password reminder for the new password. Anyone who can see the item's folder can
        /// read it, so never put the password or part of it in it.
        #[arg(long, value_name = "TEXT")]
        reminder: Option<String>,
    },
    /// Show an item's password reminder. With --set or --clear, change it: that asks for the
    /// item's password.
    Reminder {
        path: PathBuf,
        /// The new reminder. Anyone who can see the item's folder can read it, so never put
        /// the password or part of it in it.
        #[arg(long, value_name = "TEXT", conflicts_with = "clear")]
        set: Option<String>,
        /// Remove the reminder.
        #[arg(long)]
        clear: bool,
    },
    /// Remove protection: restore the folder or file, unencrypted and checked, under a new name
    /// next to its launcher. A protected file's other files from its unlocked folder go to a
    /// new "<name>.lockwell-extra-files" folder next to it.
    Restore {
        path: PathBuf,
        /// The name of the restored folder or file. Without it, Lockwell picks a free one.
        #[arg(long)]
        destination_name: Option<String>,
        /// Confirm that the restored folder or file isn't encrypted. Required.
        #[arg(long)]
        acknowledge_plaintext: bool,
        /// Delete the encrypted copy once the restored one is checked.
        #[arg(long, requires = "acknowledge_plaintext")]
        delete_package: bool,
        /// Leave out files and folders that are damaged inside the encrypted copy, and restore
        /// everything else. Names what was left out, and keeps the encrypted copy.
        #[arg(long, conflicts_with = "delete_package")]
        skip_damaged: bool,
    },
    /// List interrupted operations from the local journal, and journal records that can't be
    /// read.
    Pending,
    /// Finish or undo an interrupted operation that lockwell pending lists, by what's on disk.
    Recover {
        /// The operation's ID, as lockwell pending shows it.
        operation_id: String,
        /// Ask for the item's password, to check its encrypted copy before recovery relies on
        /// it.
        #[arg(long)]
        with_password: bool,
        /// For an interrupted remove protection: finish it by deleting the encrypted copy,
        /// instead of putting it back.
        #[arg(long)]
        finish: bool,
    },
    /// Recover a password change using both the current and replacement passwords.
    RecoverPasswordChange { operation_id: String },
    /// Clear a claim that a crash, a killed process or a reboot left behind. Give a launcher
    /// for the claim on that item, so it can be opened again. Give a folder for the claim
    /// that lets only 1 protect run at a time in it, which a protect that stopped while it
    /// was starting can leave behind. Shows the claim and checks that nothing on this
    /// computer still uses it first. Asks for confirmation unless --yes is given.
    RecoverClaim { path: PathBuf },
    /// Show the settings, or change them with the options below. The keep-original setting
    /// decides what protect and protect-file do with the original when neither
    /// --keep-original nor --delete-original is given.
    Settings {
        /// Keep the unencrypted original after locking (on), or delete it once the encrypted
        /// copy is verified (off, the default). A kept original isn't protected.
        #[arg(long, value_name = "on|off")]
        keep_original: Option<Switch>,
        /// Lock every unlocked item after the computer sleeps, as soon as it wakes up (on, the
        /// default). Lockwell can't act before the computer sleeps, and it doesn't notice a
        /// screen that's only locked. Logging out and shutting down always lock what can be
        /// locked. --lock-on-session-lock is an older name for it.
        #[arg(long, alias = "lock-on-session-lock", value_name = "on|off")]
        lock_after_sleep: Option<Switch>,
        /// How items in a folder that a sync service (OneDrive, Dropbox and others) copies to
        /// other devices are unlocked: read-only (the default, so 2 devices can't make
        /// conflicting changes), ask (choose at each unlock), or allow (editing, with a
        /// warning).
        #[arg(long, value_name = "read-only|ask|allow")]
        sync_folders: Option<SyncFolders>,
    },
    /// Check the configured worker and discover local mount providers.
    Doctor,
    /// Register the .lwfolder and .lwfile types for this user, with the "Lock folder..." and
    /// "Lock file..." Explorer entries on Windows, the app menu entry, the Nautilus scripts,
    /// Dolphin service menus and Nemo actions on Linux, and the app bundle and its Finder
    /// entries on macOS.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    RegisterShell,
    /// Remove Lockwell's file associations and context menu entries for this user.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    UnregisterShell,
}

/// The value of `settings --sync-folders`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SyncFolders {
    ReadOnly,
    Ask,
    Allow,
}

impl SyncFolders {
    fn policy(self) -> ipc::SyncFolderPolicy {
        match self {
            SyncFolders::ReadOnly => ipc::SyncFolderPolicy::ReadOnly,
            SyncFolders::Ask => ipc::SyncFolderPolicy::Ask,
            SyncFolders::Allow => ipc::SyncFolderPolicy::Allow,
        }
    }
}

/// The value of an on/off setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Switch {
    On,
    Off,
}

impl Switch {
    fn on(self) -> bool {
        self == Switch::On
    }
}

/// Settings that apply to every command.
#[derive(Clone, Copy)]
struct Options {
    passwords: PasswordSource,
    yes: bool,
}

struct LocalWorker(PathBuf);

impl EngineFactory for LocalWorker {
    fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
        let config = WorkerConfig::discover(&self.0)?;
        Ok(Box::new(WorkerEngine::spawn(&config)?))
    }
}

/// How long the process waits, once the command is done, for blocking work that's still running
/// (a check stuck on a share that doesn't answer) before it exits anyway. At logout the
/// controller must exit while the OS still lets it.
const EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

fn main() -> ExitCode {
    // Passwords pass through every command and the controller: never into a crash dump. What
    // fails is logged once the controller's log runs: nothing is logged before.
    let hardening = lockwell_controller::hardening::keep_secrets_out_of_dumps();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}",
                error_text(&LwError::from_io(ErrorCode::Internal, "starting the async runtime", &error).into())
            );
            return ExitCode::from(1);
        }
    };
    let code = runtime.block_on(run_main(hardening));
    runtime.shutdown_timeout(EXIT_WAIT);
    code
}

async fn run_main(hardening: Hardening) -> ExitCode {
    let mut args: Vec<_> = std::env::args_os().collect();
    if let [_, path] = &args[..]
        && std::path::Path::new(path)
            .extension()
            .and_then(|ext| ext.to_str())
            .and_then(ItemKind::from_extension)
            .is_some()
    {
        args.splice(1..1, ["open".into(), "--".into()]);
    }
    // Usage errors end here with exit code 2, --help and --version with 0.
    let cli = Cli::parse_from(args);
    let options = Options {
        passwords: if cli.password_stdin {
            PasswordSource::Stdin
        } else {
            PasswordSource::Terminal
        },
        yes: cli.yes,
    };
    match run(cli.command, options, &hardening).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{}", error_text(&failure));
            ExitCode::from(failure.exit_code())
        }
    }
}

/// A failed command: the error, and the line shown after its code. That's the code's
/// general user action, unless the CLI knows better what to do: a problem with its own
/// input (a password line, no console to ask on) gets an action about that input.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) error: LwError,
    pub(crate) action: &'static str,
    /// What kind of failure, which sets the exit code.
    kind: FailureKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    /// The error's code sets the exit code ([`exit_code`]).
    Error,
    /// A problem with how the command was called that only shows after clap accepted it.
    /// It exits with 2, like the usage errors clap reports.
    Usage,
    /// The command did what it was asked, but changes may be lost on the way. Only the
    /// message is shown, as a warning, and it exits with [`LOST_CHANGES_EXIT_CODE`].
    LostChanges,
    /// `shutdown` left an item unlocked, so the controller keeps running. Exit code 3.
    StillUnlocked,
}

/// `lock` locked the item, but changes may be lost: the last changes to some files didn't
/// reach storage, or another device had taken the item over before.
const LOST_CHANGES_EXIT_CODE: u8 = 4;

impl Failure {
    pub(crate) fn with_action(error: LwError, action: &'static str) -> Self {
        Self { error, action, kind: FailureKind::Error }
    }

    pub(crate) fn usage(error: LwError, action: &'static str) -> Self {
        Self { error, action, kind: FailureKind::Usage }
    }

    /// A command that worked, with a warning that changes may be lost.
    fn lost_changes(message: String) -> Self {
        Self {
            error: LwError::new(ErrorCode::WriteOutcomeUnknown, message),
            action: "",
            kind: FailureKind::LostChanges,
        }
    }

    /// The process exit code for this failure.
    fn exit_code(&self) -> u8 {
        match self.kind {
            FailureKind::Error => exit_code(self.error.code),
            FailureKind::Usage => 2,
            FailureKind::LostChanges => LOST_CHANGES_EXIT_CODE,
            FailureKind::StillUnlocked => 3,
        }
    }
}

impl From<LwError> for Failure {
    fn from(error: LwError) -> Self {
        Self { action: error.user_action(), error, kind: FailureKind::Error }
    }
}

/// Exit code of a failed command.
fn exit_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::RecoveryRequired | ErrorCode::PlaintextCleanupIncomplete | ErrorCode::WriteOutcomeUnknown => 3,
        _ => 1,
    }
}

/// What the CLI prints for an error: the code with its action, then the details. Lost
/// changes after a command that worked are a warning with only the message.
fn error_text(failure: &Failure) -> String {
    if failure.kind == FailureKind::LostChanges {
        return format!("Warning: {}", failure.error.message);
    }
    let text = format!("Error {}: {}\nDetails: {}", failure.error.code, failure.action, failure.error.message);
    // Shown to the user, who needs it to find the file. It's never logged.
    match failure.error.entry() {
        Some(entry) => format!("{text}\nInside the item: {}", entry.as_str()),
        None => text,
    }
}

/// The warning after a lock whose last changes to `files` files didn't reach storage. Names
/// are never known: the worker doesn't send them.
fn lost_changes_text(name: &str, files: u64) -> String {
    let files = if files == 1 {
        "1 file".to_string()
    } else {
        format!("{files} files")
    };
    format!(
        "{name} is locked, but the last changes to {files} didn't reach storage. Saving them failed, for example \
         because the disk was full or the share went away, and the programs that saved them may not have said so. \
         Open the item and check the files you changed last."
    )
}

/// The warning after a lock that found that another device had cleared or taken over the
/// claim of `name` before.
fn taken_over_text(name: &str) -> String {
    format!(
        "{name} is locked, but another device had taken it over before: its claim was cleared or taken over there. \
         Changes saved here after that may conflict with its changes. Check the files you changed last."
    )
}

/// The warnings after `lock` locked `name`: another device had taken it over, the last
/// changes to `failed_writes` files didn't reach storage. Empty when there's neither.
fn lock_warnings(name: &str, failed_writes: u64, claim_taken_over: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if claim_taken_over {
        warnings.push(taken_over_text(name));
    }
    if failed_writes > 0 {
        warnings.push(lost_changes_text(name, failed_writes));
    }
    warnings
}

/// What `shutdown` reports about the locks before the controller stopped: the warnings about
/// items it locked (changes lost, or taken over by another device before the lock), and items
/// whose session ended without a clean lock.
fn shutdown_report(view: &ipc::LockAllView) -> (Vec<String>, Vec<String>) {
    let taken = view.claim_taken_over.iter().map(|item| taken_over_text(&item.display_name));
    let lost = view.failed_writes.iter().map(|item| lost_changes_text(&item.display_name, item.failed_writes));
    let ended = view.ended.iter().map(|item| format!("{}: {}", item.display_name, item.message)).collect();
    (taken.chain(lost).collect(), ended)
}

/// Shown when `shutdown` leaves items unlocked.
const STILL_UNLOCKED_ACTION: &str =
    "Close the files and programs that use these items, lock them, then run lockwell shutdown again.";

/// What `shutdown` says when the controller keeps running because items stay unlocked.
fn still_unlocked_failure(items: &[ipc::StillUnlocked]) -> Failure {
    let names: Vec<String> =
        items.iter().map(|item| format!("{} ({}: {})", item.display_name, item.code, item.message)).collect();
    Failure {
        error: LwError::new(
            ErrorCode::ItemBusy,
            format!("these items are still unlocked, so Lockwell's controller keeps running: {}", names.join(", ")),
        ),
        action: STILL_UNLOCKED_ACTION,
        kind: FailureKind::StillUnlocked,
    }
}

fn context(dirs: &AppDirs) -> LwResult<OpContext> {
    dirs.ensure_all()?;
    Ok(OpContext {
        engines: Arc::new(LocalWorker(dirs.crash_dir.clone())),
        journal: Journal::open(&dirs.journal_dir)?,
        platform: Arc::new(RealPlatform),
        faults: faults(),
        scan_policy: Default::default(),
        device_label: device_label(),
    })
}

/// This computer's name, written into the claims it takes so the recovery steps on another
/// device can say which computer has an item open. `None` when it can't be read or isn't a
/// valid label. It's the name the computer shows on the network, so it adds nothing private
/// to the share.
fn device_label() -> Option<String> {
    let name = computer_name()?;
    let label: String = name.trim().chars().take(lockwell_coordinator::validate::MAX_DEVICE_LABEL_CHARS).collect();
    let label = label.trim().to_string();
    lockwell_coordinator::validate_device_label(&label).ok()?;
    Some(label)
}

#[cfg(windows)]
fn computer_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(unix)]
fn computer_name() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is writable for its full length, and gethostname writes at most
    // that many bytes.
    if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 {
        return None;
    }
    let end = buffer.iter().position(|&b| b == 0)?;
    String::from_utf8(buffer[..end].to_vec()).ok()
}

/// Tell the user what a lock nobody asked for did to the item with `launcher` (lost changes,
/// or a session that ended without a clean lock): the desktop app beside this program shows
/// the item's lock notice. Without the desktop app, `lockwell sessions` shows it next time.
fn show_lock_warning(launcher: &std::path::Path) {
    start_desktop("lock-warning", launcher);
}

/// Start the desktop app beside this program with `verb` and `launcher`, if it's there. It's
/// looked for next to the real program, and waited for so it leaves no zombie behind.
fn start_desktop(verb: &str, launcher: &std::path::Path) {
    let Ok(this) = lockwell_engine_api::program_path() else { return };
    let desktop = this.with_file_name(if cfg!(windows) {
        "lockwell-desktop.exe"
    } else {
        "lockwell-desktop"
    });
    if !desktop.is_file() {
        return;
    }
    let mut command = std::process::Command::new(&desktop);
    command
        .arg(verb)
        .arg(launcher)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(dir) = desktop.parent() {
        command.current_dir(dir);
    }
    match command.spawn() {
        Ok(child) => lockwell_controller::client::reap_in_background(child),
        Err(error) => {
            tracing::info!(error = ?error.kind(), verb, "the desktop app couldn't be started to show a notice")
        }
    }
}

/// Debug builds honour `LOCKWELL_DEBUG_CRASH_AT` (see `debug_crash`). Release builds
/// never inject anything.
fn faults() -> Arc<dyn FaultInjector> {
    #[cfg(debug_assertions)]
    {
        debug_crash::faults_from_env()
    }
    #[cfg(not(debug_assertions))]
    {
        Arc::new(lockwell_operations::NoFaults)
    }
}

async fn run(command: Command, options: Options, hardening: &Hardening) -> Result<(), Failure> {
    check_arguments(&command)?;
    // Plan section 4.4: no elevated controller. A command started as administrator would
    // start (or be) a controller with those rights, so nothing runs.
    if lockwell_platform::started_as_administrator() {
        return Err(Failure::with_action(
            LwError::new(ErrorCode::PermissionDenied, "Lockwell was started as administrator"),
            lockwell_platform::ADMINISTRATOR_REFUSAL,
        ));
    }
    #[cfg(windows)]
    match command {
        Command::RegisterShell => return Ok(register_shell()?),
        Command::UnregisterShell => return Ok(lockwell_platform::registry::unregister_for_current_user()?),
        _ => {}
    }
    #[cfg(target_os = "macos")]
    match command {
        Command::RegisterShell => {
            let bundle = this_app_bundle()?;
            lockwell_platform::finder::register(&bundle)?;
            println!(
                "Registered {} for this user. Finder now has Lockwell's right-click entries. Turn them off in System Settings, General, Login Items & Extensions.",
                bundle.display()
            );
            return Ok(());
        }
        Command::UnregisterShell => return Ok(lockwell_platform::finder::unregister(&this_app_bundle()?)?),
        _ => {}
    }
    #[cfg(target_os = "linux")]
    match command {
        Command::RegisterShell => return Ok(register_shell()?),
        Command::UnregisterShell => {
            print_notes(lockwell_platform::xdg::unregister_for_current_user()?);
            return Ok(());
        }
        _ => {}
    }
    let dirs = AppDirs::resolve()?;
    let endpoint = Endpoint::resolve(&dirs)?;
    if matches!(command, Command::Controller) {
        let ctx = context(&dirs)?;
        // Best effort: without a usable log folder the controller runs without a log.
        lockwell_controller::logging::init(&dirs.log_dir);
        hardening.log();
        let catalogue = Arc::new(Catalogue::open(&dirs.catalogue_path));
        let backend = LocalBackend::new(ctx, catalogue.clone()).with_lock_warning(Arc::new(show_lock_warning));
        // The right-click entries offer Unlock on a locked item and Lock on an unlocked one.
        let menus = lockwell_platform::menus::for_profile(&dirs);
        return Ok(serve_showing_unlocked(&endpoint, Arc::new(backend), catalogue, menus).await?);
    }
    if matches!(command, Command::Doctor | Command::RecoverPasswordChange { .. }) {
        return run_local(&dirs, command, options);
    }
    if matches!(command, Command::Shutdown { .. }) {
        // Nothing to stop: don't start a controller only to stop it again.
        if let Err(ConnectError::NotListening) = connect(&endpoint).await {
            println!("The Lockwell controller isn't running.");
            return Ok(());
        }
    }
    let client = if matches!(command, Command::Shutdown { .. }) {
        Client::new(endpoint)
    } else {
        // Started again if it exits by itself (after being idle) before the request is sent.
        let client = Client::starting_with(endpoint, start_controller);
        client.wait_ready(start_controller).await?;
        client
    };
    run_client(&client, command, options).await
}

async fn run_client(client: &Client, command: Command, options: Options) -> Result<(), Failure> {
    use ipc::Command as Request;
    let passwords = options.passwords;
    match command {
        Command::Preflight { path } => {
            let path = absolute(path)?;
            // Only picks which check runs: a link is never a regular file, so it gets the
            // folder check, which refuses it.
            let kind = if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
                ItemKind::File
            } else {
                ItemKind::Directory
            };
            show_preflight(client, path, kind).await?;
        }
        Command::Protect { path, keep_original, delete_original, acknowledge_quiescence, reminder } => {
            let keep_original = original_flag(keep_original, delete_original);
            let request = ProtectRequest { kind: ItemKind::Directory, keep_original, acknowledge_quiescence, reminder };
            protect(client, options, absolute(path)?, request).await?;
        }
        Command::ProtectFile { path, keep_original, delete_original, acknowledge_quiescence, reminder } => {
            let keep_original = original_flag(keep_original, delete_original);
            let request = ProtectRequest { kind: ItemKind::File, keep_original, acknowledge_quiescence, reminder };
            protect(client, options, absolute(path)?, request).await?;
        }
        Command::Settings { keep_original, lock_after_sleep, sync_folders } => {
            let update = ipc::SettingsUpdate {
                lock_on_session_lock: lock_after_sleep.map(Switch::on),
                keep_original: keep_original.map(Switch::on),
                sync_folders: sync_folders.map(SyncFolders::policy),
                // The macOS desktop app's setting, changed only there.
                touch_id_unlock: None,
            };
            let request = if update == ipc::SettingsUpdate::default() {
                Request::GetSettings {}
            } else {
                Request::UpdateSettings(update)
            };
            let Reply::Settings(view) = call(client, request).await? else {
                return Err(unexpected().into());
            };
            print!("{}", settings_text(&view));
        }
        Command::Inspect { path } => {
            let reply = call(client, Request::InspectItem(ipc::PathArgs { path: launcher_path(path)? })).await?;
            let Reply::Item(item) = reply else {
                return Err(unexpected().into());
            };
            println!("{} ({}, {})", item.display_name, item.kind.as_str(), item.package_id);
            println!("{}", item.claim.description);
            if let Some(marker) = item.pending_operation {
                println!("Pending operation {} at phase {}", marker.operation_id, marker.phase);
            }
        }
        Command::Open { path, read_only, edit, no_launch } => {
            let path = launcher_path(path)?;
            let launch = !no_launch;
            let sync_edit = edit.then_some(true);
            let open = |path: PathBuf, password| ipc::OpenArgs { path, password, read_only, sync_edit, launch };
            let reply = call(client, Request::OpenProtectedItem(open(path.clone(), None))).await?;
            let reply = if let Reply::NeedsPassword { item } = reply {
                eprintln!("Opening {}", item.display_name);
                if item.has_reminder {
                    eprintln!("It has a password reminder: lockwell reminder {} shows it.", path.display());
                }
                if let Some(sync) = &item.sync
                    && sync.read_only
                    && !edit
                {
                    eprintln!(
                        "It's in a folder that {} syncs, so it opens read-only{}.",
                        sync.service,
                        if sync.policy == ipc::SyncFolderPolicy::Ask {
                            " (add --edit to allow editing)"
                        } else {
                            ""
                        }
                    );
                }
                let password = passwords.read("Password: ")?;
                call(client, Request::OpenProtectedItem(open(path, Some(password)))).await?
            } else {
                reply
            };
            match reply {
                Reply::Unlocked { session } | Reply::AlreadyUnlocked { session } => {
                    // The first line stays "<session>  <mount point>" for scripts.
                    println!("{}  {}", session.session_id, session.mount_point.display());
                    if let Some(file) = &session.primary_file {
                        println!("File: {}", file.display());
                    }
                    if let Some(notice) = &session.notice {
                        eprintln!("{notice}");
                    }
                }
                _ => return Err(unexpected().into()),
            }
        }
        Command::Lock { session_or_launcher } => {
            // Whether the session was seen unlocked before the lock was asked for.
            let mut seen = true;
            let (session_id, name) = match SessionId::parse(&session_or_launcher) {
                Ok(id) => {
                    let Reply::Sessions { sessions, truncated } = call(client, Request::ListSessions {}).await? else {
                        return Err(unexpected().into());
                    };
                    match sessions.into_iter().find(|session| session.session_id == id) {
                        Some(session) => (id, session.display_name),
                        // The list was cut to fit in 1 reply, so the session may still be
                        // unlocked. The lock request finds out.
                        None if truncated => {
                            seen = false;
                            (id, format!("session {id}"))
                        }
                        None => return Err(not_unlocked(format!("session {id} isn't unlocked on this computer"))),
                    }
                }
                Err(_) => {
                    let path = absolute(session_or_launcher.into())?;
                    let Reply::Item(item) = call(client, Request::InspectItem(ipc::PathArgs { path })).await? else {
                        return Err(unexpected().into());
                    };
                    match item.unlocked_session {
                        Some(id) => (id, item.display_name),
                        None => return Err(not_unlocked(item_not_unlocked(&item))),
                    }
                }
            };
            match call(client, Request::Lock(ipc::LockArgs { session_id })).await {
                Ok(Reply::Locked { failed_writes, claim_taken_over, .. }) => {
                    println!("Locked {name}");
                    let warnings = lock_warnings(&name, failed_writes, claim_taken_over);
                    if !warnings.is_empty() {
                        return Err(Failure::lost_changes(warnings.join(" ")));
                    }
                }
                Ok(_) => return Err(unexpected().into()),
                // The session ended in the meantime, a lock after sleep for example.
                Err(error) if error.code == ErrorCode::InvalidSelection => {
                    let when = if seen { " anymore" } else { "" };
                    return Err(not_unlocked(format!("{name} isn't unlocked on this computer{when}")));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Command::Sessions => {
            let Reply::Sessions { sessions, truncated } = call(client, Request::ListSessions {}).await? else {
                return Err(unexpected().into());
            };
            for session in sessions {
                println!("{}  {}  {}", session.session_id, session.display_name, session.mount_point.display());
                if let Some(line) = attention_text(&session) {
                    eprintln!("{line}");
                }
            }
            if truncated {
                eprintln!("More items are unlocked than fit in this list.");
            }
            show_lock_notices(client).await?;
        }
        Command::Shutdown { unattended: true } => {
            // The controller locks everything itself and keeps what there is to tell.
            match call(client, Request::Shutdown {}).await {
                Ok(Reply::ShuttingDown {}) => println!("{}", shutdown_text(0)),
                Ok(_) => return Err(unexpected().into()),
                Err(error) => return Err(error.into()),
            }
        }
        Command::Shutdown { unattended: false } => {
            // Locked first, so this command can say what the locks lost. The shutdown then has
            // nothing left to lock, unless something was unlocked meanwhile.
            let Reply::LockAll(locked) = call(client, Request::LockAll {}).await? else {
                return Err(unexpected().into());
            };
            let (lost, ended) = shutdown_report(&locked);
            let stopped = match call(client, Request::Shutdown {}).await {
                Ok(Reply::ShuttingDown {}) => Ok(()),
                Ok(_) => Err(unexpected()),
                Err(error) => Err(error),
            };
            if let Err(error) = stopped {
                for line in lost.iter().chain(&ended) {
                    eprintln!("Warning: {line}");
                }
                // The items the locks left unlocked keep the controller running.
                if error.code == ErrorCode::ItemBusy && !locked.still_unlocked.is_empty() {
                    return Err(still_unlocked_failure(&locked.still_unlocked));
                }
                return Err(error.into());
            }
            println!("{}", shutdown_text(locked.locked.len()));
            if !ended.is_empty() {
                for line in &lost {
                    eprintln!("Warning: {line}");
                }
                return Err(LwError::new(ErrorCode::RecoveryRequired, ended.join(" ")).into());
            }
            if !lost.is_empty() {
                return Err(Failure::lost_changes(lost.join(" ")));
            }
        }
        Command::ChangePassword { path, reminder } => {
            let path = launcher_path(path)?;
            let old = passwords.read("Current vault password: ")?;
            let new = passwords.read("New vault password: ")?;
            let confirmation = passwords.read("Confirm new vault password: ")?;
            let args = ipc::ChangePasswordArgs { path, old, new, confirmation, reminder };
            let Reply::PasswordChanged(view) = call(client, Request::ChangePassword(args)).await? else {
                return Err(unexpected().into());
            };
            println!("The new password is active. Backups and snapshots may still accept the original password.");
            if let Some(notice) = view.notice {
                eprintln!("{notice}");
            }
        }
        Command::Reminder { path, set, clear } => {
            let path = launcher_path(path)?;
            if set.is_none() && !clear {
                let Reply::Reminder { reminder } = call(client, Request::ShowReminder(ipc::PathArgs { path })).await?
                else {
                    return Err(unexpected().into());
                };
                match reminder {
                    Some(reminder) => println!("Password reminder: {reminder}"),
                    None => println!("This item has no password reminder."),
                }
                return Ok(());
            }
            eprintln!("Anyone who can see the item's folder can read its reminder.");
            let password = passwords.read("Password: ")?;
            let args = ipc::SetReminderArgs { path, password, reminder: set };
            let Reply::ReminderSet { reminder } = call(client, Request::SetReminder(args)).await? else {
                return Err(unexpected().into());
            };
            match reminder {
                Some(reminder) => println!("Password reminder saved: {reminder}"),
                None => println!("Password reminder removed."),
            }
        }
        Command::Restore { path, destination_name, delete_package, skip_damaged, .. } => {
            let path = launcher_path(path)?;
            let password = passwords.read("Password: ")?;
            let Reply::ProtectionRemoved(view) = call(
                client,
                Request::RemoveProtection(ipc::RemoveProtectionArgs {
                    path,
                    password,
                    destination_name,
                    delete_package,
                    acknowledged_plaintext: true,
                    skip_damaged,
                }),
            )
            .await?
            else {
                return Err(unexpected().into());
            };
            println!("Plaintext restored at {}", view.restored.display());
            if let Some(damaged) = &view.damaged {
                eprintln!("{}", damaged_text(damaged));
            }
            if let Some(extra) = &view.extra_files {
                println!("Extra files from the unlocked folder restored at {}", extra.display());
            }
            if let ipc::PackageView::Retained { launcher, .. } = view.package {
                println!("Encrypted package remains at {}", launcher.display());
            }
        }
        Command::Pending => {
            let Reply::PendingOperations { operations, unreadable, truncated } =
                call(client, Request::ListPendingOperations {}).await?
            else {
                return Err(unexpected().into());
            };
            for operation in operations {
                let password = if operation.needs_password {
                    " (may require the vault password)"
                } else {
                    ""
                };
                // The phase decides what recovery does (recovery runbook, sections 4 to 6).
                println!("{}  {} (phase {}){password}", operation.operation_id, operation.description, operation.phase);
            }
            // Never deleted and never hiding the others. Each needs a person to look at it.
            for record in unreadable {
                println!("Unreadable journal record {} ({}): {}", record.path.display(), record.code, record.message);
            }
            if truncated {
                eprintln!("The list was cut short. Recover some of these operations, then run pending again.");
            }
        }
        Command::Recover { operation_id, with_password, finish } => {
            let id = operation_id_argument(&operation_id)?;
            let password = with_password.then(|| passwords.read("Password: ")).transpose()?;
            let decision = if finish {
                ipc::RecoveryChoice::RollForward
            } else {
                ipc::RecoveryChoice::Automatic
            };
            let Reply::Recovered(outcome) = call(
                client,
                Request::Recover(ipc::RecoverArgs { operation_id: id, password, replacement_password: None, decision }),
            )
            .await?
            else {
                return Err(unexpected().into());
            };
            println!("{}", outcome.message);
        }
        Command::RecoverClaim { path } => {
            let path = absolute(path)?;
            // A launcher is a file. A folder means the claim that lets 1 protect run at a time
            // in it.
            if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                return recover_protect_claim(client, path, options.yes).await;
            }
            let Reply::ClaimInspected(view) =
                call(client, Request::InspectClaim(ipc::PathArgs { path: path.clone() })).await?
            else {
                return Err(unexpected().into());
            };
            show_claim(&view);
            if view.claim == (ipc::ObservedClaim::Free {})
                && view.damaged_marker.is_none()
                && view.interrupted_operation.is_none()
            {
                println!("No claim is held, so there's nothing to clear.");
                return Ok(());
            }
            if !options.yes {
                confirm_claim_clear(
                    &format!(
                        "Make sure no other device has {} open and that no device still shows its unlocked drive or \
                     folder. Clearing a claim that's still in use can let 2 devices write to the item at once and \
                     damage it.",
                        view.display_name
                    ),
                    CONFIRM_CLAIM_ACTION,
                )?;
            }
            let Reply::ClaimCleared(cleared) = call(
                client,
                Request::ClearStaleClaim(ipc::ClearStaleClaimArgs {
                    path,
                    observed: view.claim,
                    confirmed: true,
                    interrupted_operation: view.interrupted_operation.as_ref().map(|found| found.operation_id),
                }),
            )
            .await?
            else {
                return Err(unexpected().into());
            };
            if cleared.cleared && view.damaged_marker.is_some() {
                println!(
                    "Cleared the damaged operation marker and any claim on {}. It can be opened again.",
                    cleared.display_name
                );
            } else if cleared.cleared && view.interrupted_operation.is_some() {
                println!(
                    "Cleared the unfinished operation and any claim on {}. It can be opened again.",
                    cleared.display_name
                );
            } else if cleared.cleared {
                println!("Cleared the claim on {}. It can be opened again.", cleared.display_name);
            } else {
                println!("The claim on {} was already gone. Nothing was cleared.", cleared.display_name);
            }
        }
        _ => return Err(unexpected().into()),
    }
    Ok(())
}

/// What clap can't check about the arguments, checked before anything starts (the controller
/// included): a usage error, exit code 2, with an action about the arguments.
fn check_arguments(command: &Command) -> Result<(), Failure> {
    match command {
        Command::Restore { acknowledge_plaintext: false, .. } => Err(Failure::usage(
            LwError::new(
                ErrorCode::InvalidSelection,
                "restore makes an unencrypted copy, and --acknowledge-plaintext wasn't given",
            ),
            ACKNOWLEDGE_PLAINTEXT_ACTION,
        )),
        Command::Recover { operation_id, .. } | Command::RecoverPasswordChange { operation_id } => {
            operation_id_argument(operation_id).map(|_| ())
        }
        _ => Ok(()),
    }
}

/// Shown when `restore` is run without --acknowledge-plaintext.
const ACKNOWLEDGE_PLAINTEXT_ACTION: &str =
    "Add --acknowledge-plaintext to confirm that the restored folder or file won't be encrypted.";

/// Shown when `recover` gets something that isn't an operation ID.
const OPERATION_ID_ACTION: &str = "Give the ID of an interrupted operation, as lockwell pending lists it.";

/// The operation ID argument of `recover` and `recover-password-change`. Anything else is a
/// usage error (exit code 2).
fn operation_id_argument(text: &str) -> Result<OperationId, Failure> {
    OperationId::parse(text).map_err(|error| {
        Failure::usage(
            LwError::new(ErrorCode::InvalidSelection, format!("'{text}' isn't an operation ID ({error})")),
            OPERATION_ID_ACTION,
        )
    })
}

/// Shown when `lock` names something this computer hasn't unlocked.
const NOT_UNLOCKED_ACTION: &str = "This item isn't unlocked on this computer, so there's nothing to lock.";

/// Shown when `recover-claim` can't ask for its confirmation.
const CONFIRM_CLAIM_ACTION: &str =
    "Make sure no other device has the item open, then run recover-claim again with --yes.";

/// Shown when `recover-claim <folder>` can't ask for its confirmation.
const CONFIRM_PROTECT_CLAIM_ACTION: &str =
    "Make sure no device is protecting anything in the folder, then run recover-claim again with --yes.";

/// `recover-claim <folder>`: the guided clear of the claim that lets only 1 protect run at a
/// time in the folder. A protect that stopped while it took it can leave it without a
/// readable record, and then every protect there says `ITEM_BUSY`.
async fn recover_protect_claim(client: &Client, folder: PathBuf, yes: bool) -> Result<(), Failure> {
    use ipc::Command as Request;
    let Reply::ConversionClaimInspected(view) =
        call(client, Request::InspectConversionClaim(ipc::PathArgs { path: folder.clone() })).await?
    else {
        return Err(unexpected().into());
    };
    println!("Folder: {}", view.folder.display());
    if view.claim == (ipc::ObservedClaim::Free {}) {
        println!("No protect claim is held in this folder, so there's nothing to clear.");
        return Ok(());
    }
    println!("Protect claim: {}", view.description);
    if let ipc::ObservedClaim::Held { record } = &view.claim {
        println!("Created: {} (Unix time {})", utc_text(record.created_at_unix), record.created_at_unix);
        println!("Device label: {}", record.device_label.as_deref().unwrap_or("none"));
        if let Some(operation) = record.operation_id {
            println!("Operation: {operation}");
        }
        println!("Made by Lockwell {}", record.app_version);
    }
    // Shown before the confirmation: clearing the claim also points this protect here.
    if let Some(moved) = &view.moved_protect {
        println!(
            "Unfinished protect {} ran in {}, which is gone. Clearing this claim points it at this folder, so recovery looks for it here.",
            moved.operation_id,
            moved.recorded_folder.display()
        );
    }
    if !yes {
        confirm_claim_clear(
            "Make sure no Lockwell device is protecting anything in this folder right now, and that lockwell \
             pending lists no protect for it on any computer. A protect still running elsewhere would stop and \
             need recovery.",
            CONFIRM_PROTECT_CLAIM_ACTION,
        )?;
    }
    let Reply::ConversionClaimCleared(cleared) = call(
        client,
        Request::ClearConversionClaim(ipc::ClearStaleClaimArgs {
            path: folder,
            observed: view.claim,
            confirmed: true,
            interrupted_operation: None,
        }),
    )
    .await?
    else {
        return Err(unexpected().into());
    };
    if cleared.cleared {
        println!("Cleared the protect claim in {}. Protect can run there again.", cleared.folder.display());
    } else {
        println!("The protect claim in {} was already gone. Nothing was cleared.", cleared.folder.display());
    }
    Ok(())
}

/// What a restore left out because it's damaged.
fn damaged_text(damaged: &ipc::DamagedView) -> String {
    let mut text = format!(
        "Warning: {} couldn't be restored, because it's damaged inside the encrypted copy:",
        if damaged.total == 1 {
            "1 item".to_string()
        } else {
            format!("{} items", damaged.total)
        }
    );
    for name in &damaged.names {
        text.push_str(&format!("\n  {}", name.as_str()));
    }
    let more = damaged.total.saturating_sub(damaged.names.len() as u64);
    if more > 0 {
        text.push_str(&format!("\n  and {more} more"));
    }
    text.push_str("\nEverything else was restored, and the encrypted copy was kept. Look for these in a backup.");
    text
}

fn not_unlocked(message: String) -> Failure {
    Failure::with_action(LwError::new(ErrorCode::InvalidSelection, message), NOT_UNLOCKED_ACTION)
}

/// Print what locks nobody asked for have to tell the user (lost changes, or a session that
/// ended without a clean lock), then dismiss those notices: each shows once, here or in the
/// desktop app.
async fn show_lock_notices(client: &Client) -> Result<(), Failure> {
    let Reply::LockNotices { notices, truncated } = call(client, ipc::Command::ListLockNotices {}).await? else {
        return Err(unexpected().into());
    };
    for notice in notices {
        eprintln!("Notice: {}", notice.message);
        let args = ipc::DismissLockNoticeArgs { package_id: notice.package_id, at_unix: notice.at_unix };
        if !matches!(call(client, ipc::Command::DismissLockNotice(args)).await?, Reply::LockNoticeDismissed {}) {
            return Err(unexpected().into());
        }
    }
    if truncated {
        eprintln!("There are more notices. Run lockwell sessions again to see them.");
    }
    Ok(())
}

/// What `shutdown` prints once the controller stopped, after locking `locked` items.
fn shutdown_text(locked: usize) -> String {
    match locked {
        0 => "Lockwell's controller stopped.".to_string(),
        1 => "Locked 1 item. Lockwell's controller stopped.".to_string(),
        n => format!("Locked {n} items. Lockwell's controller stopped."),
    }
}

/// The line `sessions` shows under a session that needs attention: what's wrong and what to
/// do. `None` for one that doesn't.
fn attention_text(session: &ipc::SessionView) -> Option<String> {
    let code = session.needs_attention?;
    // A controller from before the message came with the reply sends only the code.
    let why = session.needs_attention_message.as_deref().unwrap_or(code.user_action());
    Some(format!("  {} needs attention ({code}): {why}", session.display_name))
}

/// Why `lock` has nothing to lock for `item`, with a hint when its claim is still held.
fn item_not_unlocked(item: &ipc::ItemView) -> String {
    let mut message = format!("{} isn't unlocked on this computer", item.display_name);
    if item.claim.this_device {
        message.push_str(
            ". Lockwell stopped while it was unlocked here, so it still counts as in use. Clear that with lockwell \
             recover-claim and the item's launcher",
        );
    } else if item.claim.state != ipc::ClaimState::Free {
        message.push_str(&format!(
            ". Its claim is still held ({}). Lock it on the device that has it open. If Lockwell stopped while \
             it was unlocked, see lockwell recover-claim",
            item.claim.description
        ));
    }
    message
}

/// What `recover-claim` shows before it asks: the item and every detail of its claim.
fn show_claim(view: &ipc::ClaimRecoveryView) {
    println!("{} ({})", view.display_name, view.package_id);
    if let Some(reason) = &view.damaged_marker {
        println!("Operation marker: damaged ({reason}). Clearing the claim clears it too.");
    }
    if let Some(operation) = &view.interrupted_operation {
        println!(
            "Unfinished operation: {} {} (phase {}). This computer has no record of it: it ran on another computer, \
             or the item came from a backup.",
            operation.kind.as_str(),
            operation.operation_id,
            operation.phase
        );
        println!(
            "If that computer still works, finish it there with lockwell recover. Clearing it here gives that up."
        );
        if operation.kind == lockwell_core::OperationKind::ChangePassword {
            println!("The item opens with its new password or with the one from before.");
        }
        for path in &view.leftovers {
            println!("Left over: {}", path.display());
        }
        if !view.leftovers.is_empty() {
            println!("Don't delete what's left over before the item opens and shows everything.");
        }
    }
    if view.claim == (ipc::ObservedClaim::Free {}) {
        return;
    }
    println!("Claim: {}", view.description);
    if let ipc::ObservedClaim::Held { record } = &view.claim {
        println!("Purpose: {}", record.purpose.as_str());
        println!("Created: {} (Unix time {})", utc_text(record.created_at_unix), record.created_at_unix);
        println!("Device label: {}", record.device_label.as_deref().unwrap_or("none"));
        match view.last_seen_unix {
            Some(seen) => println!(
                "Last seen: {} (Unix time {seen}, the clock of the device that holds the claim)",
                utc_text(seen)
            ),
            None => println!("Last seen: no heartbeat"),
        }
        if let Some(session) = record.session_id {
            println!("Session: {session}");
        }
        if let Some(operation) = record.operation_id {
            println!("Operation: {operation}");
        }
        println!("Made by Lockwell {}", record.app_version);
    }
}

/// The y/N question before a claim is cleared, after `warning`. Without a terminal and a
/// console window to answer in, it refuses at once with `action` and exit code 2: `--yes` is
/// the way to confirm then.
fn confirm_claim_clear(warning: &str, action: &'static str) -> Result<(), Failure> {
    if !std::io::stdin().is_terminal() || !passwords::console_reachable() {
        return Err(Failure::usage(
            LwError::new(
                ErrorCode::InvalidSelection,
                "clearing a claim needs a confirmation, and there's no terminal to ask in. Nothing was cleared",
            ),
            action,
        ));
    }
    eprintln!("{warning}");
    eprint!("Clear the claim? [y/N]: ");
    std::io::stderr()
        .flush()
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "showing the confirmation", &error))?;
    let mut response = String::new();
    std::io::stdin()
        .read_line(&mut response)
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "reading the confirmation", &error))?;
    if !response.trim().eq_ignore_ascii_case("y") {
        return Err(LwError::new(ErrorCode::Cancelled, "the claim was left in place").into());
    }
    Ok(())
}

/// `YYYY-MM-DD HH:MM:SS UTC` for seconds since the Unix epoch.
fn utc_text(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let seconds = unix % 86_400;
    // Days to a civil date in the proleptic Gregorian calendar (Howard Hinnant's method).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", seconds / 3_600, seconds % 3_600 / 60, seconds % 60)
}

fn run_local(dirs: &AppDirs, command: Command, options: Options) -> Result<(), Failure> {
    let ctx = context(dirs)?;
    match command {
        Command::Doctor => {
            let mut engine = ctx.engines.spawn()?;
            let info = engine.hello()?;
            engine.shutdown()?;
            println!("{} {} on Java {}", info.engine, info.engine_version, info.runtime_version);
            if info.capabilities.mount_providers.is_empty() {
                println!("No supported mount provider detected. {}.", lockwell_core::error::MOUNT_PROVIDER_NEEDED);
            } else {
                println!("Mount providers: {}", info.capabilities.mount_providers.join(", "));
            }
        }
        Command::RecoverPasswordChange { operation_id } => {
            let id = operation_id_argument(&operation_id)?;
            let old = options.passwords.read("Original vault password: ")?;
            let new = options.passwords.read("Replacement vault password: ")?;
            let outcome = lockwell_operations::rewrap::recover_password_change(
                &ctx,
                id,
                &old,
                &new,
                &mut NoProgress,
                &CancelToken::new(),
            )?;
            println!("{}", outcome.message);
        }
        _ => return Err(unexpected().into()),
    }
    Ok(())
}

fn absolute(path: PathBuf) -> LwResult<PathBuf> {
    std::path::absolute(path)
        .map_err(|error| LwError::from_io(ErrorCode::PathUnsafe, "resolving the selected path", &error))
}

/// A launcher path given on the command line: absolute, and on Windows without 8.3 short
/// names (`PERSON~1.LWF`), so messages and the controller name the launcher as Explorer does
/// ([`lockwell_controller::long_launcher_path`]).
fn launcher_path(path: PathBuf) -> LwResult<PathBuf> {
    Ok(lockwell_controller::long_launcher_path(&absolute(path)?))
}

/// What `protect` and `protect-file` were asked to do.
struct ProtectRequest {
    kind: ItemKind,
    /// `Some(true)` for --keep-original, `Some(false)` for --delete-original, `None` to
    /// follow the keep-original setting.
    keep_original: Option<bool>,
    acknowledge_quiescence: bool,
    reminder: Option<String>,
}

/// The original policy the flags ask for. clap refuses both together.
fn original_flag(keep_original: bool, delete_original: bool) -> Option<bool> {
    match (keep_original, delete_original) {
        (true, _) => Some(true),
        (false, true) => Some(false),
        (false, false) => None,
    }
}

/// Shown when the keep-original setting can't be read and no flag says what to do.
const ORIGINAL_FLAG_ACTION: &str = "Pass --keep-original or --delete-original to choose what happens to the original.";

/// Shown by `settings` while keep-original is on, the same text as in the desktop app.
const KEEP_ORIGINAL_DISCLAIMER: &str = "Lockwell won't delete the original. It stays unprotected next to the \
locked copy. Anyone who can open it can read your files until you delete it yourself.";

/// The keep-original setting from a `getSettings` reply. The CLI never guesses what
/// happens to an original: a setting that can't be read is a usage error (exit code 2)
/// that asks for 1 of the flags.
fn keep_original_setting(reply: LwResult<Reply>) -> Result<bool, Failure> {
    let problem = match reply {
        Ok(Reply::Settings(view)) => return Ok(view.keep_original),
        Ok(_) => unexpected(),
        Err(error) => error,
    };
    Err(Failure::usage(
        LwError::new(
            ErrorCode::InvalidSelection,
            format!(
                "the keep-original setting couldn't be read ({}: {}), so Lockwell won't choose what happens to \
                 the original",
                problem.code, problem.message
            ),
        ),
        ORIGINAL_FLAG_ACTION,
    ))
}

/// The line printed before the password prompt: which policy applies.
fn original_policy_text(keep: bool, kind: ItemKind) -> String {
    if keep {
        format!(
            "The original will be kept next to the launcher. The {} isn't protected until you delete it.",
            noun(kind)
        )
    } else {
        "The original will be deleted after verification. Backups and snapshots may still hold unencrypted copies."
            .to_owned()
    }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

/// What `settings` prints.
fn settings_text(view: &ipc::SettingsView) -> String {
    let sync = match view.sync_folders {
        ipc::SyncFolderPolicy::ReadOnly => "read-only",
        ipc::SyncFolderPolicy::Ask => "ask at each unlock",
        ipc::SyncFolderPolicy::Allow => "allow editing, with a warning",
    };
    // An option that can't take effect shows as off.
    let lock_after_sleep = view.lock_on_session_lock && view.session_events_supported;
    let mut text = format!(
        "Keep the original after locking: {}\nLock items after the computer sleeps: {}\nItems in sync folders: \
         {sync}\n",
        on_off(view.keep_original),
        on_off(lock_after_sleep)
    );
    if cfg!(target_os = "macos") {
        text.push_str(&format!("Unlock with Touch ID (set in the Lockwell app): {}\n", on_off(view.touch_id_unlock)));
    }
    if view.keep_original {
        text.push_str(KEEP_ORIGINAL_DISCLAIMER);
        text.push('\n');
    }
    if !view.session_events_supported {
        text.push_str("This controller can't tell when the computer sleeps, so items aren't locked after sleep.\n");
    }
    if let Some(notice) = &view.settings_notice {
        text.push_str(notice);
        text.push('\n');
    }
    text
}

/// `protect` and `protect-file`: the original policy, preflight, confirmation, 2 password
/// lines, then the conversion. A kept original is never reported as full protection (plan
/// 6.2 step 8).
async fn protect(client: &Client, options: Options, source: PathBuf, request: ProtectRequest) -> Result<(), Failure> {
    let what = noun(request.kind);
    // A flag wins. Otherwise the setting decides, read before anything else happens.
    let keep_original = match request.keep_original {
        Some(keep) => keep,
        None => {
            let reply = call(client, ipc::Command::GetSettings {}).await;
            // The saved settings were lost: say why the original is kept.
            if let Ok(Reply::Settings(view)) = &reply
                && let Some(notice) = &view.settings_notice
            {
                eprintln!("{notice}");
            }
            keep_original_setting(reply)?
        }
    };
    show_preflight(client, source.clone(), request.kind).await?;
    if !request.acknowledge_quiescence && !options.yes {
        acknowledge_source(request.kind)?;
    }
    eprintln!("{}", original_policy_text(keep_original, request.kind));
    let password = options.passwords.read(&format!("New {what} password: "))?;
    let confirmation = options.passwords.read(&format!("Confirm {what} password: "))?;
    let args = ipc::ProtectArgs {
        path: source,
        password,
        confirmation,
        acknowledged_quiescence: true,
        display_stem: None,
        keep_original,
        reminder: request.reminder.clone(),
    };
    let command = match request.kind {
        ItemKind::Directory => ipc::Command::ProtectFolder(args),
        ItemKind::File => ipc::Command::ProtectFile(args),
    };
    let Reply::Protected(outcome) = call(client, command).await? else {
        return Err(unexpected().into());
    };
    println!("Encrypted package launcher: {}", outcome.launcher.display());
    if let ipc::OriginalView::Retained { path, changed } = outcome.original {
        println!("Encrypted copy created. The original still exists at {}", path.display());
        // It may be the only copy of the newest changes, so this comes instead of the usual text.
        if let Some(changed) = changed {
            println!("{changed}");
            return Ok(());
        }
        match request.kind {
            ItemKind::Directory => {
                println!("The folder isn't protected until that copy is deleted. It holds unencrypted files.")
            }
            ItemKind::File => println!("The file isn't protected until that copy is deleted. It's unencrypted."),
        }
    }
    Ok(())
}

fn noun(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Directory => "folder",
        ItemKind::File => "file",
    }
}

/// Shown when protect can't ask whether programs are done with the folder or file.
const CONFIRM_QUIET_ACTION: &str =
    "Close every program that might change it, then run the command again with --yes (or --acknowledge-quiescence).";

/// Before protect: no program may change the folder or file while it's copied and checked,
/// and backups keep what they copied. Without a terminal to ask in, a usage error (exit code 2).
fn acknowledge_source(kind: ItemKind) -> Result<(), Failure> {
    if !std::io::stdin().is_terminal() {
        return Err(Failure::usage(
            LwError::new(
                ErrorCode::InvalidSelection,
                format!("locking the {} needs a confirmation, and there's no terminal to ask in", noun(kind)),
            ),
            CONFIRM_QUIET_ACTION,
        ));
    }
    let what = noun(kind);
    eprintln!(
        "Close every program that might change this {what} while Lockwell locks it. Backups and snapshots may still \
         hold unencrypted copies of it."
    );
    eprint!("Continue? [y/N]: ");
    std::io::stderr()
        .flush()
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "showing confirmation", &error))?;
    let mut response = String::new();
    std::io::stdin()
        .read_line(&mut response)
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "reading confirmation", &error))?;
    if !response.trim().eq_ignore_ascii_case("y") {
        return Err(LwError::new(ErrorCode::Cancelled, format!("the {what} wasn't locked. Nothing changed")).into());
    }
    Ok(())
}

/// Point Explorer at the desktop app beside this executable, for folders and single files.
/// What an older build registered (the console verbs) is removed first.
#[cfg(windows)]
fn register_shell() -> LwResult<()> {
    let exe = std::env::current_exe().map_err(|error| {
        LwError::from_io(ErrorCode::InvalidSelection, "locating launcher for shell registration", &error)
    })?;
    let desktop = exe.with_file_name("lockwell-desktop.exe");
    if !desktop.is_file() {
        return Err(LwError::new(
            ErrorCode::DependencyMissing,
            "build or install lockwell-desktop.exe beside lockwell.exe before registering Explorer",
        ));
    }
    lockwell_platform::registry::register_for_current_user(&desktop)
}

/// Register the desktop app beside this executable for the current user's Linux desktop.
#[cfg(target_os = "linux")]
fn register_shell() -> LwResult<()> {
    let exe = lockwell_engine_api::program_path().map_err(|error| {
        LwError::from_io(ErrorCode::InvalidSelection, "locating launcher for shell registration", &error)
    })?;
    let desktop = exe.with_file_name("lockwell-desktop");
    if !desktop.is_file() {
        return Err(LwError::new(
            ErrorCode::DependencyMissing,
            "build or install lockwell-desktop beside lockwell before registering the file types",
        ));
    }
    print_notes(lockwell_platform::xdg::register_for_current_user(&desktop)?);
    println!(
        "Registered {} for this user. In Nautilus: right-click, Scripts, Lock with Lockwell. In Dolphin and Nemo: right-click.",
        desktop.display()
    );
    Ok(())
}

/// The Lockwell.app that holds this program, also when it was started through a link.
#[cfg(target_os = "macos")]
fn this_app_bundle() -> LwResult<PathBuf> {
    let exe = lockwell_engine_api::program_path()
        .map_err(|error| LwError::from_io(ErrorCode::InvalidSelection, "locating the launcher", &error))?;
    lockwell_platform::finder::app_bundle_of(&exe).ok_or_else(|| {
        LwError::new(
            ErrorCode::DependencyMissing,
            "run register-shell from the app bundle: Lockwell.app/Contents/MacOS/lockwell register-shell",
        )
    })
}

#[cfg(target_os = "linux")]
fn print_notes(notes: Vec<String>) {
    for note in notes {
        println!("Note: {note}.");
    }
}

async fn show_preflight(client: &Client, source: PathBuf, kind: ItemKind) -> LwResult<()> {
    let args = ipc::PathArgs { path: source };
    let command = match kind {
        ItemKind::Directory => ipc::Command::PreflightProtect(args),
        ItemKind::File => ipc::Command::PreflightProtectFile(args),
    };
    let Reply::Preflight(info) = call(client, command).await? else {
        return Err(unexpected());
    };
    match info.kind {
        ItemKind::Directory => println!(
            "{} contains {} ({})",
            info.source.display(),
            counted(info.files, "file", "files"),
            size_text(info.bytes)
        ),
        ItemKind::File => println!("{} is a file of {}", info.source.display(), size_text(info.bytes)),
    }
    println!(
        "Locking it needs about {} of free space there, a safety margin included ({} available)",
        size_text(info.required_bytes),
        size_text(info.available_bytes)
    );
    for warning in info.warnings {
        eprintln!("{warning}");
    }
    Ok(())
}

/// "1 file", "3 files".
fn counted(count: u64, one: &str, many: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {many}")
    }
}

/// A size for people, in the units the desktop app shows: "512 bytes", "1.5 KiB", "64 MiB".
fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return counted(bytes, "byte", "bytes");
    }
    let mut size = bytes as f64 / 1024.0;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    let text = format!("{size:.1}");
    format!("{} {}", text.strip_suffix(".0").unwrap_or(&text), UNITS[unit])
}

async fn call(client: &Client, request: ipc::Command) -> LwResult<Reply> {
    client
        .call(request, &mut |event| {
            if let Event::OperationStarted { operation_id, .. } = event {
                eprintln!("Operation {operation_id}");
            }
        })
        .await
}

fn unexpected() -> LwError {
    LwError::internal("the controller returned an unexpected reply")
}

/// Start the controller in the background: this executable with `controller`. The shared
/// helper keeps this process's standard handles out of it, so a script reading the CLI's
/// output doesn't wait for the controller to exit.
fn start_controller() -> LwResult<()> {
    lockwell_controller::client::start_controller_beside(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_documented_mapping() {
        for code in ErrorCode::ALL {
            let expected = match code {
                ErrorCode::RecoveryRequired
                | ErrorCode::PlaintextCleanupIncomplete
                | ErrorCode::WriteOutcomeUnknown => 3,
                _ => 1,
            };
            assert_eq!(exit_code(code), expected, "{code}");
        }
    }

    /// A lock that worked but lost changes exits with 4 and a warning that says how many
    /// files, never which: names from inside a vault never reach the CLI.
    #[test]
    fn lost_changes_after_a_lock_are_a_warning_with_exit_code_4() {
        let failure = Failure::lost_changes(lost_changes_text("Personal", 2));
        assert_eq!(failure.exit_code(), 4);
        let text = error_text(&failure);
        assert!(text.starts_with("Warning: Personal is locked, but the last changes to 2 files"), "{text}");
        assert!(!text.contains("Error"), "{text}");
        assert!(lost_changes_text("Personal", 1).contains("to 1 file didn't"));
        assert!(AUTOMATION_HELP.contains("4 locked, but the last changes"));
    }

    #[test]
    fn error_text_has_the_code_the_action_and_the_details() {
        let text = error_text(&LwError::new(ErrorCode::ItemBusy, "claim held").into());
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), format!("Error ITEM_BUSY: {}", ErrorCode::ItemBusy.user_action()));
        assert_eq!(lines.next().unwrap(), "Details: claim held");
        assert!(lines.next().is_none());
        // An error about 1 entry inside the item names it on a line of its own.
        let about = LwError::new(ErrorCode::PathUnsafe, "engine: a name isn't portable")
            .with_entry(lockwell_core::InnerPath::new("Minutes/Meeting 12:08.txt"));
        let text = error_text(&about.into());
        assert_eq!(text.lines().last().unwrap(), "Inside the item: Minutes/Meeting 12:08.txt");
        assert_eq!(text.lines().count(), 3);
        // A problem with the CLI's own input shows an action about that input.
        let failure = Failure::with_action(
            LwError::new(ErrorCode::InvalidSelection, "a password line starts with a byte order mark"),
            passwords::BOM_ACTION,
        );
        let text = error_text(&failure);
        assert_eq!(text.lines().next().unwrap(), format!("Error INVALID_SELECTION: {}", passwords::BOM_ACTION));
        assert_eq!(exit_code(failure.error.code), 1);
    }

    #[test]
    fn global_flags_parse_before_and_after_the_command() {
        for args in [
            &["lockwell", "--password-stdin", "--yes", "protect", "x"][..],
            &["lockwell", "protect", "x", "--yes", "--password-stdin"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(cli.password_stdin && cli.yes);
            assert!(matches!(cli.command, Command::Protect { .. }));
        }
        let cli = Cli::try_parse_from(["lockwell", "pending"]).unwrap();
        assert!(!cli.password_stdin && !cli.yes);
    }

    #[test]
    fn claim_times_are_shown_as_utc_dates() {
        assert_eq!(utc_text(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc_text(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc_text(1_764_882_191), "2025-12-04 21:03:11 UTC");
        assert_eq!(utc_text(4_107_542_399), "2100-02-28 23:59:59 UTC");
        // Any number from a damaged record still gives text, never a panic.
        assert!(utc_text(u64::MAX).ends_with(" UTC"));
    }

    #[test]
    fn lock_and_recover_claim_actions_follow_the_writing_rules() {
        for action in [NOT_UNLOCKED_ACTION, CONFIRM_CLAIM_ACTION, CONFIRM_PROTECT_CLAIM_ACTION] {
            assert!(!action.contains(';') && !action.contains('\u{2014}'), "{action}");
            assert_ne!(action, ErrorCode::InvalidSelection.user_action());
        }
        let cli = Cli::try_parse_from(["lockwell", "recover-claim", "x.lwfolder", "--yes"]).unwrap();
        assert!(cli.yes && matches!(cli.command, Command::RecoverClaim { .. }));
    }

    #[test]
    fn keep_and_delete_original_are_exclusive_and_a_flag_wins_over_the_setting() {
        for command in ["protect", "protect-file"] {
            assert!(Cli::try_parse_from(["lockwell", command, "x", "--keep-original", "--delete-original"]).is_err());
            let cli = Cli::try_parse_from(["lockwell", command, "x", "--keep-original"]).unwrap();
            assert!(matches!(
                cli.command,
                Command::Protect { keep_original: true, delete_original: false, .. }
                    | Command::ProtectFile { keep_original: true, delete_original: false, .. }
            ));
        }
        assert_eq!(original_flag(true, false), Some(true));
        assert_eq!(original_flag(false, true), Some(false));
        assert_eq!(original_flag(false, false), None, "neither flag: the setting decides");
    }

    #[test]
    fn a_setting_that_cant_be_read_stops_protect_with_exit_code_2() {
        let view = |keep_original| ipc::SettingsView { keep_original, ..Default::default() };
        assert!(keep_original_setting(Ok(Reply::Settings(view(true)))).unwrap());
        assert!(!keep_original_setting(Ok(Reply::Settings(view(false)))).unwrap());
        for reply in [Err(LwError::internal("catalogue preference read failed")), Ok(Reply::ShuttingDown {})] {
            let failure = keep_original_setting(reply).unwrap_err();
            assert_eq!(failure.exit_code(), 2);
            assert_eq!(failure.action, ORIGINAL_FLAG_ACTION);
            assert!(failure.error.message.contains("keep-original setting couldn't be read"), "{failure:?}");
        }
    }

    #[test]
    fn the_policy_line_and_the_settings_follow_the_writing_rules() {
        assert_eq!(
            original_policy_text(true, ItemKind::Directory),
            "The original will be kept next to the launcher. The folder isn't protected until you delete it."
        );
        assert!(original_policy_text(true, ItemKind::File).contains("The file isn't protected"));
        assert!(
            original_policy_text(false, ItemKind::File).starts_with("The original will be deleted after verification.")
        );
        let on = settings_text(&ipc::SettingsView { keep_original: true, ..Default::default() });
        assert!(on.starts_with("Keep the original after locking: on\n"), "{on}");
        assert!(on.contains(KEEP_ORIGINAL_DISCLAIMER));
        let off = settings_text(&ipc::SettingsView::default());
        assert!(off.starts_with("Keep the original after locking: off\n") && !off.contains(KEEP_ORIGINAL_DISCLAIMER));
        for text in [on.as_str(), off.as_str(), ORIGINAL_FLAG_ACTION, AUTOMATION_HELP] {
            assert!(!text.contains(';') && !text.contains('\u{2014}'), "{text}");
            assert!(!text.contains("does not") && !text.contains("is not"), "{text}");
        }
        let cli = Cli::try_parse_from(["lockwell", "settings", "--keep-original", "on"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Settings { keep_original: Some(Switch::On), lock_after_sleep: None, sync_folders: None }
        ));
        let cli = Cli::try_parse_from(["lockwell", "settings", "--sync-folders", "ask"]).unwrap();
        assert!(matches!(cli.command, Command::Settings { sync_folders: Some(SyncFolders::Ask), .. }));
        for bad in [
            &["settings", "--keep-original", "yes"][..],
            // There's no idle timer to set.
            &["settings", "--idle-timeout", "600"],
            &["settings", "--sync-folders", "sometimes"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("lockwell").chain(bad.iter().copied())).is_err(), "{bad:?}");
        }
    }

    /// An option that can't take effect shows as off, and lost settings say why the original
    /// is kept.
    #[test]
    fn settings_show_what_takes_effect_and_why_settings_were_lost() {
        let supported = ipc::SettingsView { session_events_supported: true, ..Default::default() };
        assert!(settings_text(&supported).contains("Lock items after the computer sleeps: on\n"));
        let unsupported = settings_text(&ipc::SettingsView::default());
        assert!(unsupported.contains("Lock items after the computer sleeps: off\n"), "{unsupported}");
        assert!(unsupported.contains("can't tell when the computer sleeps"), "{unsupported}");
        let lost = ipc::SettingsView {
            keep_original: true,
            settings_notice: Some("Lockwell's settings were lost.".into()),
            session_events_supported: true,
            ..Default::default()
        };
        assert!(settings_text(&lost).ends_with("Lockwell's settings were lost.\n"), "{}", settings_text(&lost));
    }

    /// Audit 2026-12-08: `shutdown` reports what the locks lost and what ended without a clean
    /// lock.
    #[test]
    fn shutdown_reports_lost_changes_and_ended_sessions() {
        let view = ipc::LockAllView {
            failed_writes: vec![ipc::FailedWrites {
                session_id: SessionId::new_random(),
                display_name: "Personal".into(),
                failed_writes: 2,
            }],
            ended: vec![ipc::EndedSession::new(
                SessionId::new_random(),
                "Work",
                &LwError::new(ErrorCode::RecoveryRequired, "check its files, then run lockwell recover-claim"),
            )],
            ..Default::default()
        };
        let (lost, ended) = shutdown_report(&view);
        assert_eq!(lost, [lost_changes_text("Personal", 2)]);
        assert_eq!(ended, ["Work: check its files, then run lockwell recover-claim"]);
        assert_eq!(shutdown_report(&ipc::LockAllView::default()), (vec![], vec![]));
        // Audit 2026-12-09 finding 4: an item another device had taken over is a warning too.
        let taken = ipc::LockAllView {
            claim_taken_over: vec![ipc::ClaimTakenOver {
                session_id: SessionId::new_random(),
                display_name: "Shared".into(),
            }],
            ..view
        };
        assert_eq!(shutdown_report(&taken).0, [taken_over_text("Shared"), lost_changes_text("Personal", 2)]);
    }

    /// Audit 2026-12-09 finding 4: a lock that found the item taken over by another device warns
    /// and exits with 4, as one that lost changes does.
    #[test]
    fn a_lock_after_a_takeover_warns_with_exit_code_4() {
        assert!(lock_warnings("Shared", 0, false).is_empty());
        let warnings = lock_warnings("Shared", 1, true);
        assert_eq!(warnings, [taken_over_text("Shared"), lost_changes_text("Shared", 1)]);
        let failure = Failure::lost_changes(warnings.join(" "));
        assert_eq!(failure.exit_code(), 4);
        let text = error_text(&failure);
        assert!(text.starts_with("Warning: Shared is locked, but another device had taken it over"), "{text}");
        assert!(!text.contains("recover-claim"), "the claim is the other device's: {text}");
        assert!(AUTOMATION_HELP.contains("another device had\ntaken an item over"), "{AUTOMATION_HELP}");
    }

    /// Audit 2026-12-09: `shutdown` that leaves items unlocked names them, says what to do and
    /// exits with 3, and one that worked says so.
    #[test]
    fn shutdown_says_what_stays_unlocked_and_what_stopped() {
        let busy = LwError::new(ErrorCode::OpenHandles, "close open files and lock it again");
        let failure = still_unlocked_failure(&[ipc::StillUnlocked::new(SessionId::new_random(), "Personal", &busy)]);
        assert_eq!(failure.exit_code(), 3);
        let text = error_text(&failure);
        assert!(text.starts_with(&format!("Error ITEM_BUSY: {STILL_UNLOCKED_ACTION}")), "{text}");
        assert!(text.contains("Personal (OPEN_HANDLES: close open files"), "{text}");
        assert_eq!(shutdown_text(0), "Lockwell's controller stopped.");
        assert_eq!(shutdown_text(2), "Locked 2 items. Lockwell's controller stopped.");
    }

    /// Audit 2026-12-09: `sessions` says which item needs attention, why and what to do, never
    /// a bare code.
    #[test]
    fn a_session_that_needs_attention_says_why() {
        let mut session = ipc::SessionView {
            session_id: SessionId::new_random(),
            package_id: lockwell_core::PackageId::new_random(),
            kind: ItemKind::Directory,
            launcher: PathBuf::from("/synthetic/Personal.lwfolder"),
            display_name: "Personal".into(),
            mount_point: PathBuf::from("/synthetic/mount"),
            primary_file: None,
            notice: None,
            read_only: false,
            unlocked_at_unix: 1,
            locking: false,
            needs_attention: None,
            needs_attention_message: None,
        };
        assert_eq!(attention_text(&session), None);
        session.needs_attention = Some(ErrorCode::RecoveryRequired);
        let older = attention_text(&session).unwrap();
        assert!(older.starts_with("  Personal needs attention (RECOVERY_REQUIRED): "), "{older}");
        assert!(older.contains(ErrorCode::RecoveryRequired.user_action()), "{older}");
        session.needs_attention_message = Some("Another device took it over.".into());
        assert_eq!(
            attention_text(&session).unwrap(),
            "  Personal needs attention (RECOVERY_REQUIRED): Another device took it over."
        );
    }

    /// Audit 2026-12-09: preflight shows sizes people read, as the desktop app does.
    #[test]
    fn sizes_are_shown_in_units() {
        assert_eq!(size_text(0), "0 bytes");
        assert_eq!(size_text(1), "1 byte");
        assert_eq!(size_text(1023), "1023 bytes");
        assert_eq!(size_text(1024), "1 KiB");
        assert_eq!(size_text(1536), "1.5 KiB");
        assert_eq!(size_text(64 * 1024 * 1024), "64 MiB");
        assert_eq!(size_text(67_161_144), "64 MiB", "the audit's refusal");
        assert_eq!(size_text(1_572_864), "1.5 MiB");
        assert_eq!(size_text(5 * 1024 * 1024 * 1024), "5 GiB");
        assert!(size_text(u64::MAX).ends_with(" PiB"));
        assert_eq!(counted(1, "file", "files"), "1 file");
        assert_eq!(counted(3, "file", "files"), "3 files");
    }

    /// Audit 2026-12-09: a mistake in how a command was called is a usage error (exit code 2)
    /// with its own action, never the action about picking a folder.
    #[test]
    fn usage_mistakes_get_their_own_action_and_exit_code_2() {
        let failure = operation_id_argument("not-an-operation-id").unwrap_err();
        assert_eq!((failure.exit_code(), failure.action), (2, OPERATION_ID_ACTION));
        assert!(operation_id_argument(&OperationId::new_random().to_string()).is_ok());
        let parsed =
            |args: &[&str]| Cli::try_parse_from(std::iter::once("lockwell").chain(args.iter().copied())).unwrap();
        let restore = check_arguments(&parsed(&["restore", "x.lwfolder"]).command).unwrap_err();
        assert_eq!((restore.exit_code(), restore.action), (2, ACKNOWLEDGE_PLAINTEXT_ACTION));
        check_arguments(&parsed(&["restore", "x.lwfolder", "--acknowledge-plaintext"]).command).unwrap();
        for command in ["recover", "recover-password-change"] {
            assert_eq!(check_arguments(&parsed(&[command, "123"]).command).unwrap_err().exit_code(), 2);
        }
        for action in [OPERATION_ID_ACTION, ACKNOWLEDGE_PLAINTEXT_ACTION, CONFIRM_QUIET_ACTION, STILL_UNLOCKED_ACTION] {
            assert!(!action.contains(';') && !action.contains('\u{2014}'), "{action}");
            assert_ne!(action, ErrorCode::InvalidSelection.user_action());
        }
    }

    /// Audit 2026-12-09: the setting that locks items after sleep has 1 name, and the old flag
    /// still works.
    #[test]
    fn the_lock_after_sleep_setting_keeps_its_old_flag() {
        for flag in ["--lock-after-sleep", "--lock-on-session-lock"] {
            let cli = Cli::try_parse_from(["lockwell", "settings", flag, "off"]).unwrap();
            assert!(matches!(cli.command, Command::Settings { lock_after_sleep: Some(Switch::Off), .. }), "{flag}");
        }
    }

    #[test]
    fn protect_file_and_no_launch_parse() {
        let cli = Cli::try_parse_from(["lockwell", "protect-file", "x.pdf", "--delete-original", "--yes"]).unwrap();
        assert!(cli.yes);
        assert!(matches!(
            cli.command,
            Command::ProtectFile { delete_original: true, acknowledge_quiescence: false, .. }
        ));
        let cli = Cli::try_parse_from(["lockwell", "open", "x.lwfile", "--no-launch"]).unwrap();
        assert!(matches!(cli.command, Command::Open { no_launch: true, read_only: false, .. }));
        let cli = Cli::try_parse_from(["lockwell", "open", "x.lwfolder"]).unwrap();
        assert!(matches!(cli.command, Command::Open { no_launch: false, .. }));
    }

    /// Launcher paths are made absolute and given their long names (Windows), and a path
    /// that can't be expanded is kept as it was given.
    #[test]
    fn launcher_paths_are_absolute_and_long() {
        let relative = launcher_path(PathBuf::from("Finance.lwfolder")).unwrap();
        assert!(relative.is_absolute());
        assert_eq!(relative, std::env::current_dir().unwrap().join("Finance.lwfolder"));
        let missing = std::env::temp_dir().join("lockwell-no-such-folder").join("NOPE~1.LWF");
        assert_eq!(launcher_path(missing.clone()).unwrap(), missing);
    }

    #[test]
    fn passwords_are_never_options() {
        // There is no flag or argument that could carry a password.
        for args in [&["lockwell", "open", "x", "--password", "pw"][..], &["lockwell", "--password=pw", "pending"]] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }
}
