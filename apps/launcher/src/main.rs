//! Command-line entry point for the local conversion workflows.
//!
//! Exit codes: 0 success, 1 error, 2 usage error, 3 when the error needs recovery
//! (`RECOVERY_REQUIRED`, `PLAINTEXT_CLEANUP_INCOMPLETE` or `WRITE_OUTCOME_UNKNOWN`), 4 when
//! `lock` locked the item but the last changes to some files didn't reach storage. An
//! error prints `Error CODE: <action>` and then `Details: <message>` on stderr, and exit code 4
//! prints `Warning: <message>`. The action
//! is the code's user action, or for a problem with the CLI's own input (a refused password
//! line, no console to ask for a password in) an action about that input.

#[cfg(debug_assertions)]
mod debug_crash;
mod passwords;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use lockwell_controller::LocalBackend;
use lockwell_controller::catalogue::{Catalogue, IDLE_TIMEOUT_OFF, MAX_IDLE_TIMEOUT_SECS, MIN_IDLE_TIMEOUT_SECS};
use lockwell_controller::client::Client;
use lockwell_controller::protocol::{self as ipc, Event, Reply};
use lockwell_controller::server::serve;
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
  --yes answers the confirmations: for protect and protect-file, that programs writing to
  the folder or file are closed. For recover-claim, that no other device has the item open,
  or with a folder, that no device is protecting anything in it.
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
PLAINTEXT_CLEANUP_INCOMPLETE or WRITE_OUTCOME_UNKNOWN), 4 locked, but the last changes to
some files didn't reach storage.";

#[derive(Parser)]
#[command(version, about = "Lockwell development CLI for disposable folders and files", after_help = AUTOMATION_HELP)]
struct Cli {
    /// Read passwords from standard input, 1 per line, instead of the terminal. Meant for
    /// automation and tests. Passwords are never taken from arguments or environment
    /// variables.
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Answer yes to the confirmations. For protect and protect-file: programs writing to the
    /// folder or file are closed and backups may still hold plaintext (the same as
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
        /// Confirm that source writers are closed and backups may still contain plaintext.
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
        /// Confirm that programs writing to the file are closed and backups may still contain
        /// plaintext.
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
    /// Gracefully close the decrypted view for a session.
    Lock { session_or_launcher: String },
    /// List the controller's active sessions, then the notices of locks nobody asked for
    /// (inactivity, a lost claim, a shutdown) that the desktop app hasn't shown.
    Sessions,
    /// Ask the controller to lock its sessions and exit.
    Shutdown,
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
    /// Restore verified plaintext at a new same-parent location. A protected file's other
    /// files from its unlocked folder go to a new "<name>.lockwell-extra-files" folder next
    /// to it.
    Restore {
        path: PathBuf,
        #[arg(long)]
        destination_name: Option<String>,
        #[arg(long)]
        acknowledge_plaintext: bool,
        #[arg(long, requires = "acknowledge_plaintext")]
        delete_package: bool,
    },
    /// List interrupted operations from the local journal, and journal records that can't be
    /// read.
    Pending,
    /// Resume or roll back an interrupted conversion based on the evidence on disk.
    Recover {
        operation_id: String,
        /// Prompt for the vault password to verify a retired or promoted package.
        #[arg(long)]
        with_password: bool,
        /// Explicitly continue deletion after an interrupted restore.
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
        /// Lock an unlocked item after this many seconds without use, from 60 to 86400, or 0
        /// to turn the automatic lock off. Use counts files on the item's drive being opened
        /// or closed, and opening the item through Lockwell.
        #[arg(long, value_name = "SECS", value_parser = parse_idle_timeout)]
        idle_timeout: Option<u64>,
        /// Lock every unlocked item when the computer's session locks.
        #[arg(long, value_name = "on|off")]
        lock_on_session_lock: Option<Switch>,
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
    /// "Lock file..." Explorer entries on Windows, the app menu entry and the Nautilus "Lock
    /// with Lockwell" script on Linux, and the app bundle and its Finder entries on macOS.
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

#[tokio::main]
async fn main() -> ExitCode {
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
    match run(cli.command, options).await {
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
    /// A problem with how the command was called that only shows after clap accepted it.
    /// It exits with 2, like the usage errors clap reports.
    pub(crate) usage: bool,
    /// The command did what it was asked, but changes were lost on the way. Only the message
    /// is shown, as a warning, and it exits with [`LOST_CHANGES_EXIT_CODE`].
    pub(crate) lost_changes: bool,
}

/// `lock` locked the item, but the last changes to some files didn't reach storage.
const LOST_CHANGES_EXIT_CODE: u8 = 4;

impl Failure {
    pub(crate) fn with_action(error: LwError, action: &'static str) -> Self {
        Self { error, action, usage: false, lost_changes: false }
    }

    pub(crate) fn usage(error: LwError, action: &'static str) -> Self {
        Self { error, action, usage: true, lost_changes: false }
    }

    /// A command that worked, with a warning that changes were lost.
    fn lost_changes(message: String) -> Self {
        Self {
            error: LwError::new(ErrorCode::WriteOutcomeUnknown, message),
            action: "",
            usage: false,
            lost_changes: true,
        }
    }

    /// The process exit code for this failure.
    fn exit_code(&self) -> u8 {
        if self.usage {
            2
        } else if self.lost_changes {
            LOST_CHANGES_EXIT_CODE
        } else {
            exit_code(self.error.code)
        }
    }
}

impl From<LwError> for Failure {
    fn from(error: LwError) -> Self {
        Self { action: error.code.user_action(), error, usage: false, lost_changes: false }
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
    if failure.lost_changes {
        return format!("Warning: {}", failure.error.message);
    }
    format!("Error {}: {}\nDetails: {}", failure.error.code, failure.action, failure.error.message)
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

/// Warn that the idle item with `launcher` is about to lock: the desktop app beside this
/// program shows a small dialog with Keep unlocked and Lock now. A running desktop app gets
/// the request from the new process and shows it itself. Without the desktop app (a CLI-only
/// setup) nothing is shown, and the item still locks only after the warning time.
fn show_auto_lock_warning(launcher: &std::path::Path) {
    start_desktop("auto-lock", launcher);
}

/// Tell the user what a lock nobody asked for did to the item with `launcher` (lost changes,
/// or a session that ended without a clean lock): the desktop app beside this program shows
/// the item's lock notice. Without the desktop app, `lockwell sessions` shows it next time.
fn show_lock_warning(launcher: &std::path::Path) {
    start_desktop("lock-warning", launcher);
}

/// Start the desktop app beside this program with `verb` and `launcher`, if it's there.
fn start_desktop(verb: &str, launcher: &std::path::Path) {
    let Ok(this) = std::env::current_exe() else { return };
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
    if let Err(error) = command.spawn() {
        tracing::info!(error = ?error.kind(), verb, "the desktop app couldn't be started to show a notice");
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

async fn run(command: Command, options: Options) -> Result<(), Failure> {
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
        let catalogue = Arc::new(Catalogue::open(&dirs.catalogue_path));
        let backend = LocalBackend::new(ctx, catalogue.clone())
            .with_auto_lock_notice(Arc::new(show_auto_lock_warning))
            .with_lock_warning(Arc::new(show_lock_warning));
        return Ok(serve(&endpoint, Arc::new(backend), catalogue).await?);
    }
    if matches!(command, Command::Doctor | Command::RecoverPasswordChange { .. }) {
        return run_local(&dirs, command, options);
    }
    if matches!(command, Command::Shutdown) {
        // Nothing to stop: don't start a controller only to stop it again.
        if let Err(ConnectError::NotListening) = connect(&endpoint).await {
            println!("The Lockwell controller isn't running.");
            return Ok(());
        }
    }
    let client = if matches!(command, Command::Shutdown) {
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
        Command::Settings { keep_original, idle_timeout, lock_on_session_lock, sync_folders } => {
            let update = ipc::SettingsUpdate {
                idle_timeout_secs: idle_timeout,
                lock_on_session_lock: lock_on_session_lock.map(Switch::on),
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
                let password = passwords.read("Vault password: ")?;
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
                Ok(Reply::Locked { failed_writes: 0, .. }) => println!("Locked {name}"),
                Ok(Reply::Locked { failed_writes, .. }) => {
                    println!("Locked {name}");
                    return Err(Failure::lost_changes(lost_changes_text(&name, failed_writes)));
                }
                Ok(_) => return Err(unexpected().into()),
                // The session ended in the meantime, an idle lock for example.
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
                if let Some(code) = session.needs_attention {
                    eprintln!("{code}");
                }
            }
            if truncated {
                eprintln!("More items are unlocked than fit in this list.");
            }
            show_lock_notices(client).await?;
        }
        Command::Shutdown => {
            if !matches!(call(client, Request::Shutdown {}).await?, Reply::ShuttingDown {}) {
                return Err(unexpected().into());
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
            let password = passwords.read("Vault password: ")?;
            let args = ipc::SetReminderArgs { path, password, reminder: set };
            let Reply::ReminderSet { reminder } = call(client, Request::SetReminder(args)).await? else {
                return Err(unexpected().into());
            };
            match reminder {
                Some(reminder) => println!("Password reminder saved: {reminder}"),
                None => println!("Password reminder removed."),
            }
        }
        Command::Restore { path, destination_name, acknowledge_plaintext, delete_package } => {
            if !acknowledge_plaintext {
                return Err(LwError::new(
                    ErrorCode::InvalidSelection,
                    "confirm the restore will create plaintext with --acknowledge-plaintext",
                )
                .into());
            }
            let path = launcher_path(path)?;
            let password = passwords.read("Vault password: ")?;
            let Reply::ProtectionRemoved(view) = call(
                client,
                Request::RemoveProtection(ipc::RemoveProtectionArgs {
                    path,
                    password,
                    destination_name,
                    delete_package,
                    acknowledged_plaintext: true,
                }),
            )
            .await?
            else {
                return Err(unexpected().into());
            };
            println!("Plaintext restored at {}", view.restored.display());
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
                println!("{}  {}{password}", operation.operation_id, operation.description);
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
            let id = OperationId::parse(&operation_id)
                .map_err(|error| LwError::new(ErrorCode::InvalidSelection, error.to_string()))?;
            let password = with_password.then(|| passwords.read("Vault password: ")).transpose()?;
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
            if view.claim == (ipc::ObservedClaim::Free {}) && view.damaged_marker.is_none() {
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
                Request::ClearStaleClaim(ipc::ClearStaleClaimArgs { path, observed: view.claim, confirmed: true }),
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
        Request::ClearConversionClaim(ipc::ClearStaleClaimArgs { path: folder, observed: view.claim, confirmed: true }),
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
        let args = ipc::DismissLockNoticeArgs { package_id: notice.package_id };
        if !matches!(call(client, ipc::Command::DismissLockNotice(args)).await?, Reply::LockNoticeDismissed {}) {
            return Err(unexpected().into());
        }
    }
    if truncated {
        eprintln!("There are more notices. Run lockwell sessions again to see them.");
    }
    Ok(())
}

/// Why `lock` has nothing to lock for `item`, with a hint when its claim is still held.
fn item_not_unlocked(item: &ipc::ItemView) -> String {
    let mut message = format!("{} isn't unlocked on this computer", item.display_name);
    if item.claim.state != ipc::ClaimState::Free {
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
/// console window to answer in, it refuses at once with `action`: `--yes` is the way to
/// confirm then.
fn confirm_claim_clear(warning: &str, action: &'static str) -> Result<(), Failure> {
    if !std::io::stdin().is_terminal() || !passwords::console_reachable() {
        return Err(Failure::with_action(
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
                println!("No supported mount provider detected");
            } else {
                println!("Mount providers: {}", info.capabilities.mount_providers.join(", "));
            }
        }
        Command::RecoverPasswordChange { operation_id } => {
            let id = OperationId::parse(&operation_id)
                .map_err(|error| LwError::new(ErrorCode::InvalidSelection, error.to_string()))?;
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
        "The original will be deleted after verification. Backups and snapshots may still contain plaintext.".to_owned()
    }
}

/// `--idle-timeout`: 0 (off) or 60 to 86400.
fn parse_idle_timeout(text: &str) -> Result<u64, String> {
    let secs: u64 = text.parse().map_err(|_| format!("'{text}' isn't a whole number of seconds"))?;
    if secs == IDLE_TIMEOUT_OFF || (MIN_IDLE_TIMEOUT_SECS..=MAX_IDLE_TIMEOUT_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err(format!("use 0 (off) or {MIN_IDLE_TIMEOUT_SECS} to {MAX_IDLE_TIMEOUT_SECS} seconds"))
    }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

/// What `settings` prints.
fn settings_text(view: &ipc::SettingsView) -> String {
    let idle = match view.idle_timeout_secs {
        IDLE_TIMEOUT_OFF => "off".to_string(),
        secs => format!("{secs} seconds"),
    };
    let sync = match view.sync_folders {
        ipc::SyncFolderPolicy::ReadOnly => "read-only",
        ipc::SyncFolderPolicy::Ask => "ask at each unlock",
        ipc::SyncFolderPolicy::Allow => "allow editing, with a warning",
    };
    let mut text = format!(
        "Keep the original after locking: {}\nIdle timeout: {idle}\nLock on session lock: {}\nItems in sync folders: \
         {sync}\n",
        on_off(view.keep_original),
        on_off(view.lock_on_session_lock)
    );
    if cfg!(target_os = "macos") {
        text.push_str(&format!("Unlock with Touch ID (set in the Lockwell app): {}\n", on_off(view.touch_id_unlock)));
    }
    if view.keep_original {
        text.push_str(KEEP_ORIGINAL_DISCLAIMER);
        text.push('\n');
    }
    if !view.session_events_supported {
        text.push_str(
            "This build can't detect when the computer is locked, so lock on session lock has no effect yet.\n",
        );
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
        None => keep_original_setting(call(client, ipc::Command::GetSettings {}).await)?,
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
    if let ipc::OriginalView::Retained { path } = outcome.original {
        println!("Encrypted copy created. The original still exists at {}", path.display());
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

fn acknowledge_source(kind: ItemKind) -> LwResult<()> {
    if !std::io::stdin().is_terminal() {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "close source writers and confirm with --acknowledge-quiescence or --yes",
        ));
    }
    eprint!("Confirm all source writers are closed and backups may contain plaintext [y/N]: ");
    std::io::stderr()
        .flush()
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "showing confirmation", &error))?;
    let mut response = String::new();
    std::io::stdin()
        .read_line(&mut response)
        .map_err(|error| LwError::from_io(ErrorCode::Cancelled, "reading confirmation", &error))?;
    if !response.trim().eq_ignore_ascii_case("y") {
        return Err(LwError::new(ErrorCode::Cancelled, format!("{} conversion was cancelled", noun(kind))));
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
    let exe = std::env::current_exe().map_err(|error| {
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
    println!("Registered {} for this user. In Nautilus: right-click, Scripts, Lock with Lockwell.", desktop.display());
    Ok(())
}

/// The Lockwell.app that holds this program.
#[cfg(target_os = "macos")]
fn this_app_bundle() -> LwResult<PathBuf> {
    let exe = std::env::current_exe()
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
        ItemKind::Directory => {
            println!("{} contains {} files and {} bytes", info.source.display(), info.files, info.bytes)
        }
        ItemKind::File => println!("{} is a file of {} bytes", info.source.display(), info.bytes),
    }
    println!("Conversion needs about {} bytes of free space ({} available)", info.required_bytes, info.available_bytes);
    for warning in info.warnings {
        eprintln!("{warning}");
    }
    Ok(())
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
        let cli =
            Cli::try_parse_from(["lockwell", "settings", "--keep-original", "on", "--idle-timeout", "600"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Settings {
                keep_original: Some(Switch::On),
                idle_timeout: Some(600),
                lock_on_session_lock: None,
                sync_folders: None
            }
        ));
        let cli =
            Cli::try_parse_from(["lockwell", "settings", "--sync-folders", "ask", "--idle-timeout", "0"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Settings { sync_folders: Some(SyncFolders::Ask), idle_timeout: Some(0), .. }
        ));
        for bad in [
            &["settings", "--keep-original", "yes"][..],
            &["settings", "--idle-timeout", "59"],
            &["settings", "--sync-folders", "sometimes"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("lockwell").chain(bad.iter().copied())).is_err(), "{bad:?}");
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
