use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use lockwell_controller::client::{Client, start_controller_beside};
use lockwell_controller::protocol::{Command, ErrorReply, Event, OpenArgs, Reply, decode_command};
use lockwell_controller::transport::Endpoint;
use lockwell_core::{ErrorCode, ItemKind, LwError, LwResult};
use lockwell_engine_api::{VaultEngine, WorkerConfig, WorkerEngine};
use lockwell_platform::AppDirs;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeBody, JavaScriptChannelId};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

/// Header of a `controller` request that names the channel for its progress events. The
/// request itself is the command as raw JSON bytes (see `request` in `src/main.ts`).
const EVENTS_HEADER: &str = "Lockwell-Events";

/// The longest wait before the next password for 1 launcher is checked.
const MAX_PASSWORD_DELAY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", content = "path", rename_all = "camelCase")]
enum Route {
    Manage,
    Recovery,
    Protect(PathBuf),
    ProtectFile(PathBuf),
    Open(PathBuf),
    Lock(PathBuf),
    /// The warning before an automatic lock, started by the controller.
    AutoLock(PathBuf),
    /// Set, change or remove an item's password reminder.
    Reminder(PathBuf),
    ChangePassword(PathBuf),
    Restore(PathBuf),
    Invalid,
}

impl Route {
    fn from_args(args: &[String], cwd: &Path) -> Self {
        match args {
            [] => Self::Manage,
            [path] => Self::from_path("open", cwd.join(path)),
            [verb, path] => Self::from_path(verb, cwd.join(path)),
            _ => Self::Invalid,
        }
    }

    /// The verbs Explorer sends: `protect-folder` and `protect-file` take the item to protect,
    /// the others a `.lwfolder` or `.lwfile` launcher. The controller checks the item itself.
    fn from_path(verb: &str, path: PathBuf) -> Self {
        if !path.is_absolute() {
            return Self::Invalid;
        }
        match verb {
            "protect-folder" => return Self::Protect(path),
            "protect-file" => return Self::ProtectFile(path),
            _ => {}
        }
        if path.extension().and_then(|ext| ext.to_str()).and_then(ItemKind::from_extension).is_none() {
            return Self::Invalid;
        }
        match verb {
            "open" => Self::Open(path),
            "lock" => Self::Lock(path),
            "auto-lock" => Self::AutoLock(path),
            "reminder" => Self::Reminder(path),
            "change-password" => Self::ChangePassword(path),
            "restore" => Self::Restore(path),
            _ => Self::Invalid,
        }
    }

    /// Which window shows this request: 1 per action and item. A repeated launch of the
    /// same action reuses its window. Another action on the same item gets its own, so a
    /// Lock request is never swallowed by an open Change password dialog.
    fn key(&self) -> String {
        let (action, path) = match self {
            Self::Manage => return "main".into(),
            Self::Recovery => return "recovery".into(),
            Self::Invalid => return "invalid".into(),
            Self::Protect(path) => ("protect", path),
            Self::ProtectFile(path) => ("protect-file", path),
            Self::Open(path) => ("open", path),
            Self::Lock(path) => ("lock", path),
            Self::AutoLock(path) => ("auto-lock", path),
            Self::Reminder(path) => ("reminder", path),
            Self::ChangePassword(path) => ("change-password", path),
            Self::Restore(path) => ("restore", path),
        };
        format!("{action}:{}", item_key(path))
    }
}

/// The same text for every spelling of 1 path: without a `\\?\` prefix, absolute, with
/// backslashes and in lowercase, so 1 item never gets 2 prompts for the same action.
fn item_key(path: &Path) -> String {
    fn without_verbatim(text: &str) -> String {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else {
            text.strip_prefix(r"\\?\").unwrap_or(text).to_owned()
        }
    }
    let text = without_verbatim(&path.to_string_lossy()).replace('/', "\\");
    let absolute = std::path::absolute(&text).map_or(text, |path| without_verbatim(&path.to_string_lossy()));
    absolute.to_lowercase()
}

/// Where a request is shown.
#[derive(Debug, PartialEq, Eq)]
enum Placement {
    /// A window already shows the same action for the same item. It's focused.
    Existing(String),
    /// A new window with this label.
    New(String),
}

/// The windows of this process and what each shows.
#[derive(Default)]
struct Windows {
    by_label: HashMap<String, Route>,
    opening: HashSet<String>,
    sequence: u64,
    busy: HashSet<String>,
}

impl Windows {
    /// Forget windows that are gone (`alive` says which still exist), then find the window
    /// for `route` or reserve a label for a new one.
    fn place(&mut self, route: &Route, alive: impl Fn(&str) -> bool) -> Placement {
        let Self { by_label, opening, .. } = self;
        by_label.retain(|label, _| opening.contains(label) || alive(label));
        if let Some(label) = self.window_for(route) {
            return Placement::Existing(label);
        }
        self.sequence += 1;
        let label = if *route == Route::Manage {
            "main".into()
        } else {
            format!("prompt-{}", self.sequence)
        };
        self.by_label.insert(label.clone(), route.clone());
        self.opening.insert(label.clone());
        Placement::New(label)
    }

    /// The window that shows the same action for the same item.
    fn window_for(&self, route: &Route) -> Option<String> {
        let key = route.key();
        self.by_label.iter().find(|(_, shown)| shown.key() == key).map(|(label, _)| label.clone())
    }

    /// The window finished opening, or failed to.
    fn opened(&mut self, label: &str, ok: bool) {
        self.opening.remove(label);
        if !ok {
            self.by_label.remove(label);
        }
    }

    /// Mark the window as running an operation. False if it already runs one.
    fn start_busy(&mut self, label: &str) -> bool {
        self.busy.insert(label.to_owned())
    }

    fn end_busy(&mut self, label: &str) {
        self.busy.remove(label);
    }

    /// A window can't close while it runs an operation: nobody would see how it ended.
    fn may_close(&self, label: &str) -> bool {
        !self.busy.contains(label)
    }
}

/// Wrong-password counts per launcher, for the retry delay of plan section 4.2. They live
/// in this process, so they reset when the last Lockwell window closes, and they don't
/// slow down someone who guesses offline against a copy of the encrypted files.
#[derive(Default)]
struct PasswordDelays {
    failures: HashMap<String, (u32, Instant)>,
}

/// The delay after `failures` wrong passwords in a row: none, then 1, 2, 4, 8 and 16
/// seconds, then [`MAX_PASSWORD_DELAY`].
fn password_delay(failures: u32) -> Duration {
    match failures {
        0 => Duration::ZERO,
        n => Duration::from_secs(1u64 << (n - 1).min(16)).min(MAX_PASSWORD_DELAY),
    }
}

impl PasswordDelays {
    /// How long the next password for `launcher` waits before it's sent on.
    fn wait_before(&self, launcher: &str, now: Instant) -> Duration {
        self.failures.get(launcher).map_or(Duration::ZERO, |(count, last)| {
            password_delay(*count).saturating_sub(now.saturating_duration_since(*last))
        })
    }

    /// Count a wrong password, forget the count after a success, ignore other errors.
    fn record(&mut self, launcher: &str, result: &Result<Reply, ErrorReply>, now: Instant) {
        match result {
            Ok(_) => {
                self.failures.remove(launcher);
            }
            Err(error) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => {
                let entry = self.failures.entry(launcher.to_owned()).or_insert((0, now));
                *entry = (entry.0.saturating_add(1), now);
            }
            Err(_) => {}
        }
    }
}

/// The launcher a command checks a password for, as a [`PasswordDelays`] key.
fn password_target(command: &Command) -> Option<String> {
    match command {
        Command::OpenProtectedItem(OpenArgs { path, password: Some(_), .. }) => Some(item_key(path)),
        Command::ChangePassword(args) => Some(item_key(&args.path)),
        Command::RemoveProtection(args) => Some(item_key(&args.path)),
        Command::SetReminder(args) => Some(item_key(&args.path)),
        _ => None,
    }
}

/// Commands that change something or send a password. The window that sent one can't
/// close or send another until it's answered.
fn needs_busy_guard(command: &Command) -> bool {
    matches!(
        command,
        Command::ProtectFolder(_)
            | Command::ProtectFile(_)
            | Command::ChangePassword(_)
            | Command::RemoveProtection(_)
            | Command::SetReminder(_)
            | Command::Recover(_)
            | Command::Lock(_)
            | Command::LockAll {}
            | Command::OpenProtectedItem(OpenArgs { password: Some(_), .. })
    )
}

/// Only the commands the UI sends are forwarded. `ping`, `clearCatalogue` and `shutdown`
/// (and anything added to the protocol later) are refused before they reach the controller.
fn check_allowed(command: &Command) -> Result<(), ErrorReply> {
    match command {
        Command::PreflightProtect(_)
        | Command::ProtectFolder(_)
        | Command::PreflightProtectFile(_)
        | Command::ProtectFile(_)
        | Command::InspectItem(_)
        | Command::OpenProtectedItem(_)
        | Command::Lock(_)
        | Command::KeepUnlocked(_)
        | Command::ShowReminder(_)
        | Command::SetReminder(_)
        | Command::LockAll {}
        | Command::ListSessions {}
        | Command::ChangePassword(_)
        | Command::RemoveProtection(_)
        | Command::ListKnownItems {}
        | Command::ListPendingOperations {}
        | Command::Recover(_)
        | Command::GetSettings {}
        | Command::UpdateSettings(_)
        | Command::Cancel(_) => Ok(()),
        _ => Err(ErrorReply::new(
            ErrorCode::InvalidSelection,
            format!("the desktop app doesn't send '{}' to the controller", command.name()),
        )),
    }
}

/// The command in a `controller` request. It must come as raw bytes, so its passwords go
/// straight into `Secret`s without a JSON value in between.
fn decode_body(body: &InvokeBody) -> Result<Command, ErrorReply> {
    match body {
        InvokeBody::Raw(bytes) => decode_command(bytes),
        InvokeBody::Json(_) => {
            Err(ErrorReply::new(ErrorCode::InvalidSelection, "send controller requests as bytes, not as JSON"))
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn show(app: &AppHandle, route: Route) -> tauri::Result<()> {
    let windows = app.state::<Mutex<Windows>>();
    let placement = locked(&windows).place(&route, |label| app.get_webview_window(label).is_some());
    let label = match placement {
        Placement::Existing(label) => {
            if let Some(existing) = app.get_webview_window(&label) {
                existing.unminimize()?;
                existing.set_focus()?;
            }
            return Ok(());
        }
        Placement::New(label) => label,
    };
    let size = match route {
        Route::Manage | Route::Recovery => (1056., 690.),
        Route::Protect(_) | Route::ProtectFile(_) => (560., 710.),
        Route::ChangePassword(_) | Route::Restore(_) => (492., 545.),
        Route::Reminder(_) => (492., 470.),
        _ => (468., 400.),
    };
    let result = WebviewWindowBuilder::new(app, &label, WebviewUrl::App("index.html".into()))
        .title("Lockwell")
        .inner_size(size.0, size.1)
        .min_inner_size(360., 320.)
        .center()
        .devtools(false)
        .incognito(true)
        .general_autofill_enabled(false)
        .on_navigation(|url| {
            matches!(
                url.as_str(),
                "http://tauri.localhost/"
                    | "http://tauri.localhost/index.html"
                    | "https://tauri.localhost/"
                    | "https://tauri.localhost/index.html"
                    | "tauri://localhost/"
                    | "tauri://localhost/index.html"
            )
        })
        .build();
    locked(&windows).opened(&label, result.is_ok());
    result.map(|_| ())
}

#[tauri::command]
fn boot(window: WebviewWindow, windows: tauri::State<'_, Mutex<Windows>>) -> Route {
    locked(&windows).by_label.get(window.label()).cloned().unwrap_or(Route::Invalid)
}

fn client() -> LwResult<Client> {
    let endpoint = Endpoint::resolve(&AppDirs::resolve()?)?;
    Ok(Client::starting_with(endpoint, start_controller))
}

/// Start `lockwell.exe controller` from the folder of the desktop app.
fn start_controller() -> LwResult<()> {
    start_controller_beside(Some("lockwell.exe"))
}

async fn forward(client: &Client, request: Command, events: &mut impl FnMut(Event)) -> Result<Reply, ErrorReply> {
    client.call(request, events).await.map_err(ErrorReply::from)
}

/// Marks a window busy until dropped.
struct BusyWindow(AppHandle, String);

impl BusyWindow {
    fn start(app: &AppHandle, label: &str) -> Result<Self, ErrorReply> {
        if !locked(&app.state::<Mutex<Windows>>()).start_busy(label) {
            return Err(LwError::new(ErrorCode::ItemBusy, "this dialog is already running an operation").into());
        }
        Ok(Self(app.clone(), label.to_owned()))
    }
}

impl Drop for BusyWindow {
    fn drop(&mut self) {
        locked(&self.0.state::<Mutex<Windows>>()).end_busy(&self.1);
    }
}

/// Wait without holding up the async runtime.
async fn pause(duration: Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(duration)).await;
}

/// Forward 1 command from a window to the controller. The body is the command as raw JSON
/// bytes, and the `Lockwell-Events` header names the channel for its progress events.
#[tauri::command]
async fn controller(window: WebviewWindow, request: tauri::ipc::Request<'_>) -> Result<Reply, ErrorReply> {
    let command = decode_body(request.body())?;
    let events: Option<Channel<Event>> = request
        .headers()
        .get(EVENTS_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| JavaScriptChannelId::from_str(value).ok())
        .map(|id| id.channel_on(window.as_ref().clone()));
    check_allowed(&command)?;
    let app = window.app_handle();
    let label = window.label();
    let target = password_target(&command);
    if let Some(launcher) = &target {
        let wait = locked(&app.state::<Mutex<PasswordDelays>>()).wait_before(launcher, Instant::now());
        if !wait.is_zero() {
            pause(wait).await;
            // Nothing was sent yet. A dialog that closed in the meantime sends nothing.
            if app.get_webview_window(label).is_none() {
                return Err(LwError::new(ErrorCode::Cancelled, "the dialog closed before the password was sent").into());
            }
        }
    }
    let _busy = if needs_busy_guard(&command) {
        Some(BusyWindow::start(app, label)?)
    } else {
        None
    };
    let result = forward(&client()?, command, &mut |event| {
        if let Some(events) = &events {
            let _ = events.send(event);
        }
    })
    .await;
    if let Some(launcher) = &target {
        locked(&app.state::<Mutex<PasswordDelays>>()).record(launcher, &result, Instant::now());
    }
    result
}

#[tauri::command]
async fn open_dialog(app: AppHandle, action: String, path: PathBuf) -> Result<(), ErrorReply> {
    show(&app, Route::from_path(&action, path))
        .map_err(|_| ErrorReply::from(LwError::internal("couldn't open the Lockwell dialog")))
}

#[tauri::command]
async fn open_recovery(app: AppHandle) -> Result<(), ErrorReply> {
    show(&app, Route::Recovery).map_err(|_| ErrorReply::from(LwError::internal("couldn't open recovery")))
}

#[tauri::command]
fn close_dialog(window: WebviewWindow) -> Result<(), ErrorReply> {
    window.close().map_err(|_| ErrorReply::from(LwError::internal("couldn't close the Lockwell dialog")))
}

#[tauri::command]
async fn choose_folder() -> Option<PathBuf> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new().set_title("Select a folder to protect").pick_folder()
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn choose_file() -> Option<PathBuf> {
    tauri::async_runtime::spawn_blocking(|| rfd::FileDialog::new().set_title("Select a file to protect").pick_file())
        .await
        .ok()
        .flatten()
}

/// Title of the message box that confirms a lock.
const LOCKED_TITLE: &str = "Lockwell";

/// The text of the message box that confirms a lock, for example "Finance is locked.". Control
/// characters become spaces, so the name can't break the text into extra lines.
fn locked_message(display_name: &str) -> String {
    let name: String = display_name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    match name.trim() {
        "" => "The item is locked.".to_owned(),
        name => format!("{name} is locked."),
    }
}

/// After a lock started from this app succeeded: a native modal message box over the window
/// with 1 OK button. Returns once it's closed. Idle auto-lock has no window, so it never
/// shows this.
#[tauri::command]
async fn show_locked(window: WebviewWindow, display_name: String) -> Result<(), ErrorReply> {
    let message = rfd::MessageDialog::new()
        .set_title(LOCKED_TITLE)
        .set_description(locked_message(&display_name))
        .set_buttons(rfd::MessageButtons::Ok)
        .set_level(rfd::MessageLevel::Info)
        .set_parent(&window);
    tauri::async_runtime::spawn_blocking(move || message.show())
        .await
        .map(drop)
        .map_err(|_| ErrorReply::from(LwError::internal("couldn't show the locked message")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnostics {
    engine: Option<String>,
    java: Option<String>,
    mount_providers: Vec<String>,
    log_folder: PathBuf,
    issue: Option<ErrorReply>,
}

#[tauri::command]
async fn diagnostics() -> Result<Diagnostics, ErrorReply> {
    tauri::async_runtime::spawn_blocking(|| {
        let dirs = AppDirs::resolve()?;
        let result = (|| {
            let mut engine = Box::new(WorkerEngine::spawn(&WorkerConfig::discover(&dirs.crash_dir)?)?);
            let info = engine.hello()?;
            engine.shutdown()?;
            Ok::<_, LwError>(info)
        })();
        let mut view = Diagnostics {
            engine: None,
            java: None,
            mount_providers: Vec::new(),
            log_folder: dirs.log_dir,
            issue: None,
        };
        match result {
            Ok(info) => {
                view.engine = Some(format!("{} {}", info.engine, info.engine_version));
                view.java = Some(info.runtime_version);
                view.mount_providers = info.capabilities.mount_providers;
            }
            Err(error) => view.issue = Some(error.into()),
        }
        Ok(view)
    })
    .await
    .map_err(|_| ErrorReply::from(LwError::internal("dependency check stopped")))?
}

pub fn run() {
    // Plan section 4.4: no elevated controller. The desktop app starts the controller, which
    // would inherit the administrator rights, so it stops here with a message instead.
    if lockwell_platform::started_as_administrator() {
        rfd::MessageDialog::new()
            .set_title("Lockwell")
            .set_description(lockwell_platform::ADMINISTRATOR_REFUSAL)
            .set_buttons(rfd::MessageButtons::Ok)
            .set_level(rfd::MessageLevel::Warning)
            .show();
        return;
    }
    let result = tauri::Builder::default()
        .manage(Mutex::new(Windows::default()))
        .manage(Mutex::new(PasswordDelays::default()))
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            let route = Route::from_args(args.get(1..).unwrap_or_default(), Path::new(&cwd));
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = show(&app, route);
            });
        }))
        .setup(|app| {
            let args: Result<Vec<_>, _> = std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect();
            let cwd = std::env::current_dir()?;
            let route = args.map_or(Route::Invalid, |args| Route::from_args(&args, &cwd));
            show(app.handle(), route)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && !locked(&window.state::<Mutex<Windows>>()).may_close(window.label())
            {
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            boot,
            controller,
            open_dialog,
            open_recovery,
            close_dialog,
            choose_folder,
            choose_file,
            diagnostics,
            show_locked
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("Lockwell desktop failed to start: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockwell_controller::backend::{
        Backend, OpenOutcome, OperationRegistry, PendingList, RunningOperation, SessionActivity,
    };
    use lockwell_controller::catalogue::Catalogue;
    use lockwell_controller::framing::{FRAME_TIMEOUT, read_frame, write_frame};
    use lockwell_controller::protocol::{
        ChangePasswordArgs, ItemView, LockArgs, LongOperation, PasswordChangedView, PathArgs, PreflightView,
        ProtectArgs, ProtectedView, RecoverArgs, RecoveredView, RecoveryChoice, RemoveProtectionArgs, RemovedView,
        ServerFrame, ServerMessage, SessionView, decode_request,
    };
    use lockwell_controller::server::serve;
    use lockwell_controller::transport::Listener;
    use lockwell_core::{ItemState, OperationId, Progress, ProgressPhase, ProgressSink, Secret, SessionId};
    use std::sync::Arc;

    fn secret() -> Secret {
        Secret::from_string("synthetic desktop test password".into())
    }

    fn open_with_password(path: &str) -> Command {
        Command::OpenProtectedItem(OpenArgs {
            path: path.into(),
            password: Some(secret()),
            read_only: false,
            launch: true,
            sync_edit: None,
        })
    }

    #[test]
    fn same_item_focuses_existing_prompt_and_paths_stay_data() {
        let cwd = Path::new(r"C:\Fixtures");
        let raw = Route::from_args(&["A & B.LWFOLDER".into()], cwd);
        let verb = Route::from_args(&["open".into(), r"c:\fixtures\a & b.lwfolder".into()], cwd);
        assert!(matches!(raw, Route::Open(_)));
        assert_eq!(raw.key(), verb.key());
        assert_eq!(Route::from_args(&["unknown".into(), "A.lwfolder".into()], cwd), Route::Invalid);
        assert_eq!(Route::from_args(&["A.txt".into()], cwd), Route::Invalid);
        assert_eq!(Route::from_args(&["lock".into(), "A".into()], cwd), Route::Invalid);
    }

    #[test]
    fn protected_files_have_every_route_a_folder_has() {
        let cwd = Path::new(r"C:\Fixtures");
        let launcher = PathBuf::from(r"C:\Fixtures\Tax return.pdf.lwfile");
        assert_eq!(Route::from_args(&["Tax return.pdf.lwfile".into()], cwd), Route::Open(launcher.clone()));
        assert_eq!(Route::from_args(&["TAX RETURN.PDF.LWFILE".into()], cwd).key(), Route::Open(launcher.clone()).key());
        for (verb, route) in [
            ("open", Route::Open(launcher.clone())),
            ("lock", Route::Lock(launcher.clone())),
            ("change-password", Route::ChangePassword(launcher.clone())),
            ("restore", Route::Restore(launcher.clone())),
        ] {
            assert_eq!(Route::from_args(&[verb.into(), launcher.to_string_lossy().into_owned()], cwd), route, "{verb}");
        }
        // Explorer's "Lock file..." sends the file itself. The controller checks what it is.
        let file = PathBuf::from(r"C:\Fixtures\Tax return.pdf");
        assert_eq!(
            Route::from_args(&["protect-file".into(), "Tax return.pdf".into()], cwd),
            Route::ProtectFile(file.clone())
        );
        assert_ne!(Route::ProtectFile(file.clone()).key(), Route::Protect(file).key());
        assert_eq!(
            Route::from_args(&["protect-file".into(), "Tax return.pdf".into(), "x".into()], cwd),
            Route::Invalid
        );
        assert_eq!(Route::from_path("protect-file", PathBuf::from("relative.pdf")), Route::Invalid);
    }

    #[test]
    fn every_spelling_of_1_item_gets_the_same_key_per_action() {
        let spellings = [
            r"C:\Fixtures\Finance.lwfolder",
            r"c:\fixtures\FINANCE.LWFOLDER",
            r"C:/Fixtures/Finance.lwfolder",
            r"C:\Fixtures\Sub\..\Finance.lwfolder",
            r"\\?\C:\Fixtures\Finance.lwfolder",
        ];
        for action in ["open", "lock", "change-password", "restore", "protect-folder", "protect-file"] {
            let keys: HashSet<String> =
                spellings.iter().map(|path| Route::from_path(action, PathBuf::from(path)).key()).collect();
            assert_eq!(keys.len(), 1, "{action}: {keys:?}");
        }
        assert_eq!(item_key(Path::new(r"\\?\UNC\Server\Share\A.lwfolder")), r"\\server\share\a.lwfolder");
        assert_eq!(item_key(Path::new(r"\\Server\Share\A.lwfolder")), r"\\server\share\a.lwfolder");
        let path = PathBuf::from(r"C:\Fixtures\Finance.lwfolder");
        let keys: HashSet<String> = [
            Route::Open(path.clone()),
            Route::Lock(path.clone()),
            Route::ChangePassword(path.clone()),
            Route::Restore(path.clone()),
            Route::Protect(path.clone()),
            Route::ProtectFile(path),
        ]
        .iter()
        .map(Route::key)
        .collect();
        assert_eq!(keys.len(), 6, "each action has its own window");
    }

    #[test]
    fn lock_gets_its_own_window_next_to_another_dialog_for_the_item() {
        let mut windows = Windows::default();
        let item = PathBuf::from(r"C:\Fixtures\Finance.lwfolder");
        let alive = |_: &str| true;
        let Placement::New(change) = windows.place(&Route::ChangePassword(item.clone()), alive) else {
            panic!("first dialog");
        };
        windows.opened(&change, true);
        let Placement::New(lock) = windows.place(&Route::Lock(item.clone()), alive) else {
            panic!("Lock must not be swallowed by the Change password dialog");
        };
        windows.opened(&lock, true);
        assert_ne!(change, lock);
        // A repeated request for the same action focuses its window.
        assert_eq!(
            windows.place(&Route::Lock(PathBuf::from(r"c:\FIXTURES\finance.lwfolder")), alive),
            Placement::Existing(lock.clone())
        );
        assert_eq!(windows.window_for(&Route::ChangePassword(item.clone())), Some(change.clone()));
        // A closed window is forgotten, so the next request opens a new one.
        let Placement::New(again) = windows.place(&Route::Lock(item), |label| label != lock) else {
            panic!("the closed Lock window must be replaced");
        };
        assert_ne!(again, lock);
        assert_eq!(windows.window_for(&Route::Manage), None);
        assert_eq!(windows.place(&Route::Manage, alive), Placement::New("main".into()));
        assert_eq!(windows.place(&Route::Manage, alive), Placement::Existing("main".into()), "still opening");
    }

    #[test]
    fn a_window_that_failed_to_open_is_forgotten() {
        let mut windows = Windows::default();
        let route = Route::Recovery;
        let Placement::New(label) = windows.place(&route, |_| false) else { panic!("new window") };
        windows.opened(&label, false);
        assert_eq!(windows.window_for(&route), None);
        assert!(matches!(windows.place(&route, |_| false), Placement::New(_)));
    }

    #[test]
    fn a_busy_window_runs_1_operation_and_cant_close() {
        let mut windows = Windows::default();
        assert!(windows.may_close("prompt-1"));
        assert!(windows.start_busy("prompt-1"));
        assert!(!windows.start_busy("prompt-1"), "a second operation from the same dialog is refused");
        assert!(!windows.may_close("prompt-1"));
        assert!(windows.may_close("prompt-2"), "other windows aren't affected");
        assert!(windows.start_busy("prompt-2"));
        windows.end_busy("prompt-1");
        assert!(windows.may_close("prompt-1"));
        assert!(windows.start_busy("prompt-1"));
    }

    #[test]
    fn operations_and_passwords_hold_the_window_and_reads_dont() {
        let path = || PathBuf::from(r"C:\Fixtures\Finance.lwfolder");
        assert!(needs_busy_guard(&open_with_password(r"C:\Fixtures\Finance.lwfolder")));
        assert!(needs_busy_guard(&Command::Lock(LockArgs { session_id: SessionId::new_random() })));
        assert!(needs_busy_guard(&Command::LockAll {}));
        assert!(!needs_busy_guard(&Command::OpenProtectedItem(OpenArgs {
            path: path(),
            password: None,
            read_only: false,
            launch: true,
            sync_edit: None,
        })));
        let protect_file = Command::ProtectFile(ProtectArgs {
            path: PathBuf::from(r"C:\Fixtures\Tax return.pdf"),
            password: secret(),
            confirmation: secret(),
            keep_original: true,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        });
        assert!(needs_busy_guard(&protect_file));
        assert!(!needs_busy_guard(&Command::PreflightProtectFile(PathArgs { path: path() })));
        assert!(!needs_busy_guard(&Command::InspectItem(PathArgs { path: path() })));
        assert!(!needs_busy_guard(&Command::ListPendingOperations {}));
    }

    #[test]
    fn commands_the_ui_never_sends_are_refused() {
        for command in [Command::Shutdown {}, Command::ClearCatalogue {}, Command::Ping {}] {
            let error = check_allowed(&command).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidSelection, "{}", command.name());
        }
        let path = || PathBuf::from(r"C:\Fixtures\Finance.lwfolder");
        for command in [
            Command::InspectItem(PathArgs { path: path() }),
            Command::ListKnownItems {},
            Command::GetSettings {},
            open_with_password(r"C:\Fixtures\Finance.lwfolder"),
            open_with_password(r"C:\Fixtures\Tax return.pdf.lwfile"),
            Command::PreflightProtectFile(PathArgs { path: PathBuf::from(r"C:\Fixtures\Tax return.pdf") }),
            Command::ProtectFile(ProtectArgs {
                path: PathBuf::from(r"C:\Fixtures\Tax return.pdf"),
                password: secret(),
                confirmation: secret(),
                keep_original: false,
                display_stem: None,
                acknowledged_quiescence: true,
                reminder: None,
            }),
        ] {
            assert!(check_allowed(&command).is_ok(), "{}", command.name());
        }
    }

    #[test]
    fn requests_must_be_raw_bytes() {
        let bytes = br#"{"lockAll":{}}"#.to_vec();
        assert!(matches!(decode_body(&InvokeBody::Raw(bytes)), Ok(Command::LockAll {})));
        let error = decode_body(&InvokeBody::Json(Default::default())).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection);
        let error = decode_body(&InvokeBody::Raw(br#"{"openProtectedItem":{"password":"x"}}"#.to_vec())).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection);
        assert!(!error.message.contains("password\":"), "{}", error.message);
    }

    #[test]
    fn wrong_passwords_slow_down_the_next_try_for_that_launcher() {
        assert_eq!(
            (0..8).map(password_delay).map(|delay| delay.as_secs()).collect::<Vec<_>>(),
            [0, 1, 2, 4, 8, 16, 30, 30]
        );
        assert_eq!(password_delay(u32::MAX), MAX_PASSWORD_DELAY);
        let start = Instant::now();
        let mut delays = PasswordDelays::default();
        let launcher = item_key(Path::new(r"C:\Fixtures\Finance.lwfolder"));
        let wrong = Err(ErrorReply::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, "wrong password"));
        assert_eq!(delays.wait_before(&launcher, start), Duration::ZERO);
        delays.record(&launcher, &wrong, start);
        assert_eq!(delays.wait_before(&launcher, start), Duration::from_secs(1));
        delays.record(&launcher, &wrong, start);
        delays.record(&launcher, &wrong, start);
        assert_eq!(delays.wait_before(&launcher, start), Duration::from_secs(4));
        // Time already spent counts towards the delay.
        assert_eq!(delays.wait_before(&launcher, start + Duration::from_secs(3)), Duration::from_secs(1));
        assert_eq!(delays.wait_before(&launcher, start + Duration::from_secs(9)), Duration::ZERO);
        // Other launchers and other errors don't change it.
        assert_eq!(delays.wait_before(&item_key(Path::new(r"C:\Fixtures\Other.lwfolder")), start), Duration::ZERO);
        delays.record(&launcher, &Err(ErrorReply::new(ErrorCode::NetworkUnavailable, "share gone")), start);
        assert_eq!(delays.wait_before(&launcher, start), Duration::from_secs(4));
        // A success resets it.
        delays.record(&launcher, &Ok(Reply::Locked { session_id: SessionId::new_random() }), start);
        assert_eq!(delays.wait_before(&launcher, start), Duration::ZERO);
    }

    #[test]
    fn the_delay_counts_per_launcher_for_every_password_command() {
        let spelled = |path: &str| password_target(&open_with_password(path));
        assert_eq!(spelled(r"C:\Fixtures\Finance.lwfolder"), spelled(r"c:/fixtures/FINANCE.lwfolder"));
        let path = || PathBuf::from(r"C:\Fixtures\Finance.lwfolder");
        let change = Command::ChangePassword(ChangePasswordArgs {
            path: path(),
            old: secret(),
            new: secret(),
            confirmation: secret(),
            reminder: None,
        });
        let restore = Command::RemoveProtection(RemoveProtectionArgs {
            path: path(),
            password: secret(),
            destination_name: None,
            delete_package: false,
            acknowledged_plaintext: true,
        });
        assert_eq!(password_target(&change), spelled(r"C:\Fixtures\Finance.lwfolder"));
        assert_eq!(password_target(&restore), spelled(r"C:\Fixtures\Finance.lwfolder"));
        assert_eq!(
            password_target(&Command::OpenProtectedItem(OpenArgs {
                path: path(),
                password: None,
                read_only: false,
                launch: true,
                sync_edit: None,
            })),
            None
        );
        let recover = Command::Recover(RecoverArgs {
            operation_id: OperationId::new_random(),
            password: Some(secret()),
            replacement_password: None,
            decision: RecoveryChoice::Automatic,
        });
        assert_eq!(password_target(&recover), None);
    }

    #[test]
    fn the_capability_allows_exactly_the_app_commands() {
        const COMMANDS: [&str; 9] = [
            "boot",
            "controller",
            "open_dialog",
            "open_recovery",
            "close_dialog",
            "choose_folder",
            "choose_file",
            "diagnostics",
            "show_locked",
        ];
        let build = include_str!("../build.rs");
        let capability = include_str!("../capabilities/desktop.json");
        let handlers = include_str!("desktop.rs");
        let handlers = &handlers[handlers.find("generate_handler![").unwrap()..];
        let handlers = &handlers[..handlers.find(']').unwrap()];
        for command in COMMANDS {
            assert!(build.contains(&format!("\"{command}\"")), "build.rs lists {command}");
            assert!(handlers.contains(command), "the invoke handler registers {command}");
            let permission = format!("\"allow-{}\"", command.replace('_', "-"));
            assert!(capability.contains(&permission), "the capability grants {permission}");
        }
        assert_eq!(capability.matches("\"allow-").count(), COMMANDS.len());
        assert!(capability.contains(r#""windows": ["main", "prompt-*"]"#));
    }

    #[test]
    fn the_locked_message_names_the_item() {
        assert_eq!(LOCKED_TITLE, "Lockwell");
        assert_eq!(locked_message("Finance"), "Finance is locked.");
        assert_eq!(locked_message("Tax return.pdf"), "Tax return.pdf is locked.");
        assert_eq!(locked_message("Tax 2026 & receipts"), "Tax 2026 & receipts is locked.");
        assert_eq!(locked_message("Line\r\nbreak"), "Line  break is locked.");
        assert_eq!(locked_message("  \t "), "The item is locked.");
    }

    fn endpoint(temp: &Path) -> Endpoint {
        let dirs = AppDirs::under_base(temp).unwrap();
        let suffix = OperationId::new_random().to_canonical().replace('-', "");
        Endpoint::for_user_with_suffix(&dirs, &suffix).unwrap()
    }

    #[tokio::test]
    async fn desktop_forwards_password_free_open_and_preserves_dependency_error() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = endpoint(temp.path());
        let mut listener = Listener::bind(&endpoint).unwrap();
        let backend = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let bytes = read_frame(&mut conn, Some(FRAME_TIMEOUT), FRAME_TIMEOUT).await.unwrap();
            let request = decode_request(&bytes).unwrap();
            assert!(matches!(request.command, Command::OpenProtectedItem(OpenArgs { password: None, .. })));
            let reply = ServerFrame::new(
                request.id,
                ServerMessage::Error(Box::new(ErrorReply::new(
                    ErrorCode::DependencyMissing,
                    "no supported mount provider",
                ))),
            );
            write_frame(&mut conn, &reply, FRAME_TIMEOUT).await.unwrap();
        });
        let request = Command::OpenProtectedItem(OpenArgs {
            path: r"C:\Examples\Finance.lwfolder".into(),
            password: None,
            read_only: false,
            launch: true,
            sync_edit: None,
        });
        let error = forward(&Client::new(endpoint), request, &mut |_| panic!("unexpected progress")).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::DependencyMissing);
        backend.await.unwrap();
    }

    /// Answers `recover` with 1 progress report, then a result. Everything else is unused.
    struct ProgressBackend {
        operations: OperationRegistry,
    }

    impl Backend for ProgressBackend {
        fn operations(&self) -> &OperationRegistry {
            &self.operations
        }

        fn preflight_protect(&self, _path: &Path) -> LwResult<PreflightView> {
            Err(LwError::internal("unused"))
        }

        fn protect_folder(
            &self,
            _: &RunningOperation,
            _: ProtectArgs,
            _: &mut dyn ProgressSink,
        ) -> LwResult<ProtectedView> {
            Err(LwError::internal("unused"))
        }

        fn inspect_item(&self, _path: &Path) -> LwResult<ItemView> {
            Err(LwError::internal("unused"))
        }

        fn open_item(&self, _args: OpenArgs) -> LwResult<OpenOutcome> {
            Err(LwError::internal("unused"))
        }

        fn lock(&self, _session_id: SessionId) -> LwResult<()> {
            Err(LwError::internal("unused"))
        }

        fn list_sessions(&self) -> Vec<SessionView> {
            Vec::new()
        }

        fn session_activity(&self) -> Vec<SessionActivity> {
            Vec::new()
        }

        fn change_password(
            &self,
            _: &RunningOperation,
            _: ChangePasswordArgs,
            _: &mut dyn ProgressSink,
        ) -> LwResult<PasswordChangedView> {
            Err(LwError::internal("unused"))
        }

        fn remove_protection(
            &self,
            _: &RunningOperation,
            _: RemoveProtectionArgs,
            _: &mut dyn ProgressSink,
        ) -> LwResult<RemovedView> {
            Err(LwError::internal("unused"))
        }

        fn list_pending(&self) -> LwResult<PendingList> {
            Ok(PendingList::default())
        }

        fn recover(
            &self,
            op: &RunningOperation,
            args: RecoverArgs,
            progress: &mut dyn ProgressSink,
        ) -> LwResult<RecoveredView> {
            progress.report(Progress {
                phase: ProgressPhase::Verifying,
                files_done: 1,
                files_total: 2,
                bytes_done: 10,
                bytes_total: 20,
            });
            // Give the controller time to send the report before the result.
            std::thread::sleep(Duration::from_millis(100));
            Ok(RecoveredView {
                operation_id: op.id,
                journal_operation_id: args.operation_id,
                state: ItemState::Locked,
                message: "Recovered".into(),
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn progress_events_reach_the_window_in_order_before_the_reply() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = endpoint(temp.path());
        let backend = Arc::new(ProgressBackend { operations: OperationRegistry::new() });
        let catalogue = Arc::new(Catalogue::open_in_memory());
        let server = {
            let endpoint = endpoint.clone();
            tokio::spawn(async move { serve(&endpoint, backend, catalogue).await })
        };
        let client = Client::new(endpoint);
        client.wait_ready(|| Ok(())).await.unwrap();
        let journal = OperationId::new_random();
        let request = Command::Recover(RecoverArgs {
            operation_id: journal,
            password: None,
            replacement_password: None,
            decision: RecoveryChoice::Automatic,
        });
        let mut seen = Vec::new();
        let reply = forward(&client, request, &mut |event| seen.push(event)).await.unwrap();
        let Reply::Recovered(view) = reply else { panic!("expected the recovery result") };
        assert_eq!(view.journal_operation_id, journal);
        let [
            Event::OperationStarted { operation_id: started, kind: LongOperation::Recover },
            Event::Progress { operation_id: progressed, progress },
        ] = &seen[..]
        else {
            panic!("expected operationStarted, then progress: {seen:?}");
        };
        assert_eq!(*started, view.operation_id);
        assert_eq!(*progressed, view.operation_id);
        assert_eq!(progress.phase, ProgressPhase::Verifying);
        assert!(matches!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(), Reply::ShuttingDown {}));
        server.await.unwrap().unwrap();
    }
}
