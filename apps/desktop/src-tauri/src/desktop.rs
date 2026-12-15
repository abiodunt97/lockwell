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

#[cfg(any(target_os = "macos", windows))]
use crate::single_instance;
#[cfg(target_os = "macos")]
use crate::{macfuse, touch_id};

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
    /// The notice of a lock nobody asked for (lost changes, or a session that ended without a
    /// clean lock), started by the controller. Never from a `lockwell://` URL.
    LockWarning(PathBuf),
    /// What holds an item that isn't unlocked here: the claim a device left on it, or an
    /// operation that was cut off on another computer. It can be cleared there. Only from the
    /// app's own windows and arguments, never from a `lockwell://` URL.
    Claim(PathBuf),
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
    /// On Windows the path gets its long name first (Explorer may send `PERSON~1.LWF`), so 1
    /// item has 1 window per action and 1 delay after wrong passwords, and its extension is
    /// the real one. That lists folders on the way, so build routes where blocking is fine.
    fn from_path(verb: &str, path: PathBuf) -> Self {
        if !path.is_absolute() {
            return Self::Invalid;
        }
        let path = lockwell_controller::long_launcher_path(&path);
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
            "lock-warning" => Self::LockWarning(path),
            "claim" => Self::Claim(path),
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
            Self::LockWarning(path) => ("lock-warning", path),
            Self::Claim(path) => ("claim", path),
            Self::Reminder(path) => ("reminder", path),
            Self::ChangePassword(path) => ("change-password", path),
            Self::Restore(path) => ("restore", path),
        };
        format!("{action}:{}", item_key(path))
    }

    /// A dialog for 1 item, whose page shows what's true at the time it runs (Lock now finds
    /// the item locked, the notice of a lock was dismissed). A repeated request runs it again
    /// when it's idle ([`Placement::Again`]). The main window and recovery have their own
    /// Refresh, and keep the tab the user is on.
    fn runs_again(&self) -> bool {
        !matches!(self, Self::Manage | Self::Recovery | Self::Invalid)
    }
}

/// The same text for every spelling of 1 path, so 1 item never gets 2 prompts for the same
/// action. Windows: without a `\\?\` prefix, absolute, with backslashes and in lowercase.
/// macOS: in lowercase, as its volumes ignore case by default. Linux: as it is, because 2
/// names that differ only in case are 2 items there.
#[cfg(unix)]
fn item_key(path: &Path) -> String {
    // Components drop repeated separators and `.` parts, but never resolve `..`.
    let text = path.components().collect::<PathBuf>().to_string_lossy().into_owned();
    if cfg!(target_os = "macos") {
        text.to_lowercase()
    } else {
        text
    }
}

#[cfg(windows)]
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
    /// A window already shows the same action for the same item, and no operation of it is
    /// running. It's focused, and its page runs afresh if it's idle: no field to type in, no
    /// request or message box waiting ([`AGAIN_SCRIPT`]). So a request never just focuses a
    /// page that's out of date, and never interrupts one that's in use.
    Again(String),
    /// A new window with this label.
    New(String),
}

/// What a window runs when the same request comes again ([`Placement::Again`]). The page
/// reloads itself only when it's idle (`lockwellAgain` in `src/main.ts`).
const AGAIN_SCRIPT: &str = "window.lockwellAgain && window.lockwellAgain()";

/// Where a request came from. A `lockwell://` URL can come from any program or web page
/// (after the browser asks), so a window it opens never starts Touch ID by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Finder's open documents event, arguments, or the app's own windows.
    App,
    /// A `lockwell://` URL. Only macOS has them.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Url,
}

/// The windows of this process and what each shows.
#[derive(Default)]
struct Windows {
    by_label: HashMap<String, Route>,
    /// Windows a `lockwell://` URL opened ([`Origin::Url`]).
    from_url: HashSet<String>,
    opening: HashSet<String>,
    sequence: u64,
    busy: HashSet<String>,
}

impl Windows {
    /// Forget windows that are gone (`alive` says which still exist), then find the window
    /// for `route` or reserve a label for a new one. A request for an item's dialog that's
    /// already there runs its page again unless an operation of it is running
    /// ([`Placement::Again`]). Once a `lockwell://` URL asked for a window, it counts as
    /// opened by a URL until it closes, so a page that runs again never asks for Touch ID by
    /// itself because of a later request (threat model T23).
    fn place(&mut self, route: &Route, origin: Origin, alive: impl Fn(&str) -> bool) -> Placement {
        let Self { by_label, opening, from_url, .. } = self;
        by_label.retain(|label, _| opening.contains(label) || alive(label));
        from_url.retain(|label| by_label.contains_key(label));
        if let Some(label) = self.window_for(route) {
            if origin == Origin::Url {
                self.from_url.insert(label.clone());
            }
            if route.runs_again() && !self.opening.contains(&label) && !self.busy.contains(&label) {
                return Placement::Again(label);
            }
            return Placement::Existing(label);
        }
        self.sequence += 1;
        let label = if *route == Route::Manage {
            "main".into()
        } else {
            format!("prompt-{}", self.sequence)
        };
        self.by_label.insert(label.clone(), route.clone());
        if origin == Origin::Url {
            self.from_url.insert(label.clone());
        }
        self.opening.insert(label.clone());
        Placement::New(label)
    }

    /// What the window with `label` shows, and whether a `lockwell://` URL opened it.
    fn boot(&self, label: &str) -> Boot {
        Boot {
            route: self.by_label.get(label).cloned().unwrap_or(Route::Invalid),
            from_url: self.from_url.contains(label),
        }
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
            self.from_url.remove(label);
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
            | Command::ClearStaleClaim(_)
            | Command::ClearConversionClaim(_)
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
        | Command::ShowReminder(_)
        | Command::SetReminder(_)
        | Command::LockAll {}
        | Command::ListSessions {}
        | Command::ListLockNotices {}
        | Command::DismissLockNotice(_)
        | Command::ChangePassword(_)
        | Command::RemoveProtection(_)
        | Command::ListKnownItems {}
        | Command::ListPendingOperations {}
        | Command::Recover(_)
        | Command::InspectClaim(_)
        | Command::ClearStaleClaim(_)
        | Command::InspectConversionClaim(_)
        | Command::ClearConversionClaim(_)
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

/// The app's own page, the only place a window may go. Windows serves it as
/// `http://tauri.localhost/`, macOS and Linux as `tauri://localhost`. A custom scheme has no
/// `/` path unless one is asked for, so that form has no trailing slash.
fn is_app_page(url: &str) -> bool {
    matches!(
        url,
        "http://tauri.localhost/"
            | "http://tauri.localhost/index.html"
            | "https://tauri.localhost/"
            | "https://tauri.localhost/index.html"
            | "tauri://localhost"
            | "tauri://localhost/"
            | "tauri://localhost/index.html"
    )
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn show(app: &AppHandle, route: Route) -> tauri::Result<()> {
    show_from(app, route, Origin::App)
}

fn show_from(app: &AppHandle, route: Route, origin: Origin) -> tauri::Result<()> {
    let windows = app.state::<Mutex<Windows>>();
    let placement = locked(&windows).place(&route, origin, |label| app.get_webview_window(label).is_some());
    let label = match placement {
        Placement::Existing(label) => {
            if let Some(existing) = app.get_webview_window(&label) {
                existing.unminimize()?;
                existing.set_focus()?;
            }
            return Ok(());
        }
        Placement::Again(label) => {
            if let Some(existing) = app.get_webview_window(&label) {
                existing.unminimize()?;
                existing.set_focus()?;
                existing.eval(AGAIN_SCRIPT)?;
            }
            return Ok(());
        }
        Placement::New(label) => label,
    };
    let size = match route {
        Route::Manage | Route::Recovery => (1056., 690.),
        Route::Protect(_) | Route::ProtectFile(_) => (560., 710.),
        Route::ChangePassword(_) | Route::Restore(_) | Route::Claim(_) => (492., 545.),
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
        .on_navigation(|url| is_app_page(url.as_str()))
        .build();
    locked(&windows).opened(&label, result.is_ok());
    result.map(|_| ())
}

/// What a window shows: its route, and whether a `lockwell://` URL asked for it. The unlock
/// dialog then waits for a click before it asks for Touch ID (threat model T23).
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Boot {
    #[serde(flatten)]
    route: Route,
    from_url: bool,
}

#[tauri::command]
fn boot(window: WebviewWindow, windows: tauri::State<'_, Mutex<Windows>>) -> Boot {
    locked(&windows).boot(window.label())
}

fn client() -> LwResult<Client> {
    let endpoint = Endpoint::resolve(&AppDirs::resolve()?)?;
    Ok(Client::starting_with(endpoint, start_controller))
}

/// Start `lockwell controller` (`lockwell.exe` on Windows) from the folder of the desktop app.
fn start_controller() -> LwResult<()> {
    start_controller_beside(Some(if cfg!(windows) {
        "lockwell.exe"
    } else {
        "lockwell"
    }))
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

/// Header of an `openProtectedItem` request with a password. `remember` asks to keep the
/// password sealed for Touch ID once the unlock works (macOS, with the setting on).
const TOUCH_ID_HEADER: &str = "Lockwell-Touch-Id";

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
    let remember = request.headers().get(TOUCH_ID_HEADER).and_then(|value| value.to_str().ok()) == Some("remember");
    check_allowed(&command)?;
    send(&window, command, remember, &mut |event| {
        if let Some(events) = &events {
            let _ = events.send(event);
        }
    })
    .await
}

/// Send 1 checked command for `window`: wait out the delay after wrong passwords, keep the
/// window busy, then ask the controller. On macOS, Touch ID seals follow what the command
/// did ([`TouchIdFollowUp`]).
async fn send(
    window: &WebviewWindow,
    command: Command,
    remember: bool,
    events: &mut impl FnMut(Event),
) -> Result<Reply, ErrorReply> {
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
    let client = client()?;
    #[cfg(target_os = "macos")]
    let follow_up = TouchIdFollowUp::before(&client, &command, remember).await;
    #[cfg(not(target_os = "macos"))]
    let _ = remember;
    let result = forward(&client, command, events).await;
    if let Some(launcher) = &target {
        locked(&app.state::<Mutex<PasswordDelays>>()).record(launcher, &result, Instant::now());
    }
    #[cfg(target_os = "macos")]
    follow_up.after(&result).await;
    result
}

/// Where macFUSE stands on this Mac. Nothing elsewhere: the commands below refuse.
#[cfg(target_os = "macos")]
type MacFuseStatus = macfuse::Status;
#[cfg(not(target_os = "macos"))]
#[derive(Serialize)]
struct MacFuseStatus {}

/// macFUSE on this Mac, for the guided setup.
#[tauri::command]
async fn macfuse_status() -> Result<MacFuseStatus, ErrorReply> {
    #[cfg(target_os = "macos")]
    {
        tauri::async_runtime::spawn_blocking(macfuse::status)
            .await
            .map_err(|_| ErrorReply::from(LwError::internal("checking macFUSE stopped")))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(LwError::new(ErrorCode::DependencyMissing, "macFUSE is only for Macs").into())
    }
}

/// Download, check and install the pinned macFUSE release, after the user asked for it in
/// the dialog. macOS asks for an administrator's password (ADR-008: never silent).
#[tauri::command]
async fn install_macfuse(window: WebviewWindow) -> Result<(), ErrorReply> {
    #[cfg(target_os = "macos")]
    {
        let _busy = BusyWindow::start(window.app_handle(), window.label())?;
        let dirs = AppDirs::resolve()?;
        tauri::async_runtime::spawn_blocking(move || macfuse::install(&dirs))
            .await
            .map_err(|_| ErrorReply::from(LwError::internal("installing macFUSE stopped")))?
            .map_err(ErrorReply::from)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = window;
        Err(LwError::new(ErrorCode::DependencyMissing, "macFUSE is only for Macs").into())
    }
}

/// System Settings at Login Items & Extensions, where the user turns macFUSE on.
#[tauri::command]
async fn open_macfuse_settings() -> Result<(), ErrorReply> {
    #[cfg(target_os = "macos")]
    {
        macfuse::open_settings().map_err(ErrorReply::from)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(LwError::new(ErrorCode::DependencyMissing, "macFUSE is only for Macs").into())
    }
}

/// What Touch ID can do here: the app has it (macOS, a fingerprint, a Secure Enclave), the
/// setting allows it, and the item has a seal.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct TouchIdState {
    available: bool,
    allowed: bool,
    enrolled: bool,
}

/// Touch ID for the item with `package_id` and launcher `path`, or for no item (the settings
/// page). A seal made before the item's password changed is forgotten here, so the dialog
/// offers to set Touch ID up again instead.
#[tauri::command]
async fn touch_id_state(package_id: Option<String>, path: Option<PathBuf>) -> TouchIdState {
    #[cfg(target_os = "macos")]
    {
        let Some(helper) = touch_id::Helper::beside_this_program() else { return TouchIdState::default() };
        let available = tauri::async_runtime::spawn_blocking(move || helper.available()).await.unwrap_or(false);
        let setting = match client() {
            Ok(client) => touch_id_setting(&client).await,
            Err(_) => TouchIdSetting::Unknown,
        };
        let Ok(dirs) = AppDirs::resolve() else {
            return TouchIdState { available, allowed: setting == TouchIdSetting::On, enrolled: false };
        };
        let store = touch_id::Store::for_dirs(&dirs);
        let allowed = follow_touch_id_setting(&store, setting);
        let package = package_id.and_then(|id| lockwell_core::PackageId::parse(&id).ok());
        let enrolled = match package {
            Some(package) if store.enrolled(&package) => {
                // Reads the key file on the item's share, so not on the async runtime.
                tauri::async_runtime::spawn_blocking(move || {
                    let key_file = path.and_then(|path| touch_id::key_file_digest(&path, &package));
                    store.current(&package, key_file.as_deref())
                })
                .await
                .unwrap_or(false)
            }
            _ => false,
        };
        TouchIdState { available, allowed, enrolled }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (package_id, path);
        TouchIdState::default()
    }
}

/// Unlock `path` with the password Touch ID keeps for it, through the same checks as a typed
/// password ([`send`]). A cancel, a reset seal or a stored password that no longer works each
/// come back as an error that says to type the password.
#[tauri::command]
async fn unlock_with_touch_id(
    window: WebviewWindow,
    path: PathBuf,
    sync_edit: Option<bool>,
) -> Result<Reply, ErrorReply> {
    #[cfg(target_os = "macos")]
    {
        use lockwell_controller::protocol::PathArgs;
        use touch_id::Recall;

        let client = client()?;
        if !touch_id_allowed(&client).await {
            return Err(touch_id_error(
                ErrorCode::InvalidSelection,
                "Touch ID unlock is turned off in Lockwell's settings",
            ));
        }
        let Reply::Item(item) =
            forward(&client, Command::InspectItem(PathArgs { path: path.clone() }), &mut |_| {}).await?
        else {
            return Err(LwError::internal("the controller didn't describe the item").into());
        };
        let Some(helper) = touch_id::Helper::beside_this_program() else {
            return Err(touch_id_error(ErrorCode::DependencyMissing, "Lockwell's Touch ID helper isn't installed"));
        };
        let store = touch_id::Store::for_dirs(&AppDirs::resolve()?);
        let package = item.package_id;
        let reason = touch_id_reason(&item.display_name);
        let launcher = item.launcher;
        let (recall, key_file) = tauri::async_runtime::spawn_blocking(move || {
            let key_file = touch_id::key_file_digest(&launcher, &package);
            helper.recall(&store, &package, &reason, key_file.as_deref()).map(|recall| (recall, key_file))
        })
        .await
        .map_err(|_| ErrorReply::from(LwError::internal("Touch ID stopped")))??;
        let password = match recall {
            Recall::Password(password) => password,
            Recall::Cancelled => return Err(touch_id_error(ErrorCode::Cancelled, "Touch ID was cancelled")),
            Recall::Unavailable => {
                return Err(touch_id_error(ErrorCode::DependencyMissing, "Touch ID isn't available right now"));
            }
            Recall::Reset => {
                return Err(touch_id_error(
                    ErrorCode::AuthFailedOrKeyMetadataInvalid,
                    "Touch ID was reset for this item, because the fingerprints on this Mac changed",
                ));
            }
            Recall::Changed => {
                return Err(touch_id_error(
                    ErrorCode::AuthFailedOrKeyMetadataInvalid,
                    "Touch ID was reset for this item, because its password changed",
                ));
            }
        };
        let command = Command::OpenProtectedItem(OpenArgs {
            path,
            password: Some(password),
            read_only: false,
            sync_edit,
            launch: true,
        });
        let result = send(&window, command, false, &mut |_| {}).await;
        let store = AppDirs::resolve().ok().map(|dirs| touch_id::Store::for_dirs(&dirs));
        match (&result, store) {
            (Err(error), store) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => {
                // Changed on another device, for example. The seal is no use any more.
                if let Some(store) = store {
                    let _ = store.forget(&package);
                }
                return Err(touch_id_error(
                    error.code,
                    "The password Touch ID kept for this item doesn't work any more",
                ));
            }
            // The password opened the item (an item that was unlocked already checks none), so
            // a seal without a key file digest gets this one.
            (Ok(Reply::Unlocked { .. }), Some(store)) => {
                let _ = store.add_key_file(&package, key_file);
            }
            _ => {}
        }
        result
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, path, sync_edit);
        Err(LwError::new(ErrorCode::DependencyMissing, "Touch ID unlock needs a Mac").into())
    }
}

/// An error about Touch ID. Every one ends the same way: the password still works.
#[cfg(target_os = "macos")]
fn touch_id_error(code: ErrorCode, message: &str) -> ErrorReply {
    let mut reply = ErrorReply::new(code, message);
    reply.user_action = "Enter the password instead.".to_owned();
    reply
}

/// The end of the system's sentence "Lockwell is trying to ...". Control characters become
/// spaces, so a name can't add lines to the prompt.
#[cfg(any(target_os = "macos", test))]
fn touch_id_reason(display_name: &str) -> String {
    let name: String = display_name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let name = name.trim();
    if name.is_empty() {
        "unlock an item".to_owned()
    } else {
        format!("unlock \u{201c}{name}\u{201d}")
    }
}

/// What the controller said about the Touch ID setting.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TouchIdSetting {
    On,
    /// The controller answered that it's off.
    Off,
    /// No answer, or not a usable one: a controller that's starting, busy or gone.
    Unknown,
}

/// The setting in the controller's answer to `getSettings`. Settings the controller lost
/// (its catalogue was made again, or can't be opened: `settings_notice`) don't say what the
/// user chose, so "off" counts as unknown there: Touch ID isn't used and no seal is
/// forgotten. "On" is never a default, so with the notice it means the user saved it on
/// since, and it counts. The notice can stay until the controller restarts.
#[cfg(any(target_os = "macos", test))]
fn touch_id_setting_in(answer: &Result<Reply, ErrorReply>) -> TouchIdSetting {
    match answer {
        Ok(Reply::Settings(view)) if view.settings_notice.is_some() && !view.touch_id_unlock => TouchIdSetting::Unknown,
        Ok(Reply::Settings(view)) if view.touch_id_unlock => TouchIdSetting::On,
        Ok(Reply::Settings(_)) => TouchIdSetting::Off,
        _ => TouchIdSetting::Unknown,
    }
}

/// Whether the controller's answer to `getSettings` shows a catalogue it didn't lose, so its
/// list of known items is every item it has seen. Only then may seals of items missing from
/// that list be forgotten.
#[cfg(any(target_os = "macos", test))]
fn catalogue_intact_in(answer: &Result<Reply, ErrorReply>) -> bool {
    matches!(answer, Ok(Reply::Settings(view)) if view.settings_notice.is_none())
}

#[cfg(target_os = "macos")]
async fn touch_id_setting(client: &Client) -> TouchIdSetting {
    touch_id_setting_in(&forward(client, Command::GetSettings {}, &mut |_| {}).await)
}

/// Whether the setting allows Touch ID. Anything but a clear yes is a no.
#[cfg(target_os = "macos")]
async fn touch_id_allowed(client: &Client) -> bool {
    touch_id_setting(client).await == TouchIdSetting::On
}

/// Whether Touch ID may be used for this request. A setting turned off somewhere this app
/// didn't see forgets every seal, so no seal outlives the setting. An unknown answer (a
/// controller glitch) only says no for now: it never forgets anything.
#[cfg(target_os = "macos")]
fn follow_touch_id_setting(store: &touch_id::Store, setting: TouchIdSetting) -> bool {
    if setting == TouchIdSetting::Off {
        let _ = store.forget_all();
    }
    setting == TouchIdSetting::On
}

/// What a command does to the Touch ID seals, worked out before it's sent and done once it
/// worked.
#[cfg(target_os = "macos")]
enum TouchIdFollowUp {
    None,
    /// Seal this password once the unlock works.
    Remember(lockwell_core::Secret),
    /// Seal the new password of a sealed item (with this launcher) once the change works.
    Reseal(lockwell_core::PackageId, PathBuf, lockwell_core::Secret),
    /// Forget a sealed item's seal once its package is gone.
    Forget(lockwell_core::PackageId),
    /// Forget every seal once the setting is off.
    ForgetAll,
    /// Forget the seals of packages missing from a complete list of known items: deleted from
    /// the CLI or by recovery, or with a launcher that's gone.
    ForgetUnknown,
}

#[cfg(target_os = "macos")]
impl TouchIdFollowUp {
    async fn before(client: &Client, command: &Command, remember: bool) -> Self {
        let store = AppDirs::resolve().ok().map(|dirs| touch_id::Store::for_dirs(&dirs));
        // A catalogue that was lost lists no items, though the items still exist. Its
        // settings say so (`settings_notice`), and then nothing is swept.
        let sweep = matches!(command, Command::ListKnownItems {})
            && store.as_ref().is_some_and(touch_id::Store::any)
            && catalogue_intact_in(&forward(client, Command::GetSettings {}, &mut |_| {}).await);
        let sealed_item = |path: PathBuf| async move {
            use lockwell_controller::protocol::PathArgs;
            let store = store.as_ref().filter(|store| store.any())?;
            match forward(client, Command::InspectItem(PathArgs { path }), &mut |_| {}).await {
                Ok(Reply::Item(item)) if store.enrolled(&item.package_id) => Some((item.package_id, item.launcher)),
                _ => None,
            }
        };
        match command {
            Command::OpenProtectedItem(OpenArgs { password: Some(password), .. }) if remember => {
                if touch_id_allowed(client).await {
                    Self::Remember(password.duplicate())
                } else {
                    Self::None
                }
            }
            Command::ChangePassword(args) => match sealed_item(args.path.clone()).await {
                Some((package, launcher)) => Self::Reseal(package, launcher, args.new.duplicate()),
                None => Self::None,
            },
            Command::RemoveProtection(args) if args.delete_package => {
                sealed_item(args.path.clone()).await.map_or(Self::None, |(package, _)| Self::Forget(package))
            }
            Command::UpdateSettings(update) if update.touch_id_unlock == Some(false) => Self::ForgetAll,
            Command::ListKnownItems {} if sweep => Self::ForgetUnknown,
            _ => Self::None,
        }
    }

    async fn after(self, result: &Result<Reply, ErrorReply>) {
        let Some(store) = AppDirs::resolve().ok().map(|dirs| touch_id::Store::for_dirs(&dirs)) else { return };
        match (self, result) {
            (Self::Remember(password), Ok(Reply::Unlocked { session })) => {
                let package = session.package_id;
                let launcher = session.launcher.clone();
                let name = session.display_name.clone();
                let sealed =
                    tauri::async_runtime::spawn_blocking(move || match touch_id::Helper::beside_this_program() {
                        Some(helper) => {
                            let key_file = touch_id::key_file_digest(&launcher, &package);
                            helper.remember(&store, &package, &password, key_file)
                        }
                        None => Err(LwError::new(
                            ErrorCode::DependencyMissing,
                            "Lockwell's Touch ID helper isn't installed",
                        )),
                    })
                    .await;
                let failure = match sealed {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.message),
                    Err(_) => Some("the helper stopped".to_owned()),
                };
                if let Some(detail) = failure {
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        rfd::MessageDialog::new()
                            .set_title(LOCKED_TITLE)
                            .set_description(format!(
                                "{name} is unlocked, but Touch ID couldn't be set up for it ({detail}). Lockwell asks for its password next time."
                            ))
                            .set_buttons(rfd::MessageButtons::Ok)
                            .set_level(rfd::MessageLevel::Warning)
                            .show();
                    })
                    .await;
                }
            }
            (Self::Reseal(package, launcher, password), Ok(Reply::PasswordChanged(_))) => {
                let resealed = tauri::async_runtime::spawn_blocking(move || {
                    let outcome = match touch_id::Helper::beside_this_program() {
                        Some(helper) => {
                            let key_file = touch_id::key_file_digest(&launcher, &package);
                            helper.remember(&store, &package, &password, key_file)
                        }
                        None => Err(LwError::internal("no Touch ID helper")),
                    };
                    // A seal of the old password is no use: forget it if the new one can't be sealed.
                    if outcome.is_err() {
                        let _ = store.forget(&package);
                    }
                })
                .await;
                let _ = resealed;
            }
            (Self::Forget(package), Ok(_)) => {
                let _ = store.forget(&package);
            }
            (Self::ForgetAll, Ok(_)) => {
                let _ = store.forget_all();
            }
            // Only a list that wasn't cut says which packages are known.
            (Self::ForgetUnknown, Ok(Reply::KnownItems { items, truncated: false })) => {
                let _ = store.forget_except(&items.iter().map(|item| item.package_id).collect());
            }
            _ => {}
        }
    }
}

#[tauri::command]
async fn open_dialog(app: AppHandle, action: String, path: PathBuf) -> Result<(), ErrorReply> {
    // Building the route can read folders on a share (long names), so not on the async runtime.
    let route = tauri::async_runtime::spawn_blocking(move || Route::from_path(&action, path))
        .await
        .map_err(|_| ErrorReply::from(LwError::internal("couldn't open the Lockwell dialog")))?;
    show(&app, route).map_err(|_| ErrorReply::from(LwError::internal("couldn't open the Lockwell dialog")))
}

#[tauri::command]
async fn open_recovery(app: AppHandle) -> Result<(), ErrorReply> {
    show(&app, Route::Recovery).map_err(|_| ErrorReply::from(LwError::internal("couldn't open recovery")))
}

#[tauri::command]
fn close_dialog(window: WebviewWindow) -> Result<(), ErrorReply> {
    window.close().map_err(|_| ErrorReply::from(LwError::internal("couldn't close the Lockwell dialog")))
}

/// Work in the program's own folder. Windows keeps a program's working folder in use, so the
/// folder the app was started from, or the one a file dialog last showed, couldn't be renamed
/// or locked while the app is open. Relative paths in the arguments are resolved before this.
fn leave_start_folder() {
    let folder = std::env::current_exe().ok().and_then(|exe| Some(exe.parent()?.to_path_buf()));
    if let Some(Err(error)) = folder.map(std::env::set_current_dir) {
        eprintln!("Lockwell keeps the folder it was started from in use: {error}");
    }
}

#[tauri::command]
async fn choose_folder() -> Option<PathBuf> {
    tauri::async_runtime::spawn_blocking(|| {
        let chosen = rfd::FileDialog::new().set_title("Select a folder to protect").pick_folder();
        // On Windows the dialog makes the folder it shows the working folder.
        leave_start_folder();
        chosen
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn choose_file() -> Option<PathBuf> {
    tauri::async_runtime::spawn_blocking(|| {
        let chosen = rfd::FileDialog::new().set_title("Select a file to protect").pick_file();
        leave_start_folder();
        chosen
    })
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
/// with 1 OK button. Returns once it's closed. The lock after sleep has no window, so it
/// never shows this. The window counts as busy meanwhile, so a repeated request doesn't run its
/// page again under the message box.
#[tauri::command]
async fn show_locked(window: WebviewWindow, display_name: String) -> Result<(), ErrorReply> {
    let _busy = BusyWindow::start(window.app_handle(), window.label()).ok();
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

/// The source code of this exact version: its release tag on GitHub.
const SOURCE_URL: &str = concat!("https://github.com/abiodunt97/lockwell/tree/v", env!("CARGO_PKG_VERSION"));
/// The licence Lockwell is under: the GNU AGPL, version 3 or any later version.
const LICENCE_URL: &str = "https://www.gnu.org/licenses/agpl-3.0.html";

/// What the About section in Settings shows, as the AGPL asks of a program with a window:
/// the version and where its source code is. The page shows the copyright, licence and
/// no-warranty lines itself.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct About {
    version: &'static str,
    source: &'static str,
}

#[tauri::command]
fn about() -> About {
    About { version: env!("CARGO_PKG_VERSION"), source: SOURCE_URL }
}

/// The address for each page the About section links to. The page names 1 of these and
/// never passes an address of its own.
fn web_page(page: &str) -> Option<&'static str> {
    match page {
        "licence" => Some(LICENCE_URL),
        "source" => Some(SOURCE_URL),
        _ => None,
    }
}

/// Open the licence or the source code in the default browser.
#[tauri::command]
async fn open_web_page(page: String) -> Result<(), ErrorReply> {
    let url = web_page(&page)
        .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "that page isn't one Lockwell links to"))?;
    tauri::async_runtime::spawn_blocking(move || lockwell_platform::open_web_page(url))
        .await
        .map_err(|_| ErrorReply::from(LwError::internal("opening the page stopped")))?
        .map_err(ErrorReply::from)
}

/// Documents macOS asks this app to open, for example on a double-click in Finder. They
/// arrive as an event, not as arguments, and on a cold launch they can arrive before the app
/// is ready to show windows (plan section 9.2).
#[cfg(target_os = "macos")]
#[derive(Default)]
struct OpenedDocuments {
    /// `setup` has run, so windows can be shown.
    ready: bool,
    /// Requests that came before that.
    pending: Vec<(Route, Origin)>,
    /// At least 1 request came, so a launch to open a document doesn't show the main window too.
    any: bool,
}

/// How long a launch without arguments waits for Finder's open request before it shows the
/// main window. Finder sends it right after the launch.
#[cfg(target_os = "macos")]
const OPEN_REQUEST_WAIT: Duration = Duration::from_millis(500);

/// The window for each URL macOS asks this app to open: a document's prompt (Finder, or
/// `open`), or a request from the Finder extension ([`finder_request_route`]), which any
/// program can send too. Anything else is an invalid request.
#[cfg(any(target_os = "macos", test))]
fn opened_routes(urls: &[tauri::Url]) -> Vec<(Route, Origin)> {
    urls.iter()
        .map(|url| match url.to_file_path() {
            Ok(path) if url.scheme() == "file" => (Route::from_path("open", path), Origin::App),
            _ => (finder_request_route(url), Origin::Url),
        })
        .collect()
}

/// A request from Lockwell's Finder extension, `lockwell://<verb>?path=<absolute path>`
/// (`native/macos-finder/LockwellMenu.swift`), as the same route the verb and path would give
/// as arguments. Only the extension's verbs, exactly 1 `path` and nothing else in the URL:
/// any other program, a web page included, can open such a URL too. Every route opens a
/// dialog, and only Lock acts without a password, as it does from Explorer. Change password
/// isn't 1 of the extension's verbs: it's in the main window.
#[cfg(any(target_os = "macos", test))]
fn finder_request_route(url: &tauri::Url) -> Route {
    use lockwell_platform::assoc::{FINDER_VERBS, MACOS_URL_SCHEME};
    let plain = url.scheme() == MACOS_URL_SCHEME
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.fragment().is_none()
        && matches!(url.path(), "" | "/");
    let Some(verb) = url.host_str().filter(|verb| plain && FINDER_VERBS.contains(verb)) else {
        return Route::Invalid;
    };
    let pairs: Vec<_> = url.query_pairs().collect();
    match pairs.as_slice() {
        [(key, path)] if key == "path" => Route::from_path(verb, PathBuf::from(path.as_ref())),
        _ => Route::Invalid,
    }
}

/// `setup` on macOS: show the requests that came early. A launch without arguments shows the
/// main window, unless Finder asks to open a document within [`OPEN_REQUEST_WAIT`].
#[cfg(target_os = "macos")]
fn setup_opened_documents(app: &AppHandle, route: Route) -> tauri::Result<()> {
    let (pending, any) = {
        let documents = app.state::<Mutex<OpenedDocuments>>();
        let mut documents = locked(&documents);
        documents.ready = true;
        (std::mem::take(&mut documents.pending), documents.any)
    };
    for (early, origin) in pending {
        show_from(app, early, origin)?;
    }
    if route != Route::Manage {
        return show(app, route);
    }
    if !any {
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(OPEN_REQUEST_WAIT);
            if !locked(&app.state::<Mutex<OpenedDocuments>>()).any {
                let _ = show(&app, Route::Manage);
            }
        });
    }
    Ok(())
}

/// `RunEvent::Opened` on macOS: show each document's prompt now, or keep it for `setup`.
#[cfg(target_os = "macos")]
fn documents_opened(app: &AppHandle, urls: &[tauri::Url]) {
    let routes = opened_routes(urls);
    {
        let documents = app.state::<Mutex<OpenedDocuments>>();
        let mut documents = locked(&documents);
        documents.any = true;
        if !documents.ready {
            documents.pending.extend(routes);
            return;
        }
    }
    for (route, origin) in routes {
        let _ = show_from(app, route, origin);
    }
}

/// The window a later launch asks for, handed over by [`single_instance`].
#[cfg(any(target_os = "macos", windows))]
fn launch_route(launch: &single_instance::Launch) -> Route {
    match &launch.args {
        Some(args) => Route::from_args(args, &launch.cwd),
        None => Route::Invalid,
    }
}

/// macOS and Windows: become the app's first launch, or hand this launch to the running app.
/// `None` when it was handed over, so this process ends.
#[cfg(any(target_os = "macos", windows))]
fn single_instance_start() -> Option<Option<lockwell_controller::transport::Listener>> {
    let endpoint = match AppDirs::resolve().and_then(|dirs| single_instance::endpoint(&dirs)) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("Lockwell runs without the single-instance check: {error}");
            return Some(None);
        }
    };
    let launch = single_instance::Launch::this();
    match tauri::async_runtime::block_on(single_instance::start(&endpoint, &launch)) {
        single_instance::Start::First(listener) => Some(Some(listener)),
        single_instance::Start::HandedOver => None,
        single_instance::Start::Alone => Some(None),
    }
}

/// `lockwell-desktop register-shell` and `lockwell-desktop unregister-shell` do what the
/// launcher's commands of the same names do, for this program and without a console window.
/// The Windows installer runs them: it runs as administrator itself, which Lockwell refuses,
/// so it starts them as the signed-in user. `None` for every other start.
#[cfg(windows)]
fn shell_registration(args: &[std::ffi::OsString]) -> Option<LwResult<()>> {
    let [verb] = args else {
        return None;
    };
    match verb.to_str()? {
        "register-shell" => Some(
            std::env::current_exe()
                .map_err(|error| {
                    LwError::from_io(ErrorCode::InvalidSelection, "locating the app for shell registration", &error)
                })
                .and_then(|exe| lockwell_platform::registry::register_for_current_user(&exe)),
        ),
        "unregister-shell" => Some(lockwell_platform::registry::unregister_for_current_user()),
        _ => None,
    }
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
    #[cfg(windows)]
    if let Some(result) = shell_registration(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        if let Err(error) = result {
            rfd::MessageDialog::new()
                .set_title("Lockwell")
                .set_description(format!("Lockwell couldn't change its entries in File Explorer. {}", error.message))
                .set_buttons(rfd::MessageButtons::Ok)
                .set_level(rfd::MessageLevel::Warning)
                .show();
        }
        return;
    }
    // macOS and Windows: a later launch hands its request to the first one and ends here.
    #[cfg(any(target_os = "macos", windows))]
    let Some(first_launch) = single_instance_start() else {
        return;
    };
    let builder =
        tauri::Builder::default().manage(Mutex::new(Windows::default())).manage(Mutex::new(PasswordDelays::default()));
    #[cfg(target_os = "macos")]
    let builder = builder.manage(Mutex::new(OpenedDocuments::default()));
    // Linux: the plugin talks over the user's own D-Bus session bus.
    #[cfg(not(any(target_os = "macos", windows)))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
        let app = app.clone();
        // The route reads the folders on the way (long names), so not on the caller's thread.
        tauri::async_runtime::spawn_blocking(move || {
            let route = Route::from_args(args.get(1..).unwrap_or_default(), Path::new(&cwd));
            let _ = show(&app, route);
        });
    }));
    let result = builder
        .setup(move |app| {
            #[cfg(any(target_os = "macos", windows))]
            if let Some(listener) = first_launch {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(single_instance::serve(listener, move |launch| {
                    let app = handle.clone();
                    // The route reads the folders on the way (Windows long names), so not on
                    // the async runtime.
                    tauri::async_runtime::spawn_blocking(move || {
                        let _ = show(&app, launch_route(&launch));
                    });
                }));
            }
            let args: Result<Vec<_>, _> = std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect();
            let cwd = std::env::current_dir()?;
            let route = args.map_or(Route::Invalid, |args| Route::from_args(&args, &cwd));
            // Not earlier: the single-instance check before this hands the folder to the app
            // that's already running.
            leave_start_folder();
            #[cfg(target_os = "macos")]
            setup_opened_documents(app.handle(), route)?;
            #[cfg(not(target_os = "macos"))]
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
            show_locked,
            touch_id_state,
            unlock_with_touch_id,
            macfuse_status,
            install_macfuse,
            open_macfuse_settings,
            about,
            open_web_page
        ])
        .build(tauri::generate_context!());
    let app = match result {
        Ok(app) => app,
        Err(error) => {
            eprintln!("Lockwell desktop failed to start: {error}");
            return;
        }
    };
    app.run(|app, event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Opened { urls } = event {
            documents_opened(app, &urls);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app, event);
    });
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

    /// An absolute folder for fixture paths on this platform. Nothing is created there.
    fn fixtures() -> PathBuf {
        PathBuf::from(if cfg!(windows) {
            r"C:\Fixtures"
        } else {
            "/Fixtures"
        })
    }

    /// `name` in [`fixtures`], as an argument.
    fn fixture(name: &str) -> String {
        fixtures().join(name).to_string_lossy().into_owned()
    }

    fn finder_url(verb: &str, path: &str) -> tauri::Url {
        let mut url = tauri::Url::parse(&format!("lockwell://{verb}")).unwrap();
        url.query_pairs_mut().append_pair("path", path);
        url
    }

    /// Windows and macOS (by default) ignore case in names. Linux doesn't.
    const NAMES_IGNORE_CASE: bool = cfg!(any(windows, target_os = "macos"));

    fn open_with_password(path: &str) -> Command {
        Command::OpenProtectedItem(OpenArgs {
            path: path.into(),
            password: Some(secret()),
            read_only: false,
            launch: true,
            sync_edit: None,
        })
    }

    fn clear_claim() -> lockwell_controller::protocol::ClearStaleClaimArgs {
        lockwell_controller::protocol::ClearStaleClaimArgs {
            path: fixtures().join("Finance.lwfolder"),
            observed: lockwell_controller::protocol::ObservedClaim::Incomplete {},
            confirmed: true,
            interrupted_operation: Some(OperationId::new_random()),
        }
    }

    /// The app works in its own folder, so the one it was started from can be renamed and
    /// locked while it's open. (The test program's folder stands in for the app's. Every test
    /// here uses absolute paths, so the move doesn't matter to the others.)
    #[test]
    fn the_folder_the_app_was_started_from_isnt_kept_in_use() {
        let started_in = tempfile::tempdir().unwrap();
        let folder = started_in.path().join("Finance");
        std::fs::create_dir(&folder).unwrap();
        std::env::set_current_dir(&folder).unwrap();
        // As at the start: a relative argument is resolved first.
        let route = Route::from_args(&["Taxes.lwfolder".into()], &std::env::current_dir().unwrap());
        leave_start_folder();
        let program = std::env::current_exe().unwrap();
        assert_eq!(
            std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap(),
            std::fs::canonicalize(program.parent().unwrap()).unwrap()
        );
        std::fs::rename(&folder, started_in.path().join("Renamed")).expect("the folder isn't in use any more");
        let Route::Open(path) = route else { panic!("{route:?}") };
        assert!(path.is_absolute() && path.ends_with("Finance/Taxes.lwfolder"), "{}", path.display());
    }

    /// The installer's 2 commands need exactly 1 argument, spelled exactly. Everything else
    /// opens a window as before. (The 2 commands themselves change the real registration, so
    /// they aren't run here: crates/platform-api tests the registration in a test root.)
    #[test]
    fn the_about_links_go_to_fixed_pages() {
        assert_eq!(web_page("licence"), Some("https://www.gnu.org/licenses/agpl-3.0.html"));
        let source = web_page("source").unwrap();
        assert_eq!(source, format!("https://github.com/abiodunt97/lockwell/tree/v{}", env!("CARGO_PKG_VERSION")));
        assert_eq!(about().source, source);
        for page in ["", "Licence", "https://example.com", "file:///C:/Windows/notepad.exe"] {
            assert_eq!(web_page(page), None, "{page:?} isn't a page Lockwell links to");
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_the_installer_commands_skip_the_window() {
        let window = |args: &[&str]| {
            shell_registration(&args.iter().map(std::ffi::OsString::from).collect::<Vec<_>>()).is_none()
        };
        assert!(window(&[]));
        assert!(window(&["A.lwfolder"]));
        assert!(window(&["open", "A.lwfolder"]));
        assert!(window(&["register-shell", "A.lwfolder"]));
        assert!(window(&["Register-Shell"]));
        assert!(window(&["--register-shell"]));
    }

    #[test]
    fn same_item_focuses_existing_prompt_and_paths_stay_data() {
        let cwd = &fixtures();
        let raw = Route::from_args(&["A & B.LWFOLDER".into()], cwd);
        let verb = Route::from_args(&["open".into(), fixture("A & B.LWFOLDER")], cwd);
        assert!(matches!(raw, Route::Open(_)));
        assert_eq!(raw.key(), verb.key());
        let lower = Route::from_args(&["open".into(), fixture("a & b.lwfolder")], cwd);
        assert_eq!(raw.key() == lower.key(), NAMES_IGNORE_CASE);
        assert_eq!(Route::from_args(&["unknown".into(), "A.lwfolder".into()], cwd), Route::Invalid);
        assert_eq!(Route::from_args(&["A.txt".into()], cwd), Route::Invalid);
        assert_eq!(Route::from_args(&["lock".into(), "A".into()], cwd), Route::Invalid);
    }

    #[test]
    fn protected_files_have_every_route_a_folder_has() {
        let cwd = &fixtures();
        let launcher = cwd.join("Tax return.pdf.lwfile");
        assert_eq!(Route::from_args(&["Tax return.pdf.lwfile".into()], cwd), Route::Open(launcher.clone()));
        assert_eq!(
            Route::from_args(&["TAX RETURN.PDF.LWFILE".into()], cwd).key() == Route::Open(launcher.clone()).key(),
            NAMES_IGNORE_CASE
        );
        for (verb, route) in [
            ("open", Route::Open(launcher.clone())),
            ("lock", Route::Lock(launcher.clone())),
            ("change-password", Route::ChangePassword(launcher.clone())),
            ("restore", Route::Restore(launcher.clone())),
            ("claim", Route::Claim(launcher.clone())),
        ] {
            assert_eq!(Route::from_args(&[verb.into(), launcher.to_string_lossy().into_owned()], cwd), route, "{verb}");
        }
        // Explorer's "Lock file..." sends the file itself. The controller checks what it is.
        let file = cwd.join("Tax return.pdf");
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
        #[cfg(windows)]
        let spellings = [
            r"C:\Fixtures\Finance.lwfolder",
            r"c:\fixtures\FINANCE.LWFOLDER",
            r"C:/Fixtures/Finance.lwfolder",
            r"C:\Fixtures\Sub\..\Finance.lwfolder",
            r"\\?\C:\Fixtures\Finance.lwfolder",
        ];
        #[cfg(target_os = "macos")]
        let spellings = [
            "/Fixtures/Finance.lwfolder",
            "/fixtures/FINANCE.LWFOLDER",
            "/Fixtures//Finance.lwfolder",
            "/Fixtures/./Finance.lwfolder",
        ];
        #[cfg(all(unix, not(target_os = "macos")))]
        let spellings = ["/Fixtures/Finance.lwfolder", "/Fixtures//Finance.lwfolder", "/Fixtures/./Finance.lwfolder"];
        for action in ["open", "lock", "change-password", "restore", "protect-folder", "protect-file"] {
            let keys: HashSet<String> =
                spellings.iter().map(|path| Route::from_path(action, PathBuf::from(path)).key()).collect();
            assert_eq!(keys.len(), 1, "{action}: {keys:?}");
        }
        #[cfg(windows)]
        {
            assert_eq!(item_key(Path::new(r"\\?\UNC\Server\Share\A.lwfolder")), r"\\server\share\a.lwfolder");
            assert_eq!(item_key(Path::new(r"\\Server\Share\A.lwfolder")), r"\\server\share\a.lwfolder");
        }
        // `..` is never resolved on Unix: through a link it can lead somewhere else.
        #[cfg(unix)]
        assert_ne!(
            item_key(Path::new("/Fixtures/Sub/../Finance.lwfolder")),
            item_key(Path::new("/Fixtures/Finance.lwfolder"))
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_ne!(
            item_key(Path::new("/Fixtures/finance.lwfolder")),
            item_key(Path::new("/Fixtures/Finance.lwfolder"))
        );
        let path = fixtures().join("Finance.lwfolder");
        let keys: HashSet<String> = [
            Route::Open(path.clone()),
            Route::Lock(path.clone()),
            Route::ChangePassword(path.clone()),
            Route::Restore(path.clone()),
            Route::Claim(path.clone()),
            Route::Protect(path.clone()),
            Route::ProtectFile(path),
        ]
        .iter()
        .map(Route::key)
        .collect();
        assert_eq!(keys.len(), 7, "each action has its own window");
    }

    /// The page URL as each platform's webview reports it, parsed the way Tauri hands it to
    /// the navigation check. On macOS and Linux a missing form left every window blank.
    #[test]
    fn windows_open_the_app_page_on_every_platform_and_nothing_else() {
        for page in ["http://tauri.localhost/", "tauri://localhost", "tauri://localhost/index.html"] {
            let url = tauri::Url::parse(page).unwrap();
            assert!(is_app_page(url.as_str()), "{page} is reported as {url}");
        }
        for other in [
            "https://example.com/",
            "tauri://localhost.example.com",
            "tauri://localhost/other.html",
            "tauri://localhost?x=1",
            "file:///index.html",
            "http://tauri.localhost/index.html#x",
        ] {
            let url = tauri::Url::parse(other).unwrap();
            assert!(!is_app_page(url.as_str()), "{other}");
        }
    }

    /// The URLs the Finder extension sends (the same as in `native/macos-finder/tests/main.swift`)
    /// give the routes the verb and path give as arguments. Anything else is invalid.
    #[test]
    fn finder_requests_become_the_same_routes_as_arguments() {
        let folder = fixture("Tax + receipts & more =#e\u{301}.lwfolder");
        let protected_file = fixture("b.lwfile");
        let plain_folder = fixture("Finance");
        let plain_file = fixture("b.pdf");
        for (verb, path, expected) in [
            ("lock", &folder, Route::Lock(PathBuf::from(&folder))),
            ("protect-folder", &plain_folder, Route::Protect(PathBuf::from(&plain_folder))),
            ("protect-file", &plain_file, Route::ProtectFile(PathBuf::from(&plain_file))),
            ("open", &protected_file, Route::Open(PathBuf::from(&protected_file))),
            ("restore", &folder, Route::Restore(PathBuf::from(&folder))),
        ] {
            assert_eq!(finder_request_route(&finder_url(verb, path)), expected, "{verb}");
        }
        assert_eq!(finder_request_route(&finder_url("open", &plain_file)), Route::Invalid);
        assert_eq!(finder_request_route(&finder_url("change-password", &protected_file)), Route::Invalid);

        let lock = finder_url("lock", &folder);
        let query = lock.query().unwrap();
        let encoded_path = query.strip_prefix("path=").unwrap();
        for invalid in [
            format!("lockwell://auto-lock?{query}"),
            format!("lockwell://lock-warning?{query}"),
            format!("lockwell://reminder?{query}"),
            format!("lockwell://claim?{query}"),
            "lockwell://lock?path=relative.lwfolder".into(),
            format!("{lock}&{query}"),
            format!("{lock}&x=1"),
            format!("lockwell://lock?file={encoded_path}"),
            "lockwell://lock".into(),
            format!("lockwell://lock/extra?{query}"),
            format!("{lock}#x"),
            format!("lockwell://user@lock?{query}"),
            format!("lockwell://lock:8080?{query}"),
            format!("other://lock?{query}"),
            format!("https://lock/?{query}"),
        ] {
            assert_eq!(finder_request_route(&tauri::Url::parse(&invalid).unwrap()), Route::Invalid, "{invalid}");
        }
    }

    #[test]
    fn lock_gets_its_own_window_next_to_another_dialog_for_the_item() {
        let mut windows = Windows::default();
        let item = fixtures().join("Finance.lwfolder");
        let alive = |_: &str| true;
        let Placement::New(change) = windows.place(&Route::ChangePassword(item.clone()), Origin::App, alive) else {
            panic!("first dialog");
        };
        windows.opened(&change, true);
        let Placement::New(lock) = windows.place(&Route::Lock(item.clone()), Origin::App, alive) else {
            panic!("Lock must not be swallowed by the Change password dialog");
        };
        windows.opened(&lock, true);
        assert_ne!(change, lock);
        // A repeated request for the same action reuses its window, in any spelling the
        // platform treats as the same name.
        let respelled = if NAMES_IGNORE_CASE {
            fixture("FINANCE.lwfolder")
        } else {
            fixture("Finance.lwfolder")
        };
        assert_eq!(
            windows.place(&Route::Lock(PathBuf::from(respelled)), Origin::App, alive),
            Placement::Again(lock.clone())
        );
        assert_eq!(windows.window_for(&Route::ChangePassword(item.clone())), Some(change.clone()));
        // A closed window is forgotten, so the next request opens a new one.
        let Placement::New(again) = windows.place(&Route::Lock(item), Origin::App, |label| label != lock) else {
            panic!("the closed Lock window must be replaced");
        };
        assert_ne!(again, lock);
        assert_eq!(windows.window_for(&Route::Manage), None);
        assert_eq!(windows.place(&Route::Manage, Origin::App, alive), Placement::New("main".into()));
        assert_eq!(
            windows.place(&Route::Manage, Origin::App, alive),
            Placement::Existing("main".into()),
            "still opening"
        );
    }

    /// Any program, or a web page once the browser asked, can open a `lockwell://` URL. The
    /// window it opens never asks for Touch ID by itself (threat model T23). Finder's own
    /// requests and the app's windows still do.
    #[test]
    fn only_a_window_a_lockwell_url_opened_is_marked_as_such() {
        let path = fixture("Finance.lwfolder");
        let item = PathBuf::from(&path);
        let urls = [tauri::Url::from_file_path(&item).unwrap(), finder_url("open", &path)];
        assert_eq!(
            opened_routes(&urls),
            vec![(Route::Open(item.clone()), Origin::App), (Route::Open(item.clone()), Origin::Url)]
        );
        let mut windows = Windows::default();
        let alive = |_: &str| true;
        let Placement::New(by_url) = windows.place(&Route::Open(item.clone()), Origin::Url, alive) else {
            panic!("a new window")
        };
        windows.opened(&by_url, true);
        assert_eq!(windows.boot(&by_url), Boot { route: Route::Open(item.clone()), from_url: true });
        // The same request from Finder reuses that window, which still waits for a click,
        // also when its page runs again.
        assert_eq!(windows.place(&Route::Open(item.clone()), Origin::App, alive), Placement::Again(by_url.clone()));
        assert!(windows.boot(&by_url).from_url);
        let Placement::New(by_app) = windows.place(&Route::Lock(item.clone()), Origin::App, alive) else {
            panic!("a new window")
        };
        assert_eq!(windows.boot(&by_app), Boot { route: Route::Lock(item.clone()), from_url: false });
        // A window that's gone is forgotten with its origin.
        let Placement::New(again) = windows.place(&Route::Open(item.clone()), Origin::App, |label| label != by_url)
        else {
            panic!("a new window")
        };
        assert!(!windows.boot(&again).from_url);
        assert!(!windows.from_url.contains(&by_url));
        assert_eq!(windows.boot("unknown"), Boot { route: Route::Invalid, from_url: false });
    }

    /// The page reads `action`, `path` and `fromUrl` from 1 object.
    #[cfg(target_os = "macos")]
    #[test]
    fn boot_tells_the_page_the_route_and_its_origin() {
        let boot = Boot { route: Route::Open(PathBuf::from("/a/b.lwfolder")), from_url: true };
        assert_eq!(
            serde_json::to_value(&boot).unwrap(),
            serde_json::json!({ "action": "open", "path": "/a/b.lwfolder", "fromUrl": true })
        );
        let boot = Boot { route: Route::Manage, from_url: false };
        assert_eq!(serde_json::to_value(&boot).unwrap(), serde_json::json!({ "action": "manage", "fromUrl": false }));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_later_launch_gets_the_route_its_arguments_give() {
        let launch = |args: Option<&[&str]>| single_instance::Launch {
            cwd: PathBuf::from("/Users/sam"),
            args: args.map(|args| args.iter().map(|arg| (*arg).to_owned()).collect()),
        };
        assert_eq!(
            launch_route(&launch(Some(&["lock", "Finance.lwfolder"]))),
            Route::Lock(PathBuf::from("/Users/sam/Finance.lwfolder"))
        );
        // Older controllers asked for the warning before an automatic lock. There's none now.
        assert_eq!(launch_route(&launch(Some(&["auto-lock", "Finance.lwfolder"]))), Route::Invalid);
        assert_eq!(
            launch_route(&launch(Some(&["lock-warning", "Finance.lwfolder"]))),
            Route::LockWarning(PathBuf::from("/Users/sam/Finance.lwfolder"))
        );
        assert_eq!(launch_route(&launch(Some(&[]))), Route::Manage);
        assert_eq!(launch_route(&launch(None)), Route::Invalid, "arguments that weren't text");
    }

    /// Lock now asked for again when the first request found the item locked, a newer lock
    /// notice: the dialog's page runs again, unless an operation of it is running (then it's only
    /// focused, and the page itself also waits while the user types or a request is under
    /// way). The main window and recovery are only focused.
    #[test]
    fn a_repeated_request_runs_an_idle_dialog_again_and_never_a_busy_one() {
        let mut windows = Windows::default();
        let item = fixtures().join("Finance.lwfolder");
        let alive = |_: &str| true;
        for route in [
            Route::Lock(item.clone()),
            Route::LockWarning(item.clone()),
            Route::Open(item.clone()),
            Route::Claim(item.clone()),
            Route::ChangePassword(item.clone()),
        ] {
            let Placement::New(label) = windows.place(&route, Origin::App, alive) else { panic!("{route:?}") };
            assert_eq!(windows.place(&route, Origin::App, alive), Placement::Existing(label.clone()), "still opening");
            windows.opened(&label, true);
            assert_eq!(windows.place(&route, Origin::App, alive), Placement::Again(label.clone()), "{route:?}");
            assert!(windows.start_busy(&label));
            assert_eq!(windows.place(&route, Origin::App, alive), Placement::Existing(label.clone()), "busy");
            windows.end_busy(&label);
            assert_eq!(windows.place(&route, Origin::App, alive), Placement::Again(label), "{route:?}");
        }
        for route in [Route::Manage, Route::Recovery, Route::Invalid] {
            let Placement::New(label) = windows.place(&route, Origin::App, alive) else { panic!("{route:?}") };
            windows.opened(&label, true);
            assert_eq!(windows.place(&route, Origin::App, alive), Placement::Existing(label), "{route:?}");
        }
        assert!(AGAIN_SCRIPT.contains("lockwellAgain"));
        assert!(include_str!("../../src/main.ts").contains("Reflect.set(window, 'lockwellAgain'"));
    }

    /// Once a `lockwell://` URL asked for a window, its page waits for a click before Touch
    /// ID or before reopening an unlocked item, however often it runs again.
    #[test]
    fn a_window_a_url_asked_for_counts_as_opened_by_a_url_until_it_closes() {
        let mut windows = Windows::default();
        let item = fixtures().join("Finance.lwfolder");
        let alive = |_: &str| true;
        let Placement::New(label) = windows.place(&Route::Open(item.clone()), Origin::App, alive) else {
            panic!("a new window")
        };
        windows.opened(&label, true);
        assert!(!windows.boot(&label).from_url);
        assert_eq!(windows.place(&Route::Open(item.clone()), Origin::Url, alive), Placement::Again(label.clone()));
        assert!(windows.boot(&label).from_url, "the page runs again as a URL's");
        assert_eq!(windows.place(&Route::Open(item.clone()), Origin::App, alive), Placement::Again(label.clone()));
        assert!(windows.boot(&label).from_url, "a later request from Finder doesn't undo that");
        let Placement::New(again) = windows.place(&Route::Open(item), Origin::App, |other| other != label) else {
            panic!("the closed window is replaced")
        };
        assert!(!windows.boot(&again).from_url);
    }

    #[test]
    fn a_window_that_failed_to_open_is_forgotten() {
        let mut windows = Windows::default();
        let route = Route::Recovery;
        let Placement::New(label) = windows.place(&route, Origin::App, |_| false) else { panic!("new window") };
        windows.opened(&label, false);
        assert_eq!(windows.window_for(&route), None);
        assert!(matches!(windows.place(&route, Origin::App, |_| false), Placement::New(_)));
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
        assert!(needs_busy_guard(&Command::ClearStaleClaim(clear_claim())));
        assert!(needs_busy_guard(&Command::ClearConversionClaim(clear_claim())));
        assert!(!needs_busy_guard(&Command::InspectClaim(PathArgs { path: path() })));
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
            Command::ListLockNotices {},
            Command::DismissLockNotice(lockwell_controller::protocol::DismissLockNoticeArgs {
                package_id: lockwell_core::PackageId::new_random(),
                at_unix: 1_700_000_000,
            }),
            Command::InspectClaim(PathArgs { path: path() }),
            Command::ClearStaleClaim(clear_claim()),
            Command::InspectConversionClaim(PathArgs { path: path() }),
            Command::ClearConversionClaim(clear_claim()),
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
        delays.record(
            &launcher,
            &Ok(Reply::Locked { session_id: SessionId::new_random(), failed_writes: 0, claim_taken_over: false }),
            start,
        );
        assert_eq!(delays.wait_before(&launcher, start), Duration::ZERO);
    }

    #[test]
    fn the_delay_counts_per_launcher_for_every_password_command() {
        let spelled = |path: &str| password_target(&open_with_password(path));
        #[cfg(windows)]
        assert_eq!(spelled(r"C:\Fixtures\Finance.lwfolder"), spelled(r"c:/fixtures/FINANCE.lwfolder"));
        #[cfg(target_os = "macos")]
        assert_eq!(spelled("/Fixtures/Finance.lwfolder"), spelled("/fixtures//FINANCE.lwfolder"));
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(spelled("/Fixtures/Finance.lwfolder"), spelled("/Fixtures//Finance.lwfolder"));
        let path = || fixtures().join("Finance.lwfolder");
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
            skip_damaged: true,
        });
        assert_eq!(password_target(&change), spelled(&fixture("Finance.lwfolder")));
        assert_eq!(password_target(&restore), spelled(&fixture("Finance.lwfolder")));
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
        const COMMANDS: [&str; 16] = [
            "boot",
            "controller",
            "open_dialog",
            "open_recovery",
            "close_dialog",
            "choose_folder",
            "choose_file",
            "diagnostics",
            "show_locked",
            "touch_id_state",
            "unlock_with_touch_id",
            "macfuse_status",
            "install_macfuse",
            "open_macfuse_settings",
            "about",
            "open_web_page",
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
    fn only_a_clear_answer_says_whether_touch_id_is_on() {
        use lockwell_controller::protocol::SettingsView;
        let settings = |on| Ok(Reply::Settings(SettingsView { touch_id_unlock: on, ..SettingsView::default() }));
        assert_eq!(touch_id_setting_in(&settings(true)), TouchIdSetting::On);
        assert_eq!(touch_id_setting_in(&settings(false)), TouchIdSetting::Off);
        let lost = Ok(Reply::Settings(SettingsView {
            touch_id_unlock: false,
            settings_notice: Some("Lockwell's settings were lost".into()),
            ..SettingsView::default()
        }));
        assert_eq!(touch_id_setting_in(&lost), TouchIdSetting::Unknown, "lost settings forget no seal");
        // Saved on since the loss: the notice can stay until the controller restarts.
        let saved_on = Ok(Reply::Settings(SettingsView {
            touch_id_unlock: true,
            settings_notice: Some("Lockwell's settings were lost".into()),
            ..SettingsView::default()
        }));
        assert_eq!(touch_id_setting_in(&saved_on), TouchIdSetting::On);
        // But a lost catalogue's item list is never used to forget seals, whatever the setting.
        assert!(!catalogue_intact_in(&lost));
        assert!(!catalogue_intact_in(&saved_on));
        assert!(catalogue_intact_in(&settings(true)));
        assert!(!catalogue_intact_in(&Err(ErrorReply::new(ErrorCode::ItemBusy, "the controller is busy"))));
        for unknown in [
            Err(ErrorReply::new(ErrorCode::ItemBusy, "the controller is busy")),
            Err(ErrorReply::new(ErrorCode::DependencyMissing, "the Lockwell controller isn't running")),
            Ok(Reply::ShuttingDown {}),
        ] {
            assert_eq!(touch_id_setting_in(&unknown), TouchIdSetting::Unknown, "{unknown:?}");
        }
    }

    /// A passing controller glitch used to forget every seal: only a clear "off" does.
    #[cfg(target_os = "macos")]
    #[test]
    fn seals_are_forgotten_only_when_the_controller_says_the_setting_is_off() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let store = touch_id::Store::for_dirs(&dirs);
        let package = lockwell_core::PackageId::new_random();
        let seal = dirs.data_dir.join("touch-id").join(format!("{}.json", package.to_canonical()));
        std::fs::create_dir_all(seal.parent().unwrap()).unwrap();
        std::fs::write(&seal, b"{}").unwrap();
        assert!(store.enrolled(&package));
        assert!(!follow_touch_id_setting(&store, TouchIdSetting::Unknown), "not allowed for now");
        assert!(store.enrolled(&package), "an unknown answer forgets nothing");
        assert!(follow_touch_id_setting(&store, TouchIdSetting::On));
        assert!(store.enrolled(&package));
        assert!(!follow_touch_id_setting(&store, TouchIdSetting::Off));
        assert!(!store.enrolled(&package), "a clear off forgets every seal");
    }

    /// The system prompt reads "Lockwell is trying to unlock “Finance”."
    #[test]
    fn the_touch_id_prompt_names_the_item_on_1_line() {
        assert_eq!(touch_id_reason("Finance"), "unlock \u{201c}Finance\u{201d}");
        assert_eq!(touch_id_reason("Tax\r\n2026"), "unlock \u{201c}Tax  2026\u{201d}");
        assert_eq!(touch_id_reason(" \t "), "unlock an item");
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

    /// A temp folder whose socket path fits: on Unix a socket path has at most 103 bytes, and
    /// the macOS temp folder leaves too little room for the endpoint's 32-character suffix.
    fn ipc_tempdir() -> tempfile::TempDir {
        #[cfg(unix)]
        return tempfile::Builder::new().prefix("lw").tempdir_in("/tmp").unwrap();
        #[cfg(not(unix))]
        return tempfile::tempdir().unwrap();
    }

    fn endpoint(temp: &Path) -> Endpoint {
        let dirs = AppDirs::under_base(temp).unwrap();
        let suffix = OperationId::new_random().to_canonical().replace('-', "");
        Endpoint::for_user_with_suffix(&dirs, &suffix).unwrap()
    }

    #[tokio::test]
    async fn desktop_forwards_password_free_open_and_preserves_dependency_error() {
        let temp = ipc_tempdir();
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
        let temp = ipc_tempdir();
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
