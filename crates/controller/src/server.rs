//! The controller's request loop.
//!
//! Every connection carries 1 request. Commands run under a shared gate, `shutdown` takes
//! it exclusively, so the controller never exits while a command runs. The idle lock runs
//! every [`IDLE_CHECK_INTERVAL`] under the shared gate too, so a long operation on one item
//! never holds back the inactivity lock of another. It only ever asks for a graceful lock.
//!
//! At most [`MAX_CONNECTIONS`] requests run at a time. A connection beyond that gets
//! `ITEM_BUSY` for its request, which then never ran, so the client can simply retry.
//!
//! Plan 1.1: the controller lives only while it's needed. After [`IDLE_EXIT_AFTER`] with no
//! unlocked session, no running operation and no connected client it exits by itself. It
//! never exits while a session is unlocked, even one that a lock attempt left unlocked.
//! The CLI starts it again on demand.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use lockwell_core::{APP_VERSION, ErrorCode, LwError, LwResult, OperationId, Progress, ProgressSink};
use tokio::sync::{Notify, RwLock, Semaphore, watch};
use tokio::time::Instant;

use crate::backend::{Backend, RunningOperation};
use crate::catalogue::Catalogue;
use crate::framing::{FRAME_TIMEOUT, FrameError, read_frame, write_frame};
use crate::protocol::{
    Command, DecodeError, ErrorReply, Event, LongOperation, MAX_LIST_BYTES, MAX_LIST_ENTRIES, MAX_UNREADABLE_ENTRIES,
    PROTOCOL_VERSION, Reply, ServerFrame, ServerMessage, SettingsView, decode_request, request_id, truncate_to_fit,
};
use crate::transport::{Connection, Endpoint, Listener};

/// How often the controller looks for idle sessions.
pub const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Most connections (and idle checks) handled at the same time.
pub const MAX_CONNECTIONS: usize = 32;
/// The controller exits after this long without sessions, operations or clients. It's
/// checked with the idle lock, so the exit comes up to [`IDLE_CHECK_INTERVAL`] later.
pub const IDLE_EXIT_AFTER: Duration = Duration::from_secs(10 * 60);
/// Pause after a failed accept before the next one.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(250);
/// How long `shutdown` waits for short requests and an idle check to end.
const SHUTDOWN_GATE_WAIT: Duration = Duration::from_secs(5);
/// Time limit for reading a refused request and for writing its `ITEM_BUSY` answer.
const REFUSAL_WAIT: Duration = Duration::from_secs(1);

/// Time limits of the request loop. Tests shorten them.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Wait for a request on a new connection, and for each frame once it started.
    frame: Duration,
    idle_check: Duration,
    accept_retry: Duration,
    idle_exit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            frame: FRAME_TIMEOUT,
            idle_check: IDLE_CHECK_INTERVAL,
            accept_retry: ACCEPT_RETRY_DELAY,
            idle_exit: IDLE_EXIT_AFTER,
        }
    }
}

/// Where connections come from. The real one is the identity-checked [`Listener`].
trait Accept: Send {
    fn accept(&mut self) -> impl std::future::Future<Output = LwResult<Connection>> + Send;
}

impl Accept for Listener {
    async fn accept(&mut self) -> LwResult<Connection> {
        Listener::accept(self).await
    }
}

/// Bind the endpoint and answer requests until a `shutdown` succeeds or the controller
/// has been idle for [`IDLE_EXIT_AFTER`]. Fails at once when the endpoint is taken
/// (`ITEM_BUSY`). A failed accept is logged and retried, because unlocked sessions need
/// the controller.
pub async fn serve(endpoint: &Endpoint, backend: Arc<dyn Backend>, catalogue: Arc<Catalogue>) -> LwResult<()> {
    let listener = Listener::bind(endpoint)?;
    serve_with(listener, backend, catalogue, Timing::default()).await
}

async fn serve_with(
    mut listener: impl Accept,
    backend: Arc<dyn Backend>,
    catalogue: Arc<Catalogue>,
    timing: Timing,
) -> LwResult<()> {
    let state = Arc::new(State {
        backend,
        catalogue,
        gate: RwLock::new(()),
        shutting_down: AtomicBool::new(false),
        idle_check_running: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
        stopped: Notify::new(),
        timing,
    });
    let slots = Slots {
        connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        // Refusals run on their own tasks too, up to this many. Past that they're answered
        // in the loop, which waits at most twice REFUSAL_WAIT for each.
        refusals: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
    };
    let mut tick = tokio::time::interval(timing.idle_check);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut idle_since = Instant::now();
    loop {
        tokio::select! {
            _ = state.stopped.notified() => {
                tracing::info!("the controller stops after a shutdown request");
                return Ok(());
            }
            _ = tick.tick() => {
                if let Ok(permit) = slots.connections.clone().try_acquire_owned() {
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        run_idle_check(&state).await;
                    });
                }
                if state.busy() {
                    idle_since = Instant::now();
                } else if idle_since.elapsed() >= timing.idle_exit
                    && let Ok(gate) = state.gate.try_write()
                    && !state.busy()
                {
                    // Under the exclusive gate no command can start. A client that connected
                    // a moment ago is still served instead of being cut off.
                    match tokio::time::timeout(Duration::ZERO, listener.accept()).await {
                        Err(_) => {
                            state.shutting_down.store(true, Ordering::Release);
                            tracing::info!(
                                idle_secs = idle_since.elapsed().as_secs(),
                                "no unlocked item, operation or client for a while, so the controller exits"
                            );
                            return Ok(());
                        }
                        Ok(result) => {
                            drop(gate);
                            idle_since = Instant::now();
                            dispatch(result, &state, &slots).await;
                        }
                    }
                }
            }
            result = listener.accept() => {
                idle_since = Instant::now();
                dispatch(result, &state, &slots).await;
            }
        }
    }
}

/// The request slots and the refusal slots.
struct Slots {
    connections: Arc<Semaphore>,
    refusals: Arc<Semaphore>,
}

/// Start serving an accepted connection: in a free slot, or refused with `ITEM_BUSY`.
async fn dispatch(result: LwResult<Connection>, state: &Arc<State>, slots: &Slots) {
    let connection = match result {
        Ok(connection) => connection,
        Err(error) => {
            tracing::warn!(code = %error.code, "accepting a controller connection failed, retrying");
            tokio::time::sleep(state.timing.accept_retry).await;
            return;
        }
    };
    let client = ClientGuard::new(state);
    if let Ok(permit) = slots.connections.clone().try_acquire_owned() {
        let state = Arc::clone(state);
        tokio::spawn(async move {
            let _permit = permit;
            let _client = client;
            handle(connection, state).await;
        });
    } else if let Ok(permit) = slots.refusals.clone().try_acquire_owned() {
        tokio::spawn(async move {
            let _permit = permit;
            let _client = client;
            refuse_busy(connection).await;
        });
    } else {
        refuse_busy(connection).await;
    }
}

/// Counts a connected client from its accept until its connection is done.
struct ClientGuard(Arc<State>);

impl ClientGuard {
    fn new(state: &Arc<State>) -> Self {
        state.clients.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(state))
    }
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Answer a connection that came while every slot was taken: read its request, so the
/// answer carries its ID, and reply `ITEM_BUSY` without running anything. The short time
/// limits keep a client that sends nothing from holding up the refusal.
async fn refuse_busy(mut stream: Connection) {
    let Ok(bytes) = read_frame(&mut stream, Some(REFUSAL_WAIT), REFUSAL_WAIT).await else {
        return;
    };
    let Some(id) = request_id(&bytes) else {
        return;
    };
    drop(bytes);
    let error = ErrorReply::new(
        ErrorCode::ItemBusy,
        format!(
            "the controller is already handling {MAX_CONNECTIONS} requests. Nothing was run. Try again in a moment"
        ),
    );
    let _ = write_frame(&mut stream, &ServerFrame::new(id, final_message(Err(error))), REFUSAL_WAIT).await;
}

/// 1 idle check at a time, never during shutdown, next to any other command.
async fn run_idle_check(state: &State) {
    let Ok(_gate) = state.gate.try_read() else {
        return;
    };
    if state.shutting_down.load(Ordering::Acquire) || state.idle_check_running.swap(true, Ordering::AcqRel) {
        return;
    }
    let backend = Arc::clone(&state.backend);
    let catalogue = Arc::clone(&state.catalogue);
    let _ = tokio::task::spawn_blocking(move || {
        backend.maintain_claims();
        lock_idle(backend.as_ref(), &catalogue);
    })
    .await;
    state.idle_check_running.store(false, Ordering::Release);
}

struct State {
    backend: Arc<dyn Backend>,
    catalogue: Arc<Catalogue>,
    gate: RwLock<()>,
    shutting_down: AtomicBool,
    idle_check_running: AtomicBool,
    /// Connections accepted and not done yet, refused ones included.
    clients: AtomicUsize,
    stopped: Notify,
    timing: Timing,
}

impl State {
    /// Something needs the controller: a session (unlocked or being locked), a running
    /// operation or a connected client.
    fn busy(&self) -> bool {
        self.clients.load(Ordering::Acquire) > 0
            || !self.backend.session_activity().is_empty()
            || !self.backend.operations().running().is_empty()
    }
}

async fn handle(mut stream: Connection, state: Arc<State>) {
    let frame_timeout = state.timing.frame;
    let Ok(bytes) = read_frame(&mut stream, Some(frame_timeout), frame_timeout).await else {
        return;
    };
    let request = match decode_request(&bytes) {
        Ok(request) => request,
        Err(DecodeError::Malformed(_)) => return,
        Err(DecodeError::Rejected { id, error }) => {
            let _ = send(&mut stream, id, ServerMessage::Error(error)).await;
            return;
        }
    };
    drop(bytes);
    let id = request.id;
    if matches!(request.command, Command::Shutdown {}) {
        let reply = shutdown(&state).await;
        let stopped = matches!(&reply, Ok(Reply::ShuttingDown {}));
        let _ = send(&mut stream, id, final_message(reply)).await;
        if stopped {
            state.stopped.notify_one();
        }
        return;
    }
    let _gate = state.gate.read().await;
    if state.shutting_down.load(Ordering::Acquire) {
        let _ = send(
            &mut stream,
            id,
            final_message(Err(ErrorReply::new(ErrorCode::ItemBusy, "the controller is shutting down"))),
        )
        .await;
        return;
    }
    let result = match long_kind(&request.command) {
        Some(kind) => run_long(&mut stream, id, &state, request.command, kind).await,
        None => {
            let backend = Arc::clone(&state.backend);
            let catalogue = Arc::clone(&state.catalogue);
            tokio::task::spawn_blocking(move || immediate(backend.as_ref(), &catalogue, request.command))
                .await
                .map_err(|_| ErrorReply::new(ErrorCode::Internal, "the controller command stopped unexpectedly"))
                .and_then(|result| result.map_err(ErrorReply::from))
        }
    };
    if matches!(send(&mut stream, id, final_message(result)).await, Err(FrameError::Oversize(_))) {
        let _ = send(
            &mut stream,
            id,
            final_message(Err(ErrorReply::new(
                ErrorCode::UnsupportedFormat,
                "the controller result exceeds the frame limit",
            ))),
        )
        .await;
    }
}

/// The exclusive gate for shutdown. Short requests and idle checks are waited for, up to
/// [`SHUTDOWN_GATE_WAIT`]. Running long operations refuse it at once.
async fn shutdown_gate(state: &State) -> Result<tokio::sync::RwLockWriteGuard<'_, ()>, ErrorReply> {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GATE_WAIT;
    loop {
        if let Ok(gate) = state.gate.try_write() {
            return Ok(gate);
        }
        let running: Vec<OperationId> = state.backend.operations().running().into_iter().map(|(id, _)| id).collect();
        if !running.is_empty() || tokio::time::Instant::now() >= deadline {
            let message = if running.is_empty() {
                "finish active controller requests before shutting down".to_owned()
            } else {
                format!("{} long operation(s) still running. Wait for them or cancel them first", running.len())
            };
            let mut error = ErrorReply::new(ErrorCode::ItemBusy, message);
            error.running_operations = running;
            return Err(error);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn shutdown(state: &State) -> Result<Reply, ErrorReply> {
    let _gate = shutdown_gate(state).await?;
    if state.shutting_down.load(Ordering::Acquire) {
        return Ok(Reply::ShuttingDown {});
    }
    let backend = Arc::clone(&state.backend);
    let result = tokio::task::spawn_blocking(move || backend.lock_all_unattended())
        .await
        .map_err(|_| ErrorReply::new(ErrorCode::Internal, "the controller could not finish locking its sessions"))?;
    if !result.still_unlocked.is_empty() {
        let names: Vec<String> =
            result.still_unlocked.iter().map(|item| format!("{} ({})", item.display_name, item.code)).collect();
        let mut error = ErrorReply::new(
            ErrorCode::ItemBusy,
            format!("these items are still unlocked, so the controller keeps running: {}", names.join(", ")),
        );
        error.still_unlocked = result.still_unlocked;
        return Err(error);
    }
    state.shutting_down.store(true, Ordering::Release);
    Ok(Reply::ShuttingDown {})
}

async fn run_long(
    stream: &mut Connection,
    id: u64,
    state: &State,
    command: Command,
    kind: LongOperation,
) -> Result<Reply, ErrorReply> {
    let operation = state.backend.operations().begin(OperationId::new_random(), kind).map_err(ErrorReply::from)?;
    let op = operation.id;
    if send(stream, id, ServerMessage::Event(Event::OperationStarted { operation_id: op, kind })).await.is_err() {
        state.backend.operations().finish(op);
        return Err(ErrorReply::new(ErrorCode::Cancelled, "the client disconnected before the operation began"));
    }
    let backend = Arc::clone(&state.backend);
    let catalogue = Arc::clone(&state.catalogue);
    let (tx, mut rx) = watch::channel(None);
    let cancel = operation.cancel.clone();
    let task = tokio::task::spawn_blocking(move || {
        let _ = catalogue.record_operation_started(op, kind, None);
        let result = long_command(backend.as_ref(), &operation, command, &mut ChannelProgress(tx));
        let (package_id, journal_operation_id) = match &result {
            Ok(Reply::Protected(view)) => (Some(view.package_id), Some(view.journal_operation_id)),
            Ok(Reply::ProtectionRemoved(view)) => (view.package_id, Some(view.journal_operation_id)),
            Ok(Reply::PasswordChanged(view)) => (None, Some(view.journal_operation_id)),
            Ok(Reply::Recovered(view)) => (None, Some(view.journal_operation_id)),
            _ => (None, None),
        };
        let _ = catalogue.record_operation_finished(
            op,
            &crate::catalogue::OperationEnd {
                phase: if result.is_ok() { "complete" } else { "failed" },
                package_id,
                journal_operation_id,
                error: result.as_ref().err().map(|e| e.code),
            },
        );
        result
    });
    while rx.changed().await.is_ok() {
        let progress = *rx.borrow_and_update();
        if let Some(progress) = progress
            && send(stream, id, ServerMessage::Event(Event::Progress { operation_id: op, progress })).await.is_err()
        {
            cancel.cancel();
            break;
        }
    }
    let result = task.await;
    state.backend.operations().finish(op);
    result
        .map_err(|_| {
            ErrorReply::new(ErrorCode::Internal, "the controller operation stopped unexpectedly").with_operation(op)
        })?
        .map_err(|error| ErrorReply::from(error).with_operation(op))
}

struct ChannelProgress(watch::Sender<Option<Progress>>);

impl ProgressSink for ChannelProgress {
    fn report(&mut self, progress: Progress) {
        self.0.send_replace(Some(progress));
    }
}

fn immediate(backend: &dyn Backend, catalogue: &Catalogue, command: Command) -> LwResult<Reply> {
    match with_long_paths(command, crate::long_launcher_path) {
        Command::Ping {} => Ok(Reply::Pong { app_version: APP_VERSION.into(), protocol_version: PROTOCOL_VERSION }),
        Command::PreflightProtect(args) => backend.preflight_protect(&args.path).map(Reply::Preflight),
        Command::PreflightProtectFile(args) => backend.preflight_protect_file(&args.path).map(Reply::Preflight),
        Command::InspectItem(args) => backend.inspect_item(&args.path).map(Reply::Item),
        Command::OpenProtectedItem(args) => backend.open_item(args).map(Reply::from),
        Command::Lock(args) => {
            let report = backend.lock_with_report(args.session_id)?;
            Ok(Reply::Locked { session_id: args.session_id, failed_writes: report.failed_writes })
        }
        Command::KeepUnlocked(args) => {
            backend.keep_unlocked(args.session_id).map(|session| Reply::KeptUnlocked { session })
        }
        Command::ShowReminder(args) => backend.show_reminder(&args.path).map(|reminder| Reply::Reminder { reminder }),
        Command::SetReminder(args) => backend.set_reminder(args).map(|reminder| Reply::ReminderSet { reminder }),
        Command::LockAll {} => Ok(Reply::LockAll(backend.lock_all())),
        // Lists are cut by count and by size, so the reply always fits in 1 frame however long
        // the paths in it are, and `truncated` says when something was left out.
        Command::ListSessions {} => {
            let (sessions, truncated, _) = truncate_to_fit(backend.list_sessions(), usize::MAX, MAX_LIST_BYTES);
            Ok(Reply::Sessions { sessions, truncated })
        }
        Command::ListLockNotices {} => {
            let (notices, truncated, _) = truncate_to_fit(catalogue.lock_notices()?, usize::MAX, MAX_LIST_BYTES);
            Ok(Reply::LockNotices { notices, truncated })
        }
        Command::DismissLockNotice(args) => {
            catalogue.dismiss_lock_notice(args.package_id)?;
            Ok(Reply::LockNoticeDismissed {})
        }
        Command::ListKnownItems {} => {
            // Only here, when the user asks for the list, never in the background: looking at
            // folders can make macOS ask for access. Bounded in time.
            catalogue.prune_gone_launchers();
            let (items, truncated, _) = truncate_to_fit(catalogue.list_items()?, MAX_LIST_ENTRIES, MAX_LIST_BYTES);
            Ok(Reply::KnownItems { items, truncated })
        }
        Command::ListPendingOperations {} => {
            let list = backend.list_pending()?;
            let (operations, cut_operations, used) = truncate_to_fit(list.operations, MAX_LIST_ENTRIES, MAX_LIST_BYTES);
            let (unreadable, cut_unreadable, _) =
                truncate_to_fit(list.unreadable, MAX_UNREADABLE_ENTRIES, MAX_LIST_BYTES - used);
            Ok(Reply::PendingOperations { operations, unreadable, truncated: cut_operations || cut_unreadable })
        }
        // A failed read is an error here: the CLI and the dialogs then ask what happens to
        // an original instead of using a default the user may have changed.
        Command::GetSettings {} => catalogue.read_settings().map(settings),
        Command::UpdateSettings(update) => catalogue.update_settings(&update).map(settings),
        Command::ClearCatalogue {} => {
            catalogue.clear()?;
            Ok(Reply::CatalogueCleared {})
        }
        Command::Cancel(args) => {
            backend.cancel(args.operation_id)?;
            Ok(Reply::CancelRequested { operation_id: args.operation_id })
        }
        Command::InspectClaim(args) => backend.inspect_claim(&args.path).map(Reply::ClaimInspected),
        Command::ClearStaleClaim(args) => backend.clear_stale_claim(args).map(Reply::ClaimCleared),
        Command::InspectConversionClaim(args) => {
            backend.inspect_conversion_claim(&args.path).map(Reply::ConversionClaimInspected)
        }
        Command::ClearConversionClaim(args) => backend.clear_conversion_claim(args).map(Reply::ConversionClaimCleared),
        _ => Err(LwError::internal("the request was routed to the wrong handler")),
    }
}

fn settings(value: crate::catalogue::Settings) -> Reply {
    Reply::Settings(SettingsView {
        idle_timeout_secs: value.idle_timeout_secs,
        lock_on_session_lock: value.lock_on_session_lock,
        keep_original: value.keep_original,
        sync_folders: value.sync_folders,
        touch_id_unlock: value.touch_id_unlock,
        ..SettingsView::default()
    })
}

/// One step of the inactivity lock for every session past its idle limit
/// ([`Backend::auto_lock`]: count file activity, warn, then ask for a graceful lock). A busy
/// session stays unlocked and is tried again at the next check. Nothing is ever forced. A
/// limit of 0 turns the inactivity lock off.
fn lock_idle(backend: &dyn Backend, catalogue: &Catalogue) {
    let global = catalogue.settings().idle_timeout_secs;
    let overrides = catalogue.idle_overrides().unwrap_or_default();
    for active in backend.session_activity() {
        let limit = overrides.get(&active.package_id).copied().unwrap_or(global);
        if limit == crate::catalogue::IDLE_TIMEOUT_OFF
            || active.locking
            || active.last_activity.elapsed().as_secs() < limit
        {
            continue;
        }
        if let Err(error) = backend.auto_lock(active.session_id, Duration::from_secs(limit)) {
            tracing::info!(code = %error.code, "an idle item stays unlocked for now");
        }
    }
}

fn long_kind(command: &Command) -> Option<LongOperation> {
    match command {
        Command::ProtectFolder(_) | Command::ProtectFile(_) => Some(LongOperation::Protect),
        Command::ChangePassword(_) => Some(LongOperation::ChangePassword),
        Command::RemoveProtection(_) => Some(LongOperation::RemoveProtection),
        Command::Recover(_) => Some(LongOperation::Recover),
        _ => None,
    }
}

fn long_command(
    backend: &dyn Backend,
    op: &RunningOperation,
    command: Command,
    progress: &mut dyn ProgressSink,
) -> LwResult<Reply> {
    match with_long_paths(command, crate::long_launcher_path) {
        Command::ProtectFolder(args) => backend.protect_folder(op, args, progress).map(Reply::Protected),
        Command::ProtectFile(args) => backend.protect_file(op, args, progress).map(Reply::Protected),
        Command::ChangePassword(args) => backend.change_password(op, args, progress).map(Reply::PasswordChanged),
        Command::RemoveProtection(args) => backend.remove_protection(op, args, progress).map(Reply::ProtectionRemoved),
        Command::Recover(args) => backend.recover(op, args, progress).map(Reply::Recovered),
        _ => Err(LwError::internal("the request was routed to the wrong handler")),
    }
}

/// `command` with the launcher path it names spelled by `long`: on Windows without 8.3
/// short names (`PERSON~1.LWF`), so the catalogue, the sessions and every message name 1
/// launcher 1 way. Protect's preflight expands its own selection, more strictly. Runs on a
/// blocking thread: expanding a name lists the folders on the way.
fn with_long_paths(command: Command, long: impl Fn(&std::path::Path) -> std::path::PathBuf) -> Command {
    match command {
        Command::InspectItem(mut args) => {
            args.path = long(&args.path);
            Command::InspectItem(args)
        }
        Command::OpenProtectedItem(mut args) => {
            args.path = long(&args.path);
            Command::OpenProtectedItem(args)
        }
        Command::ShowReminder(mut args) => {
            args.path = long(&args.path);
            Command::ShowReminder(args)
        }
        Command::SetReminder(mut args) => {
            args.path = long(&args.path);
            Command::SetReminder(args)
        }
        Command::ChangePassword(mut args) => {
            args.path = long(&args.path);
            Command::ChangePassword(args)
        }
        Command::RemoveProtection(mut args) => {
            args.path = long(&args.path);
            Command::RemoveProtection(args)
        }
        Command::InspectClaim(mut args) => {
            args.path = long(&args.path);
            Command::InspectClaim(args)
        }
        Command::ClearStaleClaim(mut args) => {
            args.path = long(&args.path);
            Command::ClearStaleClaim(args)
        }
        other => other,
    }
}

fn final_message(result: Result<Reply, ErrorReply>) -> ServerMessage {
    match result {
        Ok(reply) => ServerMessage::Ok(Box::new(reply)),
        Err(error) => ServerMessage::Error(Box::new(error)),
    }
}

async fn send(stream: &mut Connection, id: u64, message: ServerMessage) -> Result<(), FrameError> {
    write_frame(stream, &ServerFrame::new(id, message), FRAME_TIMEOUT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use lockwell_core::Secret;
    use lockwell_engine_api::{CloseReport, MockController, MockEngine, VaultEngine};
    use lockwell_operations::context::FakePlatform;
    use lockwell_operations::{EngineFactory, Journal, NoFaults, OpContext};
    use lockwell_platform::AppDirs;

    use crate::LocalBackend;
    use crate::client::Client;
    use crate::protocol::{LockArgs, OpenArgs, ProtectArgs};

    struct MockFactory(MockController);

    impl EngineFactory for MockFactory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::with_controller(self.0.clone())))
        }
    }

    fn context(path: &Path, engine: MockController) -> OpContext {
        OpContext {
            engines: Arc::new(MockFactory(engine)),
            journal: Journal::open(&path.join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&path.join("mounts"))),
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_ipc_lifecycle_handles_busy_mount_and_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let path = std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(windows)]
        let path = tmp.path().to_path_buf();
        let source = path.join("Folder with spaces");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("fixture.txt"), b"synthetic fixture").unwrap();
        let dirs = AppDirs::under_base(&path).unwrap();
        dirs.ensure_all().unwrap();
        let endpoint =
            Endpoint::for_user_with_suffix(&dirs, &crate::transport::identity_hash(&path.to_string_lossy())).unwrap();
        let client = Client::new(endpoint.clone());
        let engine = MockController::new();
        engine.enable_fake_mount(true);
        let catalogue = Arc::new(Catalogue::open_in_memory());
        let backend = Arc::new(LocalBackend::new(context(&path, engine.clone()), catalogue.clone()));
        let server = tokio::spawn(async move { serve(&endpoint, backend, catalogue).await });
        client.wait_ready(|| Ok(())).await.unwrap();
        let password = || Secret::from_string("synthetic IPC test password".into());
        let mut events = Vec::new();
        let protected = client
            .call(
                Command::ProtectFolder(ProtectArgs {
                    path: source.clone(),
                    password: password(),
                    confirmation: password(),
                    keep_original: false,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: None,
                }),
                &mut |event| events.push(event),
            )
            .await
            .unwrap();
        let Reply::Protected(protected) = protected else {
            panic!("expected conversion reply");
        };
        assert!(
            matches!(events.first(), Some(Event::OperationStarted { operation_id, kind: LongOperation::Protect }) if *operation_id == protected.operation_id)
        );
        assert!(!source.exists());
        let open = |password| {
            Command::OpenProtectedItem(OpenArgs {
                path: protected.launcher.clone(),
                password,
                read_only: false,
                launch: false,
                sync_edit: None,
            })
        };
        assert!(matches!(client.call(open(None), &mut |_| {}).await.unwrap(), Reply::NeedsPassword { .. }));
        let wrong = Secret::from_string("synthetic wrong password".into());
        assert_eq!(
            client.call(open(Some(wrong)), &mut |_| {}).await.unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        let Reply::Unlocked { session } = client.call(open(Some(password())), &mut |_| {}).await.unwrap() else {
            panic!("expected mounted session");
        };
        assert!(
            matches!(client.call(open(None), &mut |_| {}).await.unwrap(), Reply::AlreadyUnlocked { session: found } if found.session_id == session.session_id)
        );
        engine.set_unmount_report(CloseReport::OpenHandles);
        let lock = || Command::Lock(LockArgs { session_id: session.session_id });
        assert_eq!(client.call(lock(), &mut |_| {}).await.unwrap_err().code, ErrorCode::OpenHandles);
        assert_eq!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap_err().code, ErrorCode::ItemBusy);
        engine.set_unmount_report(CloseReport::Clean);
        assert!(matches!(client.call(lock(), &mut |_| {}).await.unwrap(), Reply::Locked { .. }));
        assert!(matches!(client.call(open(None), &mut |_| {}).await.unwrap(), Reply::NeedsPassword { .. }));
        assert!(matches!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(), Reply::ShuttingDown {}));
        server.await.unwrap().unwrap();
    }

    /// A single file over the real pipe: the 2 file commands reach the backend, the protect
    /// is a long operation, and the session names the file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_is_protected_and_opened_over_ipc() {
        use crate::protocol::PathArgs;
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let path = std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(windows)]
        let path = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let source = path.join("Scan 2025-01.pdf");
        std::fs::write(&source, b"synthetic scan").unwrap();
        let dirs = AppDirs::under_base(&path).unwrap();
        dirs.ensure_all().unwrap();
        let endpoint =
            Endpoint::for_user_with_suffix(&dirs, &crate::transport::identity_hash(&path.to_string_lossy())).unwrap();
        let client = Client::new(endpoint.clone());
        let engine = MockController::new();
        engine.enable_fake_mount(true);
        let catalogue = Arc::new(Catalogue::open_in_memory());
        let backend = Arc::new(LocalBackend::new(context(&path, engine.clone()), catalogue.clone()));
        let server = tokio::spawn(async move { serve(&endpoint, backend, catalogue).await });
        client.wait_ready(|| Ok(())).await.unwrap();
        let preflight = Command::PreflightProtectFile(PathArgs { path: source.clone() });
        let Reply::Preflight(view) = client.call(preflight, &mut |_| {}).await.unwrap() else {
            panic!("expected a preflight");
        };
        assert_eq!((view.kind, view.files, view.name.as_str()), (lockwell_core::ItemKind::File, 1, "Scan 2025-01.pdf"));
        let password = || Secret::from_string("synthetic IPC file password".into());
        let mut events = Vec::new();
        let protect = Command::ProtectFile(ProtectArgs {
            path: source.clone(),
            password: password(),
            confirmation: password(),
            keep_original: false,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        });
        let Reply::Protected(protected) = client.call(protect, &mut |event| events.push(event)).await.unwrap() else {
            panic!("expected a protected file");
        };
        assert!(
            matches!(events.first(), Some(Event::OperationStarted { operation_id, kind: LongOperation::Protect }) if *operation_id == protected.operation_id)
        );
        assert_eq!(protected.launcher, path.join("Scan 2025-01.pdf.lwfile"));
        assert!(!source.exists());
        let open = |password| {
            Command::OpenProtectedItem(OpenArgs {
                path: protected.launcher.clone(),
                password,
                read_only: false,
                launch: false,
                sync_edit: None,
            })
        };
        let Reply::NeedsPassword { item } = client.call(open(None), &mut |_| {}).await.unwrap() else {
            panic!("expected a password prompt");
        };
        assert_eq!(item.kind, lockwell_core::ItemKind::File);
        let Reply::Unlocked { session } = client.call(open(Some(password())), &mut |_| {}).await.unwrap() else {
            panic!("expected a mounted file");
        };
        assert_eq!(session.kind, lockwell_core::ItemKind::File);
        assert_eq!(session.primary_file, Some(session.mount_point.join("Scan 2025-01.pdf")));
        assert!(
            matches!(client.call(open(None), &mut |_| {}).await.unwrap(), Reply::AlreadyUnlocked { session: found } if found.session_id == session.session_id && found.kind == lockwell_core::ItemKind::File)
        );
        let lock = Command::Lock(LockArgs { session_id: session.session_id });
        assert!(matches!(client.call(lock, &mut |_| {}).await.unwrap(), Reply::Locked { .. }));
        assert!(matches!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(), Reply::ShuttingDown {}));
        server.await.unwrap().unwrap();
    }

    /// The guided stale claim recovery over the real pipe: the claim the controller shows
    /// comes back unchanged and is cleared only with the confirmation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stale_claim_is_inspected_and_cleared_over_ipc() {
        use crate::protocol::{ClearStaleClaimArgs, ObservedClaim, PathArgs};
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let path = std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(windows)]
        let path = tmp.path().to_path_buf();
        let source = path.join("Stale over IPC");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("fixture.txt"), b"synthetic fixture").unwrap();
        let dirs = AppDirs::under_base(&path).unwrap();
        dirs.ensure_all().unwrap();
        let endpoint =
            Endpoint::for_user_with_suffix(&dirs, &crate::transport::identity_hash(&path.to_string_lossy())).unwrap();
        let client = Client::new(endpoint.clone());
        let engine = MockController::new();
        engine.enable_fake_mount(true);
        let catalogue = Arc::new(Catalogue::open_in_memory());
        let no_drives: crate::mounts::MountScan = Arc::new(|_: &[std::path::PathBuf]| Vec::new());
        let backend =
            Arc::new(LocalBackend::new(context(&path, engine.clone()), catalogue.clone()).with_mount_scan(no_drives));
        let server = tokio::spawn(async move { serve(&endpoint, backend, catalogue).await });
        client.wait_ready(|| Ok(())).await.unwrap();
        let password = || Secret::from_string("synthetic IPC claim password".into());
        let protect = Command::ProtectFolder(ProtectArgs {
            path: source,
            password: password(),
            confirmation: password(),
            keep_original: false,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        });
        let Reply::Protected(protected) = client.call(protect, &mut |_| {}).await.unwrap() else {
            panic!("expected conversion reply");
        };
        // Another device's session, whose controller stopped: its claim stays on the share.
        let layout = lockwell_core::PackageLayout::new(&path, protected.package_id);
        drop(
            lockwell_coordinator::acquire(
                &layout.coordination_dir,
                lockwell_coordinator::ClaimPurpose::Session,
                lockwell_coordinator::ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
                Some("Laptop"),
            )
            .unwrap(),
        );
        let inspect = || Command::InspectClaim(PathArgs { path: protected.launcher.clone() });
        let Reply::ClaimInspected(view) = client.call(inspect(), &mut |_| {}).await.unwrap() else {
            panic!("expected the claim");
        };
        assert!(
            matches!(&view.claim, ObservedClaim::Held { record } if record.device_label.as_deref() == Some("Laptop"))
        );
        let clear = |confirmed| {
            Command::ClearStaleClaim(ClearStaleClaimArgs {
                path: protected.launcher.clone(),
                observed: view.claim.clone(),
                confirmed,
            })
        };
        assert_eq!(client.call(clear(false), &mut |_| {}).await.unwrap_err().code, ErrorCode::InvalidSelection);
        let Reply::ClaimCleared(cleared) = client.call(clear(true), &mut |_| {}).await.unwrap() else {
            panic!("expected the claim to be cleared");
        };
        assert!(cleared.cleared);
        let Reply::ClaimInspected(after) = client.call(inspect(), &mut |_| {}).await.unwrap() else {
            panic!("expected the claim");
        };
        assert_eq!(after.claim, ObservedClaim::Free {});

        // The protect claim of the folder: a protect that stopped while it took it left it
        // without a record. Shown, and refused without the confirmation and while it's recent.
        let claim = path.join(".lockwell-data").join(".conversion").join("claim");
        std::fs::create_dir(&claim).unwrap();
        let inspect = Command::InspectConversionClaim(PathArgs { path: path.clone() });
        let Reply::ConversionClaimInspected(view) = client.call(inspect, &mut |_| {}).await.unwrap() else {
            panic!("expected the protect claim");
        };
        assert_eq!((view.folder.as_path(), &view.claim), (path.as_path(), &ObservedClaim::Incomplete {}));
        assert!(view.description.contains("record is missing"), "{}", view.description);
        let clear = |confirmed| {
            Command::ClearConversionClaim(ClearStaleClaimArgs {
                path: path.clone(),
                observed: view.claim.clone(),
                confirmed,
            })
        };
        assert_eq!(client.call(clear(false), &mut |_| {}).await.unwrap_err().code, ErrorCode::InvalidSelection);
        let recent = client.call(clear(true), &mut |_| {}).await.unwrap_err();
        assert_eq!(recent.code, ErrorCode::ItemBusy, "{}", recent.message);
        assert!(recent.message.contains("seconds ago"), "{}", recent.message);
        assert!(claim.is_dir());
        assert!(matches!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(), Reply::ShuttingDown {}));
        server.await.unwrap().unwrap();
    }

    // -----------------------------------------------------------------------------------
    // Request loop tests against a fake backend
    // -----------------------------------------------------------------------------------

    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    use lockwell_core::{PackageId, ProgressPhase, SessionId};
    use tokio::io::AsyncWriteExt;
    use tokio::task::JoinHandle;

    use crate::backend::{OpenOutcome, OperationRegistry, PendingList, SessionActivity};
    use crate::framing::{MAX_FRAME_BYTES, encode_frame};
    use crate::protocol::{
        CancelArgs, ChangePasswordArgs, ItemView, PasswordChangedView, PreflightView, ProtectedView, RecoverArgs,
        RecoveredView, RemoveProtectionArgs, RemovedView, Request, SessionView, StillUnlocked,
    };
    use crate::transport::{connect, identity_hash};

    const FAST: Timing = Timing {
        frame: Duration::from_millis(300),
        idle_check: Duration::from_millis(50),
        accept_retry: Duration::from_millis(10),
        idle_exit: Duration::from_secs(3600),
    };

    /// [`FAST`], with an idle exit after a fraction of a second.
    const QUICK_EXIT: Timing = Timing { idle_exit: Duration::from_millis(300), ..FAST };

    /// Long operations run until cancelled. 1 session is past its idle limit and every
    /// lock attempt finds open files.
    struct FakeBackend {
        operations: OperationRegistry,
        idle_session: Option<(SessionId, PackageId, Instant)>,
        /// Lock attempts take a while and then succeed (the session stays listed).
        slow_lock: bool,
        in_lock: AtomicBool,
        lock_calls: AtomicUsize,
        cancelled: AtomicBool,
        /// More sessions to list, beside the idle one.
        listed: Mutex<Vec<SessionView>>,
    }

    impl FakeBackend {
        fn new(idle: bool) -> Arc<Self> {
            Self::with(idle, false)
        }

        fn with(idle: bool, slow_lock: bool) -> Arc<Self> {
            let idle_session = idle.then(|| {
                let past =
                    Instant::now().checked_sub(Duration::from_secs(600)).expect("the machine has run 10 minutes");
                (SessionId::new_random(), PackageId::new_random(), past)
            });
            Arc::new(Self {
                operations: OperationRegistry::new(),
                idle_session,
                slow_lock,
                in_lock: AtomicBool::new(false),
                lock_calls: AtomicUsize::new(0),
                cancelled: AtomicBool::new(false),
                listed: Mutex::new(Vec::new()),
            })
        }

        fn unsupported<T>() -> LwResult<T> {
            Err(LwError::internal("not part of this fake"))
        }
    }

    impl Backend for FakeBackend {
        fn operations(&self) -> &OperationRegistry {
            &self.operations
        }

        fn preflight_protect(&self, _path: &std::path::Path) -> LwResult<PreflightView> {
            Self::unsupported()
        }

        fn protect_folder(
            &self,
            op: &RunningOperation,
            _args: ProtectArgs,
            progress: &mut dyn ProgressSink,
        ) -> LwResult<ProtectedView> {
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                if op.cancel.is_cancelled() {
                    self.cancelled.store(true, Ordering::SeqCst);
                    return Err(LwError::new(ErrorCode::Cancelled, "stopped at a safe point"));
                }
                progress.report(Progress {
                    phase: ProgressPhase::Encrypting,
                    files_done: 0,
                    files_total: 1,
                    bytes_done: 0,
                    bytes_total: 1,
                });
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(LwError::internal("the test never cancelled the operation"))
        }

        fn inspect_item(&self, _path: &std::path::Path) -> LwResult<ItemView> {
            Self::unsupported()
        }

        fn open_item(&self, _args: OpenArgs) -> LwResult<OpenOutcome> {
            Self::unsupported()
        }

        fn lock(&self, session_id: SessionId) -> LwResult<()> {
            assert_eq!(Some(session_id), self.idle_session.map(|(id, _, _)| id));
            self.lock_calls.fetch_add(1, Ordering::SeqCst);
            if self.slow_lock {
                self.in_lock.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                self.in_lock.store(false, Ordering::SeqCst);
                return Ok(());
            }
            Err(LwError::new(ErrorCode::OpenHandles, "files are open"))
        }

        fn list_sessions(&self) -> Vec<SessionView> {
            self.idle_session
                .iter()
                .map(|(session_id, package_id, _)| SessionView {
                    session_id: *session_id,
                    package_id: *package_id,
                    kind: lockwell_core::ItemKind::Directory,
                    launcher: "Personal.lwfolder".into(),
                    display_name: "Personal".into(),
                    mount_point: "M:\\".into(),
                    primary_file: None,
                    notice: None,
                    read_only: false,
                    unlocked_at_unix: 0,
                    idle_secs: 600,
                    auto_lock_at_unix: None,
                    locking: false,
                    needs_attention: None,
                })
                .chain(self.listed.lock().unwrap().iter().cloned())
                .collect()
        }

        fn session_activity(&self) -> Vec<SessionActivity> {
            self.idle_session
                .iter()
                .map(|(session_id, package_id, last_activity)| SessionActivity {
                    session_id: *session_id,
                    package_id: *package_id,
                    last_activity: *last_activity,
                    locking: false,
                })
                .collect()
        }

        fn change_password(
            &self,
            _op: &RunningOperation,
            _args: ChangePasswordArgs,
            _progress: &mut dyn ProgressSink,
        ) -> LwResult<PasswordChangedView> {
            Self::unsupported()
        }

        fn remove_protection(
            &self,
            _op: &RunningOperation,
            _args: RemoveProtectionArgs,
            _progress: &mut dyn ProgressSink,
        ) -> LwResult<RemovedView> {
            Self::unsupported()
        }

        fn list_pending(&self) -> LwResult<PendingList> {
            Ok(PendingList::default())
        }

        fn recover(
            &self,
            _op: &RunningOperation,
            _args: RecoverArgs,
            _progress: &mut dyn ProgressSink,
        ) -> LwResult<RecoveredView> {
            Self::unsupported()
        }
    }

    /// Fails the first `failures` accepts, then behaves like the real listener.
    struct FlakyListener {
        inner: Listener,
        failures: usize,
    }

    impl Accept for FlakyListener {
        async fn accept(&mut self) -> LwResult<Connection> {
            if self.failures > 0 {
                self.failures -= 1;
                return Err(LwError::internal("simulated accept failure"));
            }
            self.inner.accept().await
        }
    }

    struct Running {
        _tmp: tempfile::TempDir,
        endpoint: Endpoint,
        client: Client,
        server: JoinHandle<LwResult<()>>,
    }

    async fn start(backend: Arc<dyn Backend>, timing: Timing, accept_failures: usize) -> Running {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let endpoint = Endpoint::for_user_with_suffix(&dirs, &identity_hash(&tmp.path().to_string_lossy())).unwrap();
        let listener = FlakyListener { inner: Listener::bind(&endpoint).unwrap(), failures: accept_failures };
        let catalogue = Arc::new(Catalogue::open_in_memory());
        let server = tokio::spawn(serve_with(listener, backend, catalogue, timing));
        let client = Client::new(endpoint.clone());
        client.wait_ready(|| Ok(())).await.unwrap();
        Running { _tmp: tmp, endpoint, client, server }
    }

    impl Running {
        /// Send raw bytes on a new connection and return the connection.
        async fn raw(&self, bytes: &[u8]) -> Connection {
            let mut conn = connect(&self.endpoint).await.unwrap();
            conn.write_all(bytes).await.unwrap();
            conn.flush().await.unwrap();
            conn
        }

        /// Send 1 request and return every frame of the answer.
        async fn frames(&self, request: &Request) -> Vec<ServerFrame> {
            let mut conn = self.raw(&encode_frame(request).unwrap()).await;
            let mut out = Vec::new();
            loop {
                let raw = read_frame(&mut conn, Some(Duration::from_secs(10)), Duration::from_secs(10)).await.unwrap();
                let frame: ServerFrame = serde_json::from_slice(&raw).unwrap();
                let last = !matches!(frame.message, ServerMessage::Event(_));
                out.push(frame);
                if last {
                    return out;
                }
            }
        }

        async fn ping(&self) -> LwResult<Reply> {
            self.client.call(Command::Ping {}, &mut |_| {}).await
        }

        async fn stop(self) {
            assert!(matches!(
                self.client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(),
                Reply::ShuttingDown {}
            ));
            self.server.await.unwrap().unwrap();
        }
    }

    fn protect_request() -> Command {
        let pw = || Secret::from_string("synthetic request password".into());
        Command::ProtectFolder(ProtectArgs {
            path: "C:\\synthetic".into(),
            password: pw(),
            confirmation: pw(),
            keep_original: false,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        })
    }

    /// The connection was closed by the controller (and not by our own wait running out).
    async fn assert_closed_by_server(conn: &mut Connection, within: Duration) {
        let started = Instant::now();
        let result = read_frame(conn, Some(within), within).await;
        assert!(
            matches!(result, Err(FrameError::Closed | FrameError::Truncated | FrameError::Io(_))),
            "expected the controller to close the connection, got {result:?}"
        );
        assert!(started.elapsed() < within);
    }

    async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_backend_without_claim_recovery_refuses_it_clearly() {
        use crate::protocol::PathArgs;
        let running = start(FakeBackend::new(false), FAST, 0).await;
        let error = running
            .client
            .call(Command::InspectClaim(PathArgs { path: r"C:\synthetic.lwfolder".into() }), &mut |_| {})
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedFormat, "{error}");
        assert!(error.message.contains("stale claims"), "{error}");
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keep_original_is_off_until_the_user_turns_it_on() {
        use crate::protocol::SettingsUpdate;
        let running = start(FakeBackend::new(false), FAST, 0).await;
        let Reply::Settings(view) = running.client.call(Command::GetSettings {}, &mut |_| {}).await.unwrap() else {
            panic!("expected the settings");
        };
        assert!(!view.keep_original, "the original is deleted after verification by default");
        let update = Command::UpdateSettings(SettingsUpdate { keep_original: Some(true), ..Default::default() });
        assert!(!view.touch_id_unlock, "Touch ID unlock is off until the user turns it on");
        let Reply::Settings(view) = running.client.call(update, &mut |_| {}).await.unwrap() else {
            panic!("expected the settings");
        };
        assert!(view.keep_original);
        let Reply::Settings(view) = running.client.call(Command::GetSettings {}, &mut |_| {}).await.unwrap() else {
            panic!("expected the settings");
        };
        assert!(view.keep_original && view.lock_on_session_lock);
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn oversize_empty_and_malformed_frames_close_the_connection_only() {
        let running = start(FakeBackend::new(false), FAST, 0).await;
        for bytes in [
            ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes().to_vec(),
            u32::MAX.to_le_bytes().to_vec(),
            0u32.to_le_bytes().to_vec(),
            [&5u32.to_le_bytes()[..], b"hello"].concat(),
        ] {
            let mut conn = running.raw(&bytes).await;
            assert_closed_by_server(&mut conn, Duration::from_secs(5)).await;
        }
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn silent_and_stalled_clients_are_dropped_after_the_frame_timeout() {
        let running = start(FakeBackend::new(false), FAST, 0).await;
        let mut silent = running.raw(&[]).await;
        assert_closed_by_server(&mut silent, Duration::from_secs(5)).await;
        let mut stalled = running.raw(&[&100u32.to_le_bytes()[..], b"{\"v\":1"].concat()).await;
        assert_closed_by_server(&mut stalled, Duration::from_secs(5)).await;
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unknown_commands_versions_and_arguments_get_typed_rejections() {
        let running = start(FakeBackend::new(false), FAST, 0).await;
        let cases: [(&[u8], u64, crate::protocol::Rejection); 3] = [
            (br#"{"v":2,"id":11,"command":{"ping":{}}}"#, 11, crate::protocol::Rejection::UnsupportedVersion),
            (br#"{"v":1,"id":12,"command":{"runShell":{"cmd":"x"}}}"#, 12, crate::protocol::Rejection::UnknownCommand),
            (
                br#"{"v":1,"id":13,"command":{"openProtectedItem":{"path":"x","readOnly":"hunter2-secret"}}}"#,
                13,
                crate::protocol::Rejection::InvalidArguments,
            ),
        ];
        for (json, id, rejection) in cases {
            let mut frame = (json.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(json);
            let mut conn = running.raw(&frame).await;
            let raw = read_frame(&mut conn, Some(Duration::from_secs(5)), Duration::from_secs(5)).await.unwrap();
            let answer: ServerFrame = serde_json::from_slice(&raw).unwrap();
            assert_eq!(answer.id, id);
            let ServerMessage::Error(error) = answer.message else { panic!("expected a rejection") };
            assert_eq!(error.rejection, Some(rejection));
            assert!(!error.message.contains("hunter2"), "{}", error.message);
            assert!(!error.user_action.is_empty());
        }
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_waits_for_running_operations_and_cancel_stops_them() {
        let backend = FakeBackend::new(false);
        let running = Arc::new(start(backend.clone(), FAST, 0).await);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let worker = {
            let running = Arc::clone(&running);
            tokio::spawn(async move {
                let mut started = Some(started_tx);
                running
                    .client
                    .call(protect_request(), &mut |event| {
                        if let (Event::OperationStarted { operation_id, .. }, Some(tx)) = (&event, started.take()) {
                            let _ = tx.send(*operation_id);
                        }
                    })
                    .await
            })
        };
        let op = started_rx.await.unwrap();

        let frames = running.frames(&Request::new(5, Command::Shutdown {})).await;
        let ServerMessage::Error(error) = &frames[0].message else { panic!("shutdown must be refused") };
        assert_eq!(error.code, ErrorCode::ItemBusy);
        assert_eq!(error.running_operations, vec![op]);

        let unknown = OperationId::new_random();
        let refused = running.client.call(Command::Cancel(CancelArgs { operation_id: unknown }), &mut |_| {}).await;
        assert_eq!(refused.unwrap_err().code, ErrorCode::InvalidSelection);
        let reply = running.client.call(Command::Cancel(CancelArgs { operation_id: op }), &mut |_| {}).await.unwrap();
        assert!(matches!(reply, Reply::CancelRequested { operation_id } if operation_id == op));
        assert_eq!(worker.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
        assert!(backend.cancelled.load(Ordering::SeqCst));
        assert!(backend.operations().running().is_empty());
        let running = Arc::into_inner(running).unwrap();
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_goes_away_cancels_its_operation() {
        let backend = FakeBackend::new(false);
        let running = start(backend.clone(), FAST, 0).await;
        let mut conn = running.raw(&encode_frame(&Request::new(1, protect_request())).unwrap()).await;
        let raw = read_frame(&mut conn, Some(Duration::from_secs(5)), Duration::from_secs(5)).await.unwrap();
        let first: ServerFrame = serde_json::from_slice(&raw).unwrap();
        assert!(matches!(first.message, ServerMessage::Event(Event::OperationStarted { .. })));
        drop(conn);
        wait_until("the operation was cancelled", || backend.cancelled.load(Ordering::SeqCst)).await;
        wait_until("the operation was forgotten", || backend.operations().running().is_empty()).await;
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_idle_lock_keeps_asking_during_long_operations_and_never_forces() {
        let backend = FakeBackend::new(true);
        let running = Arc::new(start(backend.clone(), FAST, 0).await);
        let worker = {
            let running = Arc::clone(&running);
            tokio::spawn(async move { running.client.call(protect_request(), &mut |_| {}).await })
        };
        wait_until("an operation runs", || !backend.operations().running().is_empty()).await;
        let before = backend.lock_calls.load(Ordering::SeqCst);
        wait_until("the idle lock asked twice during the operation", || {
            backend.lock_calls.load(Ordering::SeqCst) >= before + 2
        })
        .await;
        // The busy item stays unlocked: shutdown is refused and names it.
        let (op, _) = backend.operations().running()[0];
        running.client.call(Command::Cancel(CancelArgs { operation_id: op }), &mut |_| {}).await.unwrap();
        assert_eq!(worker.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
        let frames = running.frames(&Request::new(6, Command::Shutdown {})).await;
        let ServerMessage::Error(error) = &frames[0].message else { panic!("shutdown must be refused") };
        assert_eq!(error.code, ErrorCode::ItemBusy);
        assert!(error.message.contains("Personal (OPEN_HANDLES)"), "{}", error.message);
        let expected: Vec<StillUnlocked> = backend
            .list_sessions()
            .iter()
            .map(|s| {
                StillUnlocked::new(s.session_id, "Personal", &LwError::new(ErrorCode::OpenHandles, "files are open"))
            })
            .collect();
        assert_eq!(error.still_unlocked, expected);
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        running.server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_waits_for_a_running_idle_check() {
        let backend = FakeBackend::with(true, true);
        let running = start(backend.clone(), FAST, 0).await;
        wait_until("an idle check is locking", || backend.in_lock.load(Ordering::SeqCst)).await;
        running.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_house_answers_item_busy_and_runs_nothing() {
        let backend = FakeBackend::new(false);
        // No idle check takes a slot while the test fills them.
        let timing = Timing { idle_check: Duration::from_secs(3600), ..FAST };
        let running = Arc::new(start(backend.clone(), timing, 0).await);
        let mut workers = Vec::new();
        for filled in 1..=MAX_CONNECTIONS {
            let running = Arc::clone(&running);
            workers.push(tokio::spawn(async move { running.client.call(protect_request(), &mut |_| {}).await }));
            wait_until("the slot runs its operation", || backend.operations().running().len() == filled).await;
        }
        // 1 more request: answered with ITEM_BUSY under its own ID, and never run.
        let frames = running.frames(&Request::new(9, protect_request())).await;
        assert_eq!(frames.len(), 1, "no operation started");
        assert_eq!(frames[0].id, 9);
        let ServerMessage::Error(error) = &frames[0].message else { panic!("expected a refusal") };
        assert_eq!(error.code, ErrorCode::ItemBusy);
        assert_eq!(error.retry, lockwell_core::RetryPolicy::Safe);
        assert_eq!(running.ping().await.unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(backend.operations().running().len(), MAX_CONNECTIONS);
        assert_eq!(backend.operations().cancel_all(), MAX_CONNECTIONS);
        for worker in workers {
            assert_eq!(worker.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
        }
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        Arc::into_inner(running).unwrap().stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_idle_controller_exits_on_its_own() {
        let running = start(FakeBackend::new(false), QUICK_EXIT, 0).await;
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        let Running { _tmp, endpoint, server, .. } = running;
        tokio::time::timeout(Duration::from_secs(10), server).await.expect("the controller exits").unwrap().unwrap();
        wait_not_listening(&endpoint).await;
    }

    /// Windows closes a dropped pipe instance a moment later, once the runtime has seen its
    /// pending connect cancelled. A controller process that exits closes it at once.
    async fn wait_not_listening(endpoint: &Endpoint) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !matches!(connect(endpoint).await, Err(crate::transport::ConnectError::NotListening)) {
            assert!(Instant::now() < deadline, "the endpoint stayed open after the controller exited");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unlocked_session_keeps_the_controller_running() {
        // The session is idle, and every lock attempt finds open files: it stays unlocked.
        let backend = FakeBackend::new(true);
        let running = start(backend.clone(), QUICK_EXIT, 0).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!running.server.is_finished(), "the controller exited with an item unlocked");
        assert!(backend.lock_calls.load(Ordering::SeqCst) > 0);
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        running.server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_running_operation_keeps_the_controller_running_until_it_ends() {
        let backend = FakeBackend::new(false);
        let running = Arc::new(start(backend.clone(), QUICK_EXIT, 0).await);
        let worker = {
            let running = Arc::clone(&running);
            tokio::spawn(async move { running.client.call(protect_request(), &mut |_| {}).await })
        };
        wait_until("an operation runs", || !backend.operations().running().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!running.server.is_finished(), "the controller exited while an operation ran");
        backend.operations().cancel_all();
        assert_eq!(worker.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
        let Running { server, .. } = Arc::into_inner(running).unwrap();
        tokio::time::timeout(Duration::from_secs(10), server).await.expect("the controller exits").unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_starts_a_controller_that_exited_meanwhile() {
        let running = start(FakeBackend::new(false), QUICK_EXIT, 0).await;
        let Running { _tmp, endpoint, server, .. } = running;
        tokio::time::timeout(Duration::from_secs(10), server).await.expect("the controller exits").unwrap().unwrap();
        wait_not_listening(&endpoint).await;
        let restarted = Arc::new(Mutex::new(None));
        let client = {
            let (endpoint, restarted) = (endpoint.clone(), Arc::clone(&restarted));
            Client::starting_with(endpoint.clone(), move || {
                let listener = Listener::bind(&endpoint)?;
                let catalogue = Arc::new(Catalogue::open_in_memory());
                let backend: Arc<dyn Backend> = FakeBackend::new(false);
                *restarted.lock().unwrap() = Some(tokio::spawn(serve_with(listener, backend, catalogue, FAST)));
                Ok(())
            })
        };
        assert!(matches!(client.call(Command::Ping {}, &mut |_| {}).await.unwrap(), Reply::Pong { .. }));
        assert!(matches!(client.call(Command::Shutdown {}, &mut |_| {}).await.unwrap(), Reply::ShuttingDown {}));
        let server = restarted.lock().unwrap().take().expect("the client started a controller");
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn failed_accepts_dont_stop_the_controller() {
        let running = start(FakeBackend::new(false), FAST, 3).await;
        assert!(matches!(running.ping().await.unwrap(), Reply::Pong { .. }));
        running.stop().await;
    }

    /// About 100 long paths used to make the list of known items too large for 1 frame, so
    /// every list failed. Lists are cut by size now, and say so.
    #[test]
    fn long_lists_are_cut_to_fit_in_1_frame_and_say_so() {
        let long = "Synthetic folder with a long name ".repeat(25);
        let catalogue = Catalogue::open_in_memory();
        for n in 0..crate::protocol::MAX_LIST_ENTRIES {
            let launcher = std::path::PathBuf::from(format!("/{long}/{n}/Personal.lwfolder"));
            let record = crate::catalogue::ItemRecord {
                package_id: PackageId::new_random(),
                engine_vault_id: None,
                kind: lockwell_core::ItemKind::Directory,
                launcher: &launcher,
                display_name: "Personal",
            };
            catalogue.note_item(&record).unwrap();
        }
        let backend = FakeBackend::new(false);
        *backend.listed.lock().unwrap() = (0..crate::protocol::MAX_LIST_ENTRIES)
            .map(|n| SessionView {
                session_id: SessionId::new_random(),
                package_id: PackageId::new_random(),
                kind: lockwell_core::ItemKind::File,
                launcher: format!("/{long}/{n}/Scan.pdf.lwfile").into(),
                display_name: "Scan.pdf".into(),
                mount_point: format!("/{long}/mounts/{n}").into(),
                primary_file: Some(format!("/{long}/mounts/{n}/Scan.pdf").into()),
                notice: None,
                read_only: false,
                unlocked_at_unix: 0,
                idle_secs: 0,
                auto_lock_at_unix: None,
                locking: false,
                needs_attention: None,
            })
            .collect();
        for command in [Command::ListKnownItems {}, Command::ListSessions {}] {
            let reply = immediate(backend.as_ref(), &catalogue, command).unwrap();
            let (kept, truncated) = match &reply {
                Reply::KnownItems { items, truncated } => (items.len(), *truncated),
                Reply::Sessions { sessions, truncated } => (sessions.len(), *truncated),
                other => panic!("unexpected reply {other:?}"),
            };
            assert!(truncated && kept > 0 && kept < crate::protocol::MAX_LIST_ENTRIES, "{kept} {truncated}");
            encode_frame(&ServerFrame::new(u64::MAX, final_message(Ok(reply)))).expect("the reply fits in 1 frame");
        }
        // A short list isn't cut.
        backend.listed.lock().unwrap().truncate(3);
        let Reply::Sessions { sessions, truncated } =
            immediate(backend.as_ref(), &catalogue, Command::ListSessions {}).unwrap()
        else {
            panic!("expected the sessions");
        };
        assert_eq!((sessions.len(), truncated), (3, false));
    }

    /// Every command that names a launcher gets its long spelling before the backend sees
    /// it, and nothing else changes.
    #[test]
    fn every_command_that_names_a_launcher_gets_its_long_spelling() {
        use crate::protocol::{
            ChangePasswordArgs, ClearStaleClaimArgs, ObservedClaim, PathArgs, RemoveProtectionArgs, SetReminderArgs,
        };
        let short = std::path::PathBuf::from(r"C:\SHARED\PERSON~1.LWF");
        let long = |path: &std::path::Path| path.with_file_name("Personal.lwfolder");
        let secret = || Secret::from_string("synthetic short name password".into());
        let path = || short.clone();
        let named = [
            Command::InspectItem(PathArgs { path: path() }),
            Command::OpenProtectedItem(OpenArgs {
                path: path(),
                password: None,
                read_only: false,
                launch: true,
                sync_edit: None,
            }),
            Command::ShowReminder(PathArgs { path: path() }),
            Command::SetReminder(SetReminderArgs { path: path(), password: secret(), reminder: None }),
            Command::ChangePassword(ChangePasswordArgs {
                path: path(),
                old: secret(),
                new: secret(),
                confirmation: secret(),
                reminder: None,
            }),
            Command::RemoveProtection(RemoveProtectionArgs {
                path: path(),
                password: secret(),
                destination_name: None,
                delete_package: false,
                acknowledged_plaintext: true,
            }),
            Command::InspectClaim(PathArgs { path: path() }),
            Command::ClearStaleClaim(ClearStaleClaimArgs {
                path: path(),
                observed: ObservedClaim::Free {},
                confirmed: true,
            }),
        ];
        for command in named {
            let name = command.name();
            let path = match with_long_paths(command, long) {
                Command::InspectItem(args) | Command::ShowReminder(args) | Command::InspectClaim(args) => args.path,
                Command::OpenProtectedItem(args) => args.path,
                Command::SetReminder(args) => args.path,
                Command::ChangePassword(args) => args.path,
                Command::RemoveProtection(args) => args.path,
                Command::ClearStaleClaim(args) => args.path,
                other => panic!("{name} became {}", other.name()),
            };
            assert_eq!(path, long(&short), "{name}");
        }
        // Protect expands its own selection (more strictly), and the rest name no launcher.
        let Command::PreflightProtect(args) =
            with_long_paths(Command::PreflightProtect(PathArgs { path: path() }), long)
        else {
            panic!("the command changed")
        };
        assert_eq!(args.path, short);
        assert!(matches!(with_long_paths(Command::Ping {}, long), Command::Ping {}));
    }

    /// The real expansion of a launcher's 8.3 short name.
    #[cfg(windows)]
    #[test]
    fn a_short_launcher_name_is_expanded_to_its_long_name() {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let tmp = tempfile::tempdir().unwrap();
        let long = std::fs::canonicalize(tmp.path()).unwrap().join("Personal.lwfolder");
        std::fs::write(&long, b"{}").unwrap();
        let wide: Vec<u16> = long.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; 1024];
        // SAFETY: `wide` is NUL-terminated and `buf` is writable for its full length.
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        assert!(n > 0 && n < buf.len());
        let short = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
        if short.file_name() == long.file_name() {
            println!("SKIPPED: this volume makes no short names");
            return;
        }
        assert_eq!(crate::long_launcher_path(&short).file_name(), long.file_name());
        // A name that can't be expanded stays as it was given.
        let missing = tmp.path().join("NOPE~1.LWF");
        assert_eq!(crate::long_launcher_path(&missing), missing);
    }

    /// Asking for the list forgets items whose launcher is surely gone. Nothing else does:
    /// the idle check never reads those folders.
    #[test]
    fn the_list_of_known_items_forgets_launchers_that_are_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Share");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("notes.txt"), b"synthetic").unwrap();
        let catalogue = Catalogue::open_in_memory();
        let note = |launcher: &std::path::Path| {
            let record = crate::catalogue::ItemRecord {
                package_id: PackageId::new_random(),
                engine_vault_id: None,
                kind: lockwell_core::ItemKind::Directory,
                launcher,
                display_name: "Personal",
            };
            catalogue.note_item(&record).unwrap();
        };
        let kept = folder.join("Kept.lwfolder");
        std::fs::write(&kept, b"{}").unwrap();
        note(&kept);
        note(&folder.join("Renamed away.lwfolder"));
        note(&tmp.path().join("Offline share").join("Elsewhere.lwfolder"));
        let backend = FakeBackend::new(false);
        lock_idle(backend.as_ref(), &catalogue);
        assert_eq!(catalogue.list_items().unwrap().len(), 3, "the idle check reads no folders");
        let Reply::KnownItems { items, truncated } =
            immediate(backend.as_ref(), &catalogue, Command::ListKnownItems {}).unwrap()
        else {
            panic!("expected the known items");
        };
        let mut launchers: Vec<_> = items.into_iter().map(|item| item.launcher).collect();
        launchers.sort();
        let mut expected = vec![kept, tmp.path().join("Offline share").join("Elsewhere.lwfolder")];
        expected.sort();
        assert_eq!((launchers, truncated), (expected, false));
    }

    #[test]
    fn idle_lock_uses_the_item_policy_and_skips_items_being_locked() {
        struct Recorder(Mutex<Vec<SessionId>>, Vec<SessionActivity>);
        impl Recorder {
            fn calls(&self) -> Vec<SessionId> {
                self.0.lock().unwrap().clone()
            }
        }
        let past = |secs| Instant::now().checked_sub(Duration::from_secs(secs)).unwrap();
        let entry = |secs, locking| SessionActivity {
            session_id: SessionId::new_random(),
            package_id: PackageId::new_random(),
            last_activity: past(secs),
            locking,
        };
        // Global limit 300 s. Idle for 400 s: locked. 100 s: kept. Being locked: skipped.
        // 200 s with a 120 s item policy: locked.
        let (old, fresh, locking, policy) = (entry(400, false), entry(100, false), entry(900, true), entry(200, false));
        let catalogue = Catalogue::open_in_memory();
        catalogue
            .note_item(&crate::catalogue::ItemRecord {
                package_id: policy.package_id,
                engine_vault_id: None,
                kind: lockwell_core::ItemKind::Directory,
                launcher: std::path::Path::new("/p.lwfolder"),
                display_name: "P",
            })
            .unwrap();
        catalogue.set_item_idle_timeout(policy.package_id, Some(120)).unwrap();
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new()), vec![old, fresh, locking, policy]));

        /// A backend that only reports the activity above and records lock calls.
        struct Only(Arc<Recorder>, OperationRegistry);
        impl Backend for Only {
            fn operations(&self) -> &OperationRegistry {
                &self.1
            }
            fn preflight_protect(&self, _: &std::path::Path) -> LwResult<PreflightView> {
                FakeBackend::unsupported()
            }
            fn protect_folder(
                &self,
                _: &RunningOperation,
                _: ProtectArgs,
                _: &mut dyn ProgressSink,
            ) -> LwResult<ProtectedView> {
                FakeBackend::unsupported()
            }
            fn inspect_item(&self, _: &std::path::Path) -> LwResult<ItemView> {
                FakeBackend::unsupported()
            }
            fn open_item(&self, _: OpenArgs) -> LwResult<OpenOutcome> {
                FakeBackend::unsupported()
            }
            fn lock(&self, session_id: SessionId) -> LwResult<()> {
                self.0.0.lock().unwrap().push(session_id);
                Err(LwError::new(ErrorCode::OpenHandles, "busy"))
            }
            fn list_sessions(&self) -> Vec<SessionView> {
                Vec::new()
            }
            fn session_activity(&self) -> Vec<SessionActivity> {
                self.0.1.clone()
            }
            fn change_password(
                &self,
                _: &RunningOperation,
                _: ChangePasswordArgs,
                _: &mut dyn ProgressSink,
            ) -> LwResult<PasswordChangedView> {
                FakeBackend::unsupported()
            }
            fn remove_protection(
                &self,
                _: &RunningOperation,
                _: RemoveProtectionArgs,
                _: &mut dyn ProgressSink,
            ) -> LwResult<RemovedView> {
                FakeBackend::unsupported()
            }
            fn list_pending(&self) -> LwResult<PendingList> {
                Ok(PendingList::default())
            }
            fn recover(
                &self,
                _: &RunningOperation,
                _: RecoverArgs,
                _: &mut dyn ProgressSink,
            ) -> LwResult<RecoveredView> {
                FakeBackend::unsupported()
            }
        }
        let backend = Only(Arc::clone(&recorder), OperationRegistry::new());
        lock_idle(&backend, &catalogue);
        lock_idle(&backend, &catalogue);
        let calls = recorder.calls();
        // Each run asks again for the busy items, and only for them.
        assert_eq!(calls, vec![old.session_id, policy.session_id, old.session_id, policy.session_id]);

        // A timeout of 0 turns the automatic lock off: nothing is asked any more.
        let off = crate::protocol::SettingsUpdate { idle_timeout_secs: Some(0), ..Default::default() };
        catalogue.update_settings(&off).unwrap();
        catalogue.set_item_idle_timeout(policy.package_id, Some(0)).unwrap();
        lock_idle(&backend, &catalogue);
        assert_eq!(recorder.calls().len(), 4);
    }
}
