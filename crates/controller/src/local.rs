//! The real [`Backend`]: workflows from `lockwell-operations` plus the session registry.
//!
//! The registry lock is never held while a worker runs. An unlock (password check, mount)
//! or a lock (unmount, flush) of one item can take long on slow or lost network storage,
//! and must not hold back locking, opening or listing other items. While an unlock runs the
//! package is marked as opening, and while a lock runs the session is marked as locking, so
//! a second request for the same item gets `ITEM_BUSY` instead of racing it.
//!
//! Before a locked item asks for its password, a worker is started once to check that a
//! mount provider exists (plan 6.3 step 2). The answer is kept for [`MOUNT_CHECK_TTL`], so
//! repeated double-clicks don't start a worker each time.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lockwell_coordinator::ClaimStatus;
use lockwell_core::{AccessMode, ErrorCode, LwError, LwResult, PackageId, ProgressSink, SessionId};
use lockwell_operations::protect::{
    OriginalDisposition, OriginalPolicy, ProtectFileRequest, ProtectOutcome, ProtectRequest, protect_file,
    protect_folder,
};
use lockwell_operations::restore::{PackageDisposition, RemoveProtectionRequest, remove_protection};
use lockwell_operations::rewrap::{ChangePasswordRequest, change_password};
use lockwell_operations::selection::{ProtectPreflight, preflight_file, preflight_folder};
use lockwell_operations::session::{
    ItemStatus, LockResult, UnlockRequest, UnlockedSession, check_mount_provider, inspect_item, lock, reopen_item,
    unlock,
};
use lockwell_operations::stale_claim::{
    ClearClaimRequest, ClearConversionClaimRequest, LocalSession, LocalUse, clear_stale_conversion_claim,
    inspect_conversion_claim, inspect_stale_claim,
};
use lockwell_operations::{OpContext, RecoveryDecision, list_pending, recover};

use crate::backend::{
    AutoLock, Backend, LockReport, OpenOutcome, OperationRegistry, PendingList, RunningOperation, SessionActivity,
};
use crate::catalogue::{Catalogue, ItemRecord};
use crate::mounts::MountScan;
use crate::protocol::{
    ChangePasswordArgs, ClaimClearedView, ClaimRecoveryView, ClaimState, ClaimView, ClearStaleClaimArgs,
    ConversionClaimClearedView, ConversionClaimView, EndedSession, FailedWrites, ItemView, LockAllView, LockNotice,
    MAX_WARNINGS, MarkerView, OpenArgs, OriginalView, PackageView, PasswordChangedView, PendingView, PreflightView,
    ProtectArgs, ProtectedView, RecoverArgs, RecoveredView, RecoveryChoice, RemoveProtectionArgs, RemovedView,
    SessionView, SetReminderArgs, StillUnlocked, SyncFolderPolicy, SyncView, UnreadableRecordView,
};

/// How long the answer of the mount provider check is reused.
pub const MOUNT_CHECK_TTL: Duration = Duration::from_secs(30);
/// How long an idle item stays unlocked after the automatic lock was announced. The
/// inactivity check runs every 30 seconds, so the lock comes 60 to 90 seconds after the
/// announcement, unless the item is used or kept unlocked first.
pub const AUTO_LOCK_WARNING: Duration = Duration::from_secs(60);
/// The shortest time between 2 claim heartbeats of 1 session. A little under the 30 second
/// inactivity check, so every check writes one.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);

/// The notice shown once per computer, on its first unlock, about programs that can't save
/// to a Lockwell drive on Windows (the drive gives every file the same file ID).
pub const JAVA_SAVE_NOTICE: &str = "Programs written in Java can lose a save on a Lockwell drive without \
telling you: Windows reports the same file ID for every file there, and Java then skips a save that replaces a file. \
In JetBrains IDEs, turn off \"safe write\" in the system settings. With other Java programs, check that a save worked \
before you lock.";

/// Key of [`JAVA_SAVE_NOTICE`] in the catalogue's one-time notices.
const JAVA_SAVE_NOTICE_KEY: &str = "java-save-notice";

/// Shows the warning before an automatic lock, or the notice after a lock nobody asked for
/// ([`LocalBackend::with_lock_warning`]), for the item with this launcher. The controller
/// itself has no window.
pub type AutoLockNotice = Arc<dyn Fn(&Path) + Send + Sync>;

/// Whether a mount point is still the drive of a Lockwell item
/// ([`crate::mounts::is_lockwell_drive`]).
type DriveCheck = Arc<dyn Fn(&Path) -> bool + Send + Sync>;

pub struct LocalBackend {
    context: OpContext,
    catalogue: Arc<Catalogue>,
    operations: OperationRegistry,
    registry: Mutex<Registry>,
    /// The last mount provider check and when it ran. Held while a check runs, so 2
    /// double-clicks at once start 1 worker.
    mount_check: Mutex<Option<(Instant, LwResult<()>)>>,
    /// Lists Lockwell mounts on this computer for the stale claim recovery.
    mount_scan: MountScan,
    /// Whether a session's mount point is still its drive, before it's opened again.
    drive_check: DriveCheck,
    auto_lock_notice: Option<AutoLockNotice>,
    /// Shows the notice of a lock nobody asked for that lost changes or ended without a
    /// clean lock.
    lock_warning: Option<AutoLockNotice>,
    /// [`AUTO_LOCK_WARNING`], shorter in tests.
    auto_lock_warning: Duration,
}

/// The item a lock was for, kept before the lock consumes its session.
struct LockedItem {
    package_id: PackageId,
    launcher: PathBuf,
    display_name: String,
}

/// How a lock that ran ended.
enum LockEnd {
    /// The item is locked. The report says what was lost.
    Locked(LockReport),
    /// The session ended without a clean lock. The error says what to do.
    Ended(LwError),
    /// The item is still unlocked. The error says why.
    Kept(LwError),
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<SessionId, Active>,
    /// Packages with an unlock running.
    opening: HashSet<PackageId>,
    /// Sessions with a lock attempt running, as they were when it started.
    locking: HashMap<SessionId, (SessionView, Instant)>,
    /// Sessions taken out for a moment to ask their worker or their storage something
    /// ([`CheckOut`]), as they were when it started.
    checking: HashMap<SessionId, (SessionView, Instant)>,
}

impl Registry {
    fn busy_with(&self, package_id: PackageId) -> Option<&'static str> {
        if self.opening.contains(&package_id) {
            Some("this item is being unlocked right now")
        } else if self.locking.values().any(|(view, _)| view.package_id == package_id) {
            Some("a lock attempt for this item is running right now")
        } else if self.checking.values().any(|(view, _)| view.package_id == package_id) {
            Some(CHECK_RUNNING)
        } else {
            None
        }
    }
}

const CHECK_RUNNING: &str = "Lockwell is checking this item right now. Try again in a moment";

/// A session taken out of the registry while its worker or its storage is asked something
/// (the drive's file activity, the claim heartbeat, the claim and the drive before it's
/// opened again), because the registry is never held
/// while a worker or the network answers. Meanwhile it's listed as it was, and requests
/// for it get `ITEM_BUSY`. Dropping the guard puts it back, also on a panic.
struct CheckOut<'a> {
    registry: &'a Mutex<Registry>,
    active: Option<Active>,
}

impl CheckOut<'_> {
    fn active(&mut self) -> &mut Active {
        self.active.as_mut().expect("a checked out session is there until it's put back")
    }
}

impl Drop for CheckOut<'_> {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            let session_id = active.session.session_id;
            registry.checking.remove(&session_id);
            registry.sessions.insert(session_id, active);
        }
    }
}

/// Clears an `opening` or `locking` mark when the work ends, also on a panic.
enum Mark {
    Opening(PackageId),
    Locking(SessionId),
}

struct MarkGuard<'a> {
    registry: &'a Mutex<Registry>,
    mark: Mark,
}

impl Drop for MarkGuard<'_> {
    fn drop(&mut self) {
        let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        match self.mark {
            Mark::Opening(package_id) => {
                registry.opening.remove(&package_id);
            }
            Mark::Locking(session_id) => {
                registry.locking.remove(&session_id);
            }
        }
    }
}

struct Active {
    session: UnlockedSession,
    /// The last use: opened through Lockwell, or a file or folder on the drive opened or
    /// closed (as of the last inactivity check).
    last_activity: Instant,
    /// The automatic lock was announced and happens at this time unless the item is used
    /// or kept unlocked first.
    auto_lock_due: Option<Instant>,
    /// When the claim heartbeat was last written.
    heartbeat_at: Option<Instant>,
    needs_attention: Option<ErrorCode>,
    /// The mount is in place and usable. A lock attempt that found open files keeps this
    /// (the item is simply still unlocked). One that left the storage or the write state
    /// in doubt clears it, and the session then can't be reopened until it's sorted out.
    healthy: bool,
}

impl Active {
    fn view(&self) -> SessionView {
        let session = &self.session;
        SessionView {
            session_id: session.session_id,
            package_id: session.package_id,
            kind: session.kind,
            launcher: session.launcher.clone(),
            display_name: session.display_name.clone(),
            mount_point: session.mount_point.clone(),
            primary_file: session.primary_file.clone(),
            notice: session.notice.clone(),
            read_only: session.mode == AccessMode::ReadOnly,
            unlocked_at_unix: session.unlocked_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            idle_secs: self.last_activity.elapsed().as_secs(),
            auto_lock_at_unix: self.auto_lock_due.map(|due| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                (now + due.saturating_duration_since(Instant::now())).as_secs()
            }),
            locking: false,
            needs_attention: self.needs_attention,
        }
    }

    fn new(session: UnlockedSession) -> Self {
        Self {
            session,
            last_activity: Instant::now(),
            auto_lock_due: None,
            heartbeat_at: None,
            needs_attention: None,
            healthy: true,
        }
    }
}

impl LocalBackend {
    pub fn new(context: OpContext, catalogue: Arc<Catalogue>) -> Self {
        Self {
            context,
            catalogue,
            operations: OperationRegistry::new(),
            registry: Mutex::default(),
            mount_check: Mutex::default(),
            mount_scan: crate::mounts::default_scan(),
            drive_check: Arc::new(crate::mounts::is_lockwell_drive),
            auto_lock_notice: None,
            lock_warning: None,
            auto_lock_warning: AUTO_LOCK_WARNING,
        }
    }

    /// Show `notice` for an item that a lock nobody asked for (inactivity, a lost claim, a
    /// maintenance step, a shutdown) locked with lost changes, or ended without a clean lock
    /// (the desktop app's notice). The notice is kept in the catalogue either way, until the
    /// user dismisses it, so the CLI can show it too.
    pub fn with_lock_warning(mut self, notice: AutoLockNotice) -> Self {
        self.lock_warning = Some(notice);
        self
    }

    /// Graceful lock of 1 session ([`lockwell_operations::session::lock`]). An error is a
    /// lock that didn't run (busy with something else, or no such session).
    fn lock_session(&self, session_id: SessionId) -> LwResult<(LockedItem, LockEnd)> {
        let active = {
            let mut registry = self.registry();
            if registry.locking.contains_key(&session_id) {
                return Err(LwError::new(ErrorCode::ItemBusy, "a lock attempt for this item is running right now"));
            }
            if registry.checking.contains_key(&session_id) {
                return Err(LwError::new(ErrorCode::ItemBusy, CHECK_RUNNING));
            }
            let active = registry
                .sessions
                .remove(&session_id)
                .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "there is no such unlocked session"))?;
            let mut view = active.view();
            view.locking = true;
            registry.locking.insert(session_id, (view, active.last_activity));
            active
        };
        let _locking = MarkGuard { registry: &self.registry, mark: Mark::Locking(session_id) };
        let Active { session, last_activity, auto_lock_due, heartbeat_at, .. } = active;
        let item = LockedItem {
            package_id: session.package_id,
            launcher: session.launcher.clone(),
            display_name: session.display_name.clone(),
        };
        let (session, error, healthy) = match lock(&self.context, session) {
            LockResult::Locked { failed_writes, .. } => {
                if failed_writes > 0 {
                    tracing::warn!(files = failed_writes, "an item was locked, but some files' last changes were lost");
                }
                return Ok((item, LockEnd::Locked(LockReport { failed_writes })));
            }
            // The session ended without a clean lock. The claim stays for the guided recovery.
            LockResult::EngineGone { error, .. }
            | LockResult::WritesUnconfirmed { error, .. }
            | LockResult::ClaimKept { error, .. } => return Ok((item, LockEnd::Ended(error))),
            LockResult::Busy { session, error } => (session, error, true),
            LockResult::NeedsAttention { session, error } => (session, error, false),
        };
        let mut registry = self.registry();
        registry.locking.remove(&session_id);
        registry.sessions.insert(
            session_id,
            Active { session, last_activity, auto_lock_due, heartbeat_at, needs_attention: Some(error.code), healthy },
        );
        Ok((item, LockEnd::Kept(error)))
    }

    /// Lock `session_id`, which nobody asked to lock, and tell the user what it lost or that
    /// it ended without a clean lock ([`LocalBackend::tell`]).
    fn lock_unasked(&self, session_id: SessionId) -> LwResult<()> {
        let (item, end) = self.lock_session(session_id)?;
        match end {
            LockEnd::Locked(report) => {
                if report.failed_writes > 0 {
                    self.tell(&item, lost_changes_message(&item.display_name, report.failed_writes));
                }
                Ok(())
            }
            LockEnd::Ended(error) => {
                self.tell(&item, error.message.clone());
                Err(error)
            }
            LockEnd::Kept(error) => Err(error),
        }
    }

    /// Keep a notice for `item` in the catalogue and show it, for a lock nobody asked for.
    fn tell(&self, item: &LockedItem, message: String) {
        tracing::warn!("a lock nobody asked for has something to tell the user, kept as a lock notice");
        let at_unix =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
        self.catalogue.record_lock_notice(&LockNotice {
            package_id: item.package_id,
            launcher: item.launcher.clone(),
            display_name: item.display_name.clone(),
            message,
            at_unix,
        });
        if let Some(show) = &self.lock_warning {
            show(&item.launcher);
        }
    }

    /// Every session locked, as [`Backend::lock_all`] reports it, and with `tell` the notices
    /// of what nobody saw.
    fn lock_all_sessions(&self, tell: bool) -> LockAllView {
        let mut view = LockAllView::default();
        for session in self.list_sessions() {
            let (item, end) = match self.lock_session(session.session_id) {
                Ok(done) => done,
                Err(error) => {
                    view.still_unlocked.push(StillUnlocked::new(session.session_id, session.display_name, &error));
                    continue;
                }
            };
            match end {
                LockEnd::Locked(report) => {
                    view.locked.push(session.session_id);
                    if report.failed_writes > 0 {
                        if tell {
                            self.tell(&item, lost_changes_message(&item.display_name, report.failed_writes));
                        }
                        view.failed_writes.push(FailedWrites {
                            session_id: session.session_id,
                            display_name: session.display_name,
                            failed_writes: report.failed_writes,
                        });
                    }
                }
                LockEnd::Ended(error) => {
                    if tell {
                        self.tell(&item, error.message.clone());
                    }
                    view.ended.push(EndedSession::new(session.session_id, session.display_name, &error));
                }
                LockEnd::Kept(error) => {
                    view.still_unlocked.push(StillUnlocked::new(session.session_id, session.display_name, &error))
                }
            }
        }
        view
    }

    /// Show `notice` when an idle item is about to lock (the desktop app's warning).
    pub fn with_auto_lock_notice(mut self, notice: AutoLockNotice) -> Self {
        self.auto_lock_notice = Some(notice);
        self
    }

    /// Make the next [`Backend::maintain_claims`] check this session at once (tests).
    #[cfg(test)]
    fn heartbeat_now(&self, session_id: SessionId) {
        if let Some(active) = self.registry().sessions.get_mut(&session_id) {
            active.heartbeat_at = None;
        }
    }

    /// How an item in a sync folder unlocks, from the setting and the item's last choice.
    /// `None` for an item outside sync folders.
    fn sync_view(&self, status: &ItemStatus) -> Option<SyncView> {
        let service = status.sync_service.clone()?;
        let policy = self.catalogue.settings().sync_folders;
        let read_only = match policy {
            SyncFolderPolicy::ReadOnly => true,
            SyncFolderPolicy::Ask => !self.catalogue.sync_choice(status.package_id).unwrap_or(false),
            SyncFolderPolicy::Allow => false,
        };
        Some(SyncView { service, policy, read_only })
    }

    /// Whether an unlock opens read-only: when it was asked for, and for an item in a sync
    /// folder by the setting. Under `ask`, a choice sent with the request wins and is
    /// remembered for the item.
    fn opens_read_only(&self, item: &ItemView, sync: Option<&SyncView>, read_only: bool, edit: Option<bool>) -> bool {
        let Some(sync) = sync else {
            return read_only;
        };
        let by_setting = match (sync.policy, edit) {
            (SyncFolderPolicy::Ask, Some(edit)) => {
                self.catalogue.set_sync_choice(item.package_id, edit);
                !edit
            }
            _ => sync.read_only,
        };
        read_only || by_setting
    }

    /// Take a session out for a check ([`CheckOut`]). `None` when it's gone, being locked
    /// or already out.
    fn check_out(&self, session_id: SessionId) -> Option<CheckOut<'_>> {
        self.check_out_in(&mut self.registry(), session_id)
    }

    /// [`LocalBackend::check_out`] with the registry already held. The guard puts the
    /// session back when it's dropped, which takes the registry again, so drop `registry`
    /// first.
    fn check_out_in(&self, registry: &mut Registry, session_id: SessionId) -> Option<CheckOut<'_>> {
        if registry.locking.contains_key(&session_id) || registry.checking.contains_key(&session_id) {
            return None;
        }
        let active = registry.sessions.remove(&session_id)?;
        registry.checking.insert(session_id, (active.view(), active.last_activity));
        Some(CheckOut { registry: &self.registry, active: Some(active) })
    }

    /// Check whether mount points are still Lockwell drives with `check` (tests).
    #[cfg(test)]
    fn with_drive_check(mut self, check: DriveCheck) -> Self {
        self.drive_check = check;
        self
    }

    /// Use `scan` instead of looking at this computer's drives (tests).
    pub fn with_mount_scan(mut self, scan: MountScan) -> Self {
        self.mount_scan = scan;
        self
    }

    /// Plan 6.3 step 2: is a mount provider there? A ready provider and a missing one are
    /// remembered for [`MOUNT_CHECK_TTL`]. Other failures (a worker that didn't answer)
    /// aren't, so the next double-click tries again.
    fn mount_provider_ready(&self) -> LwResult<()> {
        let mut cached = self.mount_check.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, answer)) = cached.as_ref()
            && at.elapsed() < MOUNT_CHECK_TTL
        {
            return answer.clone();
        }
        let answer = check_mount_provider(&self.context);
        *cached = match &answer {
            Ok(()) => Some((Instant::now(), Ok(()))),
            Err(error) if error.code == ErrorCode::DependencyMissing => Some((Instant::now(), answer.clone())),
            Err(_) => None,
        };
        answer
    }

    /// Plan 6.6: maintenance needs the item locked. A session of this controller on the
    /// same package (same parent folder) is locked first, through the normal graceful lock.
    /// If that finds open files (`OPEN_HANDLES`) or anything else, the session stays
    /// unlocked, the error is returned and the maintenance doesn't start. A claim of
    /// another device is left alone: the maintenance claim then gives `ITEM_BUSY`.
    fn lock_own_session(&self, status: &ItemStatus) -> LwResult<()> {
        let session_id = {
            let registry = self.registry();
            if let Some(reason) = registry.busy_with(status.package_id) {
                return Err(LwError::new(ErrorCode::ItemBusy, reason));
            }
            registry
                .sessions
                .values()
                .find(|active| {
                    active.session.package_id == status.package_id
                        && active.session.launcher.parent() == status.launcher.parent()
                })
                .map(|active| active.session.session_id)
        };
        match session_id {
            Some(session_id) => self.lock_unasked(session_id),
            None => Ok(()),
        }
    }

    /// What this controller uses, and the Lockwell drives on this computer that none of
    /// its sessions accounts for, for the stale claim recovery. The drives are looked at
    /// after the registry lock is let go, because a drive may take a while to answer. The
    /// mounts of this controller's own sessions are skipped, never queried.
    fn local_use(&self) -> LocalUse {
        let (sessions, own_mounts) = {
            let registry = self.registry();
            let mut sessions = Vec::new();
            let mut own_mounts = Vec::new();
            for active in registry.sessions.values() {
                let session = &active.session;
                sessions.push(LocalSession { package_id: session.package_id, session_id: Some(session.session_id) });
                own_mounts.push(session.mount_point.clone());
            }
            for (view, _) in registry.locking.values().chain(registry.checking.values()) {
                sessions.push(LocalSession { package_id: view.package_id, session_id: Some(view.session_id) });
                own_mounts.push(view.mount_point.clone());
            }
            for package_id in &registry.opening {
                sessions.push(LocalSession { package_id: *package_id, session_id: None });
            }
            (sessions, own_mounts)
        };
        LocalUse { sessions, unexplained_mounts: (self.mount_scan)(&own_mounts) }
    }

    /// The registry. A panic elsewhere never leaves it half changed (every change is 1
    /// map operation), so a poisoned lock is still used: live sessions must not be lost.
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The view of a finished protect, for a folder or a file. The new item is noted in the
    /// catalogue on the way.
    fn protected(&self, op: &RunningOperation, outcome: ProtectOutcome) -> ProtectedView {
        if let Ok(info) = self.inspect_item(&outcome.launcher) {
            self.note_item(&info);
        }
        ProtectedView {
            operation_id: op.id,
            journal_operation_id: outcome.operation_id,
            launcher: outcome.launcher,
            package_id: outcome.package_id,
            engine_vault_id: outcome.engine_vault_id,
            files: outcome.files,
            dirs: outcome.dirs,
            bytes: outcome.bytes,
            original: match outcome.original {
                OriginalDisposition::Deleted => OriginalView::Deleted {},
                OriginalDisposition::Retained { path } => OriginalView::Retained { path },
            },
            warnings_total: outcome.warnings.len() as u64,
            warnings: outcome.warnings.into_iter().take(MAX_WARNINGS).collect(),
        }
    }

    fn note_item(&self, info: &ItemView) {
        if let Err(error) = self.catalogue.note_item(&ItemRecord {
            package_id: info.package_id,
            engine_vault_id: None,
            kind: info.kind,
            launcher: &info.launcher,
            display_name: &info.display_name,
        }) {
            tracing::warn!(code = %error.code, "could not update the local catalogue");
        }
    }
}

impl Backend for LocalBackend {
    fn operations(&self) -> &OperationRegistry {
        &self.operations
    }

    fn preflight_protect(&self, path: &Path) -> LwResult<PreflightView> {
        preflight_folder(&self.context, path).map(preflight_view)
    }

    fn protect_folder(
        &self,
        op: &RunningOperation,
        args: ProtectArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<ProtectedView> {
        let outcome = protect_folder(
            &self.context,
            ProtectRequest {
                source: args.path,
                password: args.password,
                confirmation: args.confirmation,
                display_stem: args.display_stem,
                acknowledged_quiescence: args.acknowledged_quiescence,
                reminder: args.reminder,
                original: original_policy(args.keep_original),
            },
            progress,
            &op.cancel,
        )?;
        Ok(self.protected(op, outcome))
    }

    fn preflight_protect_file(&self, path: &Path) -> LwResult<PreflightView> {
        preflight_file(&self.context, path).map(preflight_view)
    }

    fn protect_file(
        &self,
        op: &RunningOperation,
        args: ProtectArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<ProtectedView> {
        let outcome = protect_file(
            &self.context,
            ProtectFileRequest {
                source: args.path,
                password: args.password,
                confirmation: args.confirmation,
                display_stem: args.display_stem,
                acknowledged_quiescence: args.acknowledged_quiescence,
                reminder: args.reminder,
                original: original_policy(args.keep_original),
            },
            progress,
            &op.cancel,
        )?;
        Ok(self.protected(op, outcome))
    }

    fn inspect_item(&self, path: &Path) -> LwResult<ItemView> {
        let status = inspect_item(&self.context, path)?;
        let registry = self.registry();
        // A session being locked, or taken out for a moment for a check (the claim heartbeat,
        // the drive's file activity), is still unlocked.
        let current = registry
            .sessions
            .values()
            .find(|active| active.session.package_id == status.package_id)
            .map(|active| active.session.session_id)
            .or_else(|| {
                registry
                    .locking
                    .values()
                    .chain(registry.checking.values())
                    .find(|(view, _)| view.package_id == status.package_id)
                    .map(|(v, _)| v.session_id)
            });
        let sync = self.sync_view(&status);
        Ok(item_view(status, current, sync))
    }

    fn open_item(&self, args: OpenArgs) -> LwResult<OpenOutcome> {
        // Read the launcher and the share before taking the registry lock: storage can be slow.
        let status = inspect_item(&self.context, &args.path)?;
        if status.pending_operation.is_some() {
            return Err(LwError::new(
                ErrorCode::RecoveryRequired,
                "finish the pending operation before opening the item",
            ));
        }
        let mut registry = self.registry();
        if let Some(active) = registry.sessions.values().find(|entry| entry.session.package_id == status.package_id) {
            // Another copy may carry the same UUID. Require the same physical package
            // location before reusing the current session.
            if active.session.launcher.parent() != status.launcher.parent() {
                return Err(LwError::new(ErrorCode::ItemBusy, "this package ID is already open from another location"));
            }
            if active.session.engine_vault_id != status.engine_vault_id {
                return Err(LwError::new(
                    ErrorCode::VaultIdMismatch,
                    "launcher differs from the active authenticated vault",
                ));
            }
            let session_id = active.session.session_id;
            // The claim lives on the share and the drive is answered by the worker, so the
            // session is taken out while they're asked, and the registry is let go: a stalled
            // share or a hung worker must not hold back other items.
            let mut out = self
                .check_out_in(&mut registry, session_id)
                .ok_or_else(|| LwError::new(ErrorCode::ItemBusy, CHECK_RUNNING))?;
            drop(registry);
            out.active().session.verify_claim()?;
            if !out.active().healthy || !(self.drive_check)(&out.active().session.mount_point) {
                return Err(LwError::new(
                    ErrorCode::RecoveryRequired,
                    "the local mount needs attention before it can be reopened",
                ));
            }
            let active = out.active();
            active.last_activity = Instant::now();
            active.auto_lock_due = None;
            let mut view = active.view();
            let target = active.session.reopen_target();
            // Opening asks the mount and starts a program, so the session is back in the
            // registry first. A lock that wins the race leaves nothing to open, which is only
            // logged.
            drop(out);
            view.notice = reopen_item(&self.context, &target, args.launch)?;
            return Ok(OpenOutcome::AlreadyUnlocked(view));
        }
        if let Some(reason) = registry.busy_with(status.package_id) {
            return Err(LwError::new(ErrorCode::ItemBusy, reason));
        }
        if !status.claim.is_free() {
            return Err(LwError::new(ErrorCode::ItemBusy, status.claim.describe()));
        }
        let sync = self.sync_view(&status);
        let info = item_view(status, None, sync.clone());
        let Some(password) = args.password else {
            // A password is only asked for when it can be used: the check starts a worker,
            // so the registry isn't held for it. The unlock checks again with its own worker.
            drop(registry);
            self.mount_provider_ready()?;
            return Ok(OpenOutcome::NeedsPassword(info));
        };
        registry.opening.insert(info.package_id);
        drop(registry);
        let _opening = MarkGuard { registry: &self.registry, mark: Mark::Opening(info.package_id) };
        let mode = if self.opens_read_only(&info, sync.as_ref(), args.read_only, args.sync_edit) {
            AccessMode::ReadOnly
        } else {
            AccessMode::ReadWrite
        };
        let session = unlock(
            &self.context,
            UnlockRequest { launcher: args.path, password, mode, open_file_manager: args.launch },
        )?;
        let mut active = Active::new(session);
        if cfg!(windows) && self.catalogue.first_time(JAVA_SAVE_NOTICE_KEY) {
            active.session.notice = Some(match active.session.notice.take() {
                Some(first) => format!("{first} {JAVA_SAVE_NOTICE}"),
                None => JAVA_SAVE_NOTICE.to_string(),
            });
        }
        let view = active.view();
        {
            let mut registry = self.registry();
            registry.opening.remove(&info.package_id);
            registry.sessions.insert(view.session_id, active);
        }
        self.note_item(&info);
        Ok(OpenOutcome::Unlocked(view))
    }

    fn lock(&self, session_id: SessionId) -> LwResult<()> {
        self.lock_with_report(session_id).map(|_| ())
    }

    /// A lock whose session ended without a clean lock (its engine stopped, its drive closed
    /// without a confirmed flush, or its claim couldn't be released) is an error that says
    /// what to do: the session is gone either way.
    fn lock_with_report(&self, session_id: SessionId) -> LwResult<LockReport> {
        match self.lock_session(session_id)?.1 {
            LockEnd::Locked(report) => Ok(report),
            LockEnd::Ended(error) | LockEnd::Kept(error) => Err(error),
        }
    }

    /// Asked for: the reply shows what was lost and what ended, so nothing is kept as a notice.
    fn lock_all(&self) -> LockAllView {
        self.lock_all_sessions(false)
    }

    /// Nobody sees the reply of a shutdown, so lost changes and sessions that ended without a
    /// clean lock are kept and shown as lock notices.
    fn lock_all_unattended(&self) -> LockAllView {
        self.lock_all_sessions(true)
    }

    fn list_sessions(&self) -> Vec<SessionView> {
        let registry = self.registry();
        let mut list: Vec<_> = registry
            .sessions
            .values()
            .map(Active::view)
            .chain(registry.locking.values().map(|(view, _)| view.clone()))
            .chain(registry.checking.values().map(|(view, _)| view.clone()))
            .collect();
        list.sort_by_key(|view| view.session_id);
        list
    }

    fn session_activity(&self) -> Vec<SessionActivity> {
        let registry = self.registry();
        let unlocked = registry.sessions.values().map(|active| SessionActivity {
            session_id: active.session.session_id,
            package_id: active.session.package_id,
            last_activity: active.last_activity,
            locking: false,
        });
        let locking = registry.locking.values().map(|(view, last_activity)| SessionActivity {
            session_id: view.session_id,
            package_id: view.package_id,
            last_activity: *last_activity,
            locking: true,
        });
        let checking = registry.checking.values().map(|(view, last_activity)| SessionActivity {
            session_id: view.session_id,
            package_id: view.package_id,
            last_activity: *last_activity,
            locking: false,
        });
        unlocked.chain(locking).chain(checking).collect()
    }

    fn auto_lock(&self, session_id: SessionId, limit: Duration) -> LwResult<AutoLock> {
        let Some(mut out) = self.check_out(session_id) else {
            return Ok(AutoLock::Skipped);
        };
        let now = Instant::now();
        let step = {
            let active = out.active();
            match active.session.mount_activity() {
                Ok(activity) => {
                    if let Some(used) = now.checked_sub(activity.idle)
                        && used > active.last_activity
                    {
                        active.last_activity = used;
                    }
                }
                // An engine that can't report it: only use through Lockwell counts, as the
                // settings describe.
                Err(error) => tracing::info!(code = %error.code, "the drive's file activity can't be read"),
            }
            if active.last_activity.elapsed() < limit {
                active.auto_lock_due = None;
                AutoLock::Active
            } else {
                match active.auto_lock_due {
                    Some(due) if now >= due => AutoLock::Locked,
                    Some(_) => AutoLock::Skipped,
                    None => {
                        active.auto_lock_due = Some(now + self.auto_lock_warning);
                        AutoLock::Warned
                    }
                }
            }
        };
        let launcher = out.active().session.launcher.clone();
        drop(out);
        match step {
            AutoLock::Locked => self.lock_unasked(session_id).map(|()| AutoLock::Locked),
            AutoLock::Warned => {
                if let Some(notice) = &self.auto_lock_notice {
                    notice(&launcher);
                }
                Ok(AutoLock::Warned)
            }
            // Announced earlier and not due yet.
            AutoLock::Skipped => Ok(AutoLock::Warned),
            AutoLock::Active => Ok(AutoLock::Active),
        }
    }

    fn keep_unlocked(&self, session_id: SessionId) -> LwResult<SessionView> {
        let mut registry = self.registry();
        if registry.checking.contains_key(&session_id) {
            return Err(LwError::new(ErrorCode::ItemBusy, CHECK_RUNNING));
        }
        if registry.locking.contains_key(&session_id) {
            return Err(LwError::new(ErrorCode::ItemBusy, "a lock attempt for this item is running right now"));
        }
        let active = registry
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "there is no such unlocked session"))?;
        active.last_activity = Instant::now();
        active.auto_lock_due = None;
        Ok(active.view())
    }

    fn show_reminder(&self, path: &Path) -> LwResult<Option<String>> {
        lockwell_operations::reminder::item_reminder(path)
    }

    fn set_reminder(&self, args: SetReminderArgs) -> LwResult<Option<String>> {
        lockwell_operations::reminder::set_reminder(&self.context, &args.path, &args.password, args.reminder.as_deref())
    }

    fn maintain_claims(&self) {
        let due: Vec<SessionId> = self
            .registry()
            .sessions
            .values()
            .filter(|active| active.heartbeat_at.is_none_or(|at| at.elapsed() >= HEARTBEAT_INTERVAL))
            .map(|active| active.session.session_id)
            .collect();
        for session_id in due {
            let Some(mut out) = self.check_out(session_id) else {
                continue;
            };
            match out.active().session.heartbeat() {
                Ok(()) => out.active().heartbeat_at = Some(Instant::now()),
                Err(error) if error.code == ErrorCode::RecoveryRequired => {
                    // The claim was cleared or taken over on another device, so that device
                    // may be writing to the item now. Stop: lock (gracefully, so open files
                    // keep it unlocked until the next check tries again).
                    tracing::warn!(code = %error.code, "an unlocked item lost its claim, so it's being locked");
                    out.active().needs_attention = Some(ErrorCode::RecoveryRequired);
                    drop(out);
                    if let Err(error) = self.lock_unasked(session_id) {
                        tracing::warn!(code = %error.code, "an item that lost its claim wasn't locked cleanly");
                    }
                }
                Err(error) => tracing::info!(code = %error.code, "the claim heartbeat couldn't be written yet"),
            }
        }
    }

    fn change_password(
        &self,
        op: &RunningOperation,
        args: ChangePasswordArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<PasswordChangedView> {
        let request = ChangePasswordRequest {
            launcher: args.path,
            old: args.old,
            new: args.new,
            confirmation: args.confirmation,
            reminder: args.reminder,
        };
        // A request that can't succeed never locks the item.
        lockwell_operations::rewrap::check_request(&request)?;
        self.lock_own_session(&inspect_item(&self.context, &request.launcher)?)?;
        let outcome = change_password(&self.context, request, progress, &op.cancel)?;
        Ok(PasswordChangedView {
            operation_id: op.id,
            journal_operation_id: outcome.operation_id,
            old_password_rejected: outcome.old_password_rejected,
            notice: outcome.notice,
        })
    }

    fn remove_protection(
        &self,
        op: &RunningOperation,
        args: RemoveProtectionArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<RemovedView> {
        let request = RemoveProtectionRequest {
            launcher: args.path,
            password: args.password,
            destination_name: args.destination_name,
            delete_package: args.delete_package,
            acknowledged_plaintext: args.acknowledged_plaintext,
        };
        // A request that can't succeed never locks the item.
        lockwell_operations::restore::check_request(&request)?;
        let status = inspect_item(&self.context, &request.launcher)?;
        let package_id = status.package_id;
        self.lock_own_session(&status)?;
        let outcome = remove_protection(&self.context, request, progress, &op.cancel)?;
        let package = match outcome.package {
            PackageDisposition::Deleted => {
                if let Err(error) = self.catalogue.forget_package(package_id) {
                    tracing::warn!(code = %error.code, "could not remove a catalogue item");
                }
                PackageView::Deleted {}
            }
            PackageDisposition::Retained { launcher, package_dir } => PackageView::Retained { launcher, package_dir },
        };
        Ok(RemovedView {
            operation_id: op.id,
            journal_operation_id: outcome.operation_id,
            package_id: Some(package_id),
            restored: outcome.restored,
            package,
            extra_files: outcome.extra_files,
        })
    }

    fn list_pending(&self) -> LwResult<PendingList> {
        let report = list_pending(&self.context)?;
        Ok(PendingList {
            operations: report
                .operations
                .into_iter()
                .map(|entry| PendingView {
                    operation_id: entry.operation_id,
                    kind: entry.kind,
                    phase: entry.phase,
                    parent: entry.parent,
                    description: entry.description,
                    needs_password: entry.needs_password,
                    last_error: entry.last_error,
                })
                .collect(),
            unreadable: report
                .unreadable
                .into_iter()
                .map(|record| UnreadableRecordView {
                    path: record.path,
                    code: record.error.code,
                    message: record.error.message,
                })
                .collect(),
        })
    }

    fn recover(
        &self,
        op: &RunningOperation,
        args: RecoverArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<RecoveredView> {
        let decision = match args.decision {
            RecoveryChoice::Automatic => RecoveryDecision::Automatic,
            RecoveryChoice::RollBack => RecoveryDecision::RollBack,
            RecoveryChoice::RollForward => RecoveryDecision::RollForward,
        };
        let result = if let Some(replacement) = args.replacement_password.as_ref() {
            if args.decision != RecoveryChoice::Automatic {
                return Err(LwError::new(
                    ErrorCode::InvalidSelection,
                    "password change recovery selects the safe action automatically",
                ));
            }
            let original = args
                .password
                .as_ref()
                .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "enter the original password as well"))?;
            lockwell_operations::rewrap::recover_password_change(
                &self.context,
                args.operation_id,
                original,
                replacement,
                progress,
                &op.cancel,
            )?
        } else {
            recover(&self.context, args.operation_id, args.password.as_ref(), decision, progress, &op.cancel)?
        };
        Ok(RecoveredView {
            operation_id: op.id,
            journal_operation_id: result.operation_id,
            state: result.state,
            message: result.message,
        })
    }

    fn inspect_claim(&self, path: &Path) -> LwResult<ClaimRecoveryView> {
        let report = inspect_stale_claim(&self.context, path, &self.local_use())?;
        Ok(ClaimRecoveryView {
            launcher: report.launcher,
            display_name: report.display_name,
            package_id: report.package_id,
            description: report.claim.describe(),
            last_seen_unix: report.last_seen_unix,
            damaged_marker: report.damaged_marker,
            claim: report.claim.into(),
        })
    }

    fn clear_stale_claim(&self, args: ClearStaleClaimArgs) -> LwResult<ClaimClearedView> {
        let request =
            ClearClaimRequest { launcher: args.path, observed: args.observed.into(), confirmed: args.confirmed };
        let outcome = lockwell_operations::stale_claim::clear_stale_claim(&self.context, request, &self.local_use())?;
        if outcome.cleared
            && let Err(error) = self.catalogue.record_claim_cleared(outcome.report.package_id)
        {
            tracing::warn!(code = %error.code, "could not record the cleared claim in the local catalogue");
        }
        Ok(ClaimClearedView {
            launcher: outcome.report.launcher,
            display_name: outcome.report.display_name,
            package_id: outcome.report.package_id,
            cleared: outcome.cleared,
        })
    }

    fn inspect_conversion_claim(&self, path: &Path) -> LwResult<ConversionClaimView> {
        let report = inspect_conversion_claim(&self.context, path)?;
        Ok(ConversionClaimView {
            folder: report.folder,
            description: report.claim.describe(),
            claim: report.claim.into(),
        })
    }

    fn clear_conversion_claim(&self, args: ClearStaleClaimArgs) -> LwResult<ConversionClaimClearedView> {
        let request = ClearConversionClaimRequest {
            folder: args.path,
            observed: args.observed.into(),
            confirmed: args.confirmed,
        };
        let outcome = clear_stale_conversion_claim(&self.context, request)?;
        Ok(ConversionClaimClearedView { folder: outcome.report.folder, cleared: outcome.cleared })
    }
}

fn original_policy(keep_original: bool) -> OriginalPolicy {
    if keep_original {
        OriginalPolicy::Keep
    } else {
        OriginalPolicy::Delete
    }
}

fn preflight_view(result: ProtectPreflight) -> PreflightView {
    // The sync note comes first: it's about where the item lives, not a file in it.
    let sync = result.sync_service.as_deref().map(lockwell_platform::sync_note);
    let described = lockwell_operations::describe_warnings(&result.warnings);
    let total = described.len() as u64 + u64::from(sync.is_some());
    let warnings = sync.into_iter().chain(described).take(MAX_WARNINGS).collect();
    PreflightView {
        source: result.source,
        parent: result.parent,
        name: result.name,
        kind: result.kind,
        files: result.inventory.files,
        dirs: result.inventory.dirs,
        bytes: result.inventory.bytes,
        warnings,
        warnings_total: total,
        required_bytes: result.required_bytes,
        available_bytes: result.available_bytes,
        is_network: result.is_network,
    }
}

fn item_view(status: ItemStatus, unlocked_session: Option<SessionId>, sync: Option<SyncView>) -> ItemView {
    let (state, purpose) = match &status.claim {
        ClaimStatus::Free => (ClaimState::Free, None),
        ClaimStatus::Held(info) => (ClaimState::Held, Some(info.purpose)),
        ClaimStatus::Incomplete => (ClaimState::Incomplete, None),
        ClaimStatus::Unreadable(_) => (ClaimState::Unreadable, None),
    };
    ItemView {
        launcher: status.launcher,
        display_name: status.display_name,
        kind: status.kind,
        package_id: status.package_id,
        claim: ClaimView { state, purpose, description: status.claim.describe() },
        pending_operation: status.pending_operation.map(|marker| MarkerView {
            operation_id: marker.operation_id,
            kind: marker.kind,
            phase: marker.phase,
        }),
        unlocked_session,
        has_reminder: status.has_reminder,
        sync,
    }
}

/// What a lock nobody asked for tells the user when the last changes to `files` files of the
/// item `name` didn't reach storage. How many files, never which.
pub fn lost_changes_message(name: &str, files: u64) -> String {
    let files = if files == 1 {
        "1 file".to_string()
    } else {
        format!("{files} files")
    };
    format!(
        "{name} was locked, but the last changes to {files} couldn't be saved. Saving them failed, for example \
         because the disk was full or the share went away, and the programs that saved them may not have said so. \
         Open the item and check the files you changed last."
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Condvar;
    use std::sync::mpsc;
    use std::time::Duration;

    use lockwell_core::{CancelToken, EngineVaultId, ItemKind, NoProgress, OperationId, Secret};
    use lockwell_engine_api::{
        CloseReport, EngineInfo, MockController, MockEngine, MountActivity, MountInfo, MountTarget, TreeEntry,
        TreeSummary, UnmountOutcome, VaultAudit, VaultEngine, VaultHandle,
    };
    use lockwell_operations::context::FakePlatform;
    use lockwell_operations::{EngineFactory, Journal, NoFaults};

    use super::*;
    use crate::protocol::{LongOperation, ObservedClaim, SettingsUpdate};

    const PASSWORD: &str = "synthetic backend test password";
    const WAIT: Duration = Duration::from_secs(10);

    fn password() -> Secret {
        Secret::from_string(PASSWORD.to_owned())
    }

    /// A one-shot trap: once armed, the next thread to pass is held until released.
    #[derive(Default)]
    struct Trap {
        state: Mutex<TrapState>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct TrapState {
        armed: bool,
        caught: bool,
        released: bool,
    }

    impl Trap {
        fn arm(&self) {
            *self.state.lock().unwrap() = TrapState { armed: true, ..TrapState::default() };
        }

        fn pass(&self) {
            let mut state = self.state.lock().unwrap();
            if !state.armed {
                return;
            }
            state.armed = false;
            state.caught = true;
            self.changed.notify_all();
            while !state.released {
                state = self.changed.wait(state).unwrap();
            }
        }

        fn wait_caught(&self) {
            let state = self.state.lock().unwrap();
            let (state, _) = self.changed.wait_timeout_while(state, WAIT, |s| !s.caught).unwrap();
            assert!(state.caught, "nothing reached the trap");
        }

        fn release(&self) {
            self.state.lock().unwrap().released = true;
            self.changed.notify_all();
        }
    }

    struct Factory {
        engine: MockController,
        spawn: Arc<Trap>,
        unmount: Arc<Trap>,
    }

    impl EngineFactory for Factory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            self.spawn.pass();
            Ok(Box::new(TrappedEngine {
                inner: MockEngine::with_controller(self.engine.clone()),
                unmount: Arc::clone(&self.unmount),
            }))
        }
    }

    /// The mock engine, with a trap in front of `unmount`.
    struct TrappedEngine {
        inner: MockEngine,
        unmount: Arc<Trap>,
    }

    impl VaultEngine for TrappedEngine {
        fn hello(&mut self) -> LwResult<EngineInfo> {
            self.inner.hello()
        }
        fn initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId> {
            self.inner.initialize(vault_dir, password)
        }
        fn authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle> {
            self.inner.authenticate(vault_dir, password)
        }
        fn import_tree(
            &mut self,
            vault: &VaultHandle,
            source_root: &Path,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.inner.import_tree(vault, source_root, on_entry, progress, cancel)
        }
        fn list_tree(
            &mut self,
            vault: &VaultHandle,
            hashes: bool,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.inner.list_tree(vault, hashes, on_entry, progress, cancel)
        }
        fn export_tree(
            &mut self,
            vault: &VaultHandle,
            dest_root: &Path,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.inner.export_tree(vault, dest_root, on_entry, progress, cancel)
        }
        fn close(&mut self, vault: VaultHandle) -> LwResult<()> {
            self.inner.close(vault)
        }
        fn rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()> {
            self.inner.rewrap_stage(vault_dir, op, old, new)
        }
        fn rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()> {
            self.inner.rewrap_commit(vault_dir, op, new)
        }
        fn rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool> {
            self.inner.rewrap_finish(vault_dir, op, new, old)
        }
        fn rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()> {
            self.inner.rewrap_abort(vault_dir, op)
        }
        fn mount(
            &mut self,
            vault: &VaultHandle,
            target: &MountTarget,
            mode: AccessMode,
            volume_name: &str,
        ) -> LwResult<MountInfo> {
            self.inner.mount(vault, target, mode, volume_name)
        }
        fn mount_with_root(
            &mut self,
            vault: &VaultHandle,
            target: &MountTarget,
            mode: AccessMode,
            volume_name: &str,
            root: Option<&str>,
        ) -> LwResult<MountInfo> {
            self.inner.mount_with_root(vault, target, mode, volume_name, root)
        }
        fn import_file(
            &mut self,
            vault: &VaultHandle,
            source_file: &Path,
            dest_path: &str,
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeEntry> {
            self.inner.import_file(vault, source_file, dest_path, progress, cancel)
        }
        fn export_file(
            &mut self,
            vault: &VaultHandle,
            src_path: &str,
            dest_file: &Path,
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeEntry> {
            self.inner.export_file(vault, src_path, dest_file, progress, cancel)
        }
        fn write_metadata(&mut self, vault: &VaultHandle, path: &str, json: &str) -> LwResult<()> {
            self.inner.write_metadata(vault, path, json)
        }
        fn read_metadata(&mut self, vault: &VaultHandle, path: &str) -> LwResult<Option<String>> {
            self.inner.read_metadata(vault, path)
        }
        fn audit_vault(&mut self, vault: &VaultHandle, cancel: &CancelToken) -> LwResult<VaultAudit> {
            self.inner.audit_vault(vault, cancel)
        }
        fn mount_activity(&mut self, vault: &VaultHandle) -> LwResult<MountActivity> {
            self.inner.mount_activity(vault)
        }
        fn has_exited(&mut self) -> bool {
            self.inner.has_exited()
        }
        fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport> {
            self.unmount_outcome(vault).map(|outcome| outcome.report)
        }
        fn unmount_outcome(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
            self.unmount.pass();
            self.inner.unmount_outcome(vault)
        }
        fn shutdown(self: Box<Self>) -> LwResult<()> {
            Box::new(self.inner).shutdown()
        }
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        engine: MockController,
        /// Records what was opened, and never starts anything.
        platform: Arc<FakePlatform>,
        spawn: Arc<Trap>,
        unmount: Arc<Trap>,
        /// In front of the check that a session's mount point is still its drive.
        drive: Arc<Trap>,
        backend: Arc<LocalBackend>,
        /// What the fake mount scan reports as Lockwell drives on this computer.
        foreign_mounts: Arc<Mutex<Vec<PathBuf>>>,
        /// The mount points each scan was told to skip.
        scans: Arc<Mutex<Vec<Vec<PathBuf>>>>,
        /// The launchers of every warning before an automatic lock.
        notices: Arc<Mutex<Vec<PathBuf>>>,
        /// The launchers of every notice after a lock nobody asked for.
        warnings: Arc<Mutex<Vec<PathBuf>>>,
    }

    fn fixture(catalogue: impl FnOnce(&Path) -> Catalogue) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        // On macOS the temp folder is under /var, a link to /private/var, and Lockwell
        // refuses any link above an item. Windows TEMP may contain an 8.3 short name.
        #[cfg(unix)]
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let engine = MockController::new();
        engine.enable_fake_mount(true);
        let spawn = Arc::new(Trap::default());
        let unmount = Arc::new(Trap::default());
        let platform = Arc::new(FakePlatform::new(&root.join("mounts")));
        let context = OpContext {
            engines: Arc::new(Factory {
                engine: engine.clone(),
                spawn: Arc::clone(&spawn),
                unmount: Arc::clone(&unmount),
            }),
            journal: Journal::open(&root.join("journal")).unwrap(),
            platform: platform.clone(),
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        };
        let catalogue = Arc::new(catalogue(&root));
        let foreign_mounts = Arc::new(Mutex::new(Vec::new()));
        let scans = Arc::new(Mutex::new(Vec::new()));
        let scan: MountScan = {
            let (foreign_mounts, scans) = (Arc::clone(&foreign_mounts), Arc::clone(&scans));
            Arc::new(move |skip: &[PathBuf]| {
                scans.lock().unwrap().push(skip.to_vec());
                foreign_mounts.lock().unwrap().clone()
            })
        };
        let notices = Arc::new(Mutex::new(Vec::new()));
        let notice: AutoLockNotice = {
            let notices = Arc::clone(&notices);
            Arc::new(move |launcher: &Path| notices.lock().unwrap().push(launcher.to_path_buf()))
        };
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let warning: AutoLockNotice = {
            let warnings = Arc::clone(&warnings);
            Arc::new(move |launcher: &Path| warnings.lock().unwrap().push(launcher.to_path_buf()))
        };
        let drive = Arc::new(Trap::default());
        let drive_check: DriveCheck = {
            let drive = Arc::clone(&drive);
            Arc::new(move |mount_point: &Path| {
                drive.pass();
                crate::mounts::is_lockwell_drive(mount_point)
            })
        };
        let mut backend = LocalBackend::new(context, catalogue)
            .with_mount_scan(scan)
            .with_drive_check(drive_check)
            .with_auto_lock_notice(notice)
            .with_lock_warning(warning);
        // The lock comes at the next step after the warning.
        backend.auto_lock_warning = Duration::ZERO;
        let backend = Arc::new(backend);
        Fixture {
            _tmp: tmp,
            root,
            engine,
            platform,
            spawn,
            unmount,
            drive,
            backend,
            foreign_mounts,
            scans,
            notices,
            warnings,
        }
    }

    impl Fixture {
        /// Protect a new synthetic folder and return its launcher.
        fn protect(&self, name: &str) -> PathBuf {
            let source = self.root.join(name);
            std::fs::create_dir(&source).unwrap();
            std::fs::write(source.join("fixture.txt"), b"synthetic fixture bytes").unwrap();
            let op = self.backend.operations().begin(OperationId::new_random(), LongOperation::Protect).unwrap();
            let args = ProtectArgs {
                path: source,
                password: password(),
                confirmation: password(),
                keep_original: false,
                display_stem: None,
                acknowledged_quiescence: true,
                reminder: None,
            };
            let view = self.backend.protect_folder(&op, args, &mut NoProgress).unwrap();
            self.backend.operations().finish(op.id);
            view.launcher
        }

        /// Protect a new synthetic file and return its launcher.
        fn protect_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let source = self.root.join(name);
            std::fs::write(&source, bytes).unwrap();
            let op = self.backend.operations().begin(OperationId::new_random(), LongOperation::Protect).unwrap();
            let args = ProtectArgs {
                path: source,
                password: password(),
                confirmation: password(),
                keep_original: false,
                display_stem: None,
                acknowledged_quiescence: true,
                reminder: None,
            };
            let view = self.backend.protect_file(&op, args, &mut NoProgress).unwrap();
            self.backend.operations().finish(op.id);
            view.launcher
        }

        /// What the mount of an unlocked file shows: the mock mount shows nothing, a real one
        /// shows the file.
        fn show_on_mount(&self, session: &SessionView) -> PathBuf {
            let file = session.primary_file.clone().expect("a protected file names its file");
            std::fs::write(&file, b"synthetic content on the mount").unwrap();
            file
        }

        fn opened(&self) -> (Vec<PathBuf>, Vec<PathBuf>) {
            (self.platform.opened.lock().unwrap().clone(), self.platform.opened_files.lock().unwrap().clone())
        }

        fn package_id(&self, launcher: &Path) -> PackageId {
            self.backend.inspect_item(launcher).unwrap().package_id
        }

        /// Open without launching anything, like every test.
        fn open(&self, launcher: &Path, password: Option<Secret>) -> LwResult<OpenOutcome> {
            self.open_with(launcher, password, false)
        }

        fn open_with(&self, launcher: &Path, password: Option<Secret>, launch: bool) -> LwResult<OpenOutcome> {
            self.backend.open_item(OpenArgs {
                path: launcher.to_path_buf(),
                password,
                read_only: false,
                launch,
                sync_edit: None,
            })
        }

        fn reopen(&self, launcher: &Path, launch: bool) -> SessionView {
            match self.open_with(launcher, None, launch).unwrap() {
                OpenOutcome::AlreadyUnlocked(session) => session,
                other => panic!("expected the existing session, got {other:?}"),
            }
        }

        fn unlock(&self, launcher: &Path) -> SessionView {
            match self.open(launcher, Some(password())).unwrap() {
                OpenOutcome::Unlocked(session) => session,
                other => panic!("expected a fresh unlock, got {other:?}"),
            }
        }

        fn change_password(&self, launcher: &Path, old: &str, new: &str) -> LwResult<PasswordChangedView> {
            let op = self.backend.operations().begin(OperationId::new_random(), LongOperation::ChangePassword).unwrap();
            let secret = |text: &str| Secret::from_string(text.to_owned());
            let args = ChangePasswordArgs {
                path: launcher.to_path_buf(),
                old: secret(old),
                new: secret(new),
                confirmation: secret(new),
                reminder: None,
            };
            let result = self.backend.change_password(&op, args, &mut NoProgress);
            self.backend.operations().finish(op.id);
            result
        }

        fn restore(&self, launcher: &Path, destination: &str) -> LwResult<RemovedView> {
            self.restore_as(launcher, Some(destination))
        }

        fn restore_as(&self, launcher: &Path, destination: Option<&str>) -> LwResult<RemovedView> {
            let op =
                self.backend.operations().begin(OperationId::new_random(), LongOperation::RemoveProtection).unwrap();
            let args = RemoveProtectionArgs {
                path: launcher.to_path_buf(),
                password: password(),
                destination_name: destination.map(str::to_owned),
                delete_package: false,
                acknowledged_plaintext: true,
            };
            let result = self.backend.remove_protection(&op, args, &mut NoProgress);
            self.backend.operations().finish(op.id);
            result
        }

        fn pending(&self) -> usize {
            let list = self.backend.list_pending().unwrap();
            list.operations.len() + list.unreadable.len()
        }

        /// What a controller that stopped while the item was unlocked leaves behind: the
        /// session's claim on the share, and nothing in this controller's registry.
        fn leave_stale_claim(&self, launcher: &Path) {
            let request = UnlockRequest {
                launcher: launcher.to_path_buf(),
                password: password(),
                mode: AccessMode::ReadWrite,
                open_file_manager: false,
            };
            drop(unlock(&self.backend.context, request).unwrap());
        }

        fn clear_claim(&self, launcher: &Path, observed: ObservedClaim, confirmed: bool) -> LwResult<ClaimClearedView> {
            self.backend.clear_stale_claim(ClearStaleClaimArgs { path: launcher.to_path_buf(), observed, confirmed })
        }
    }

    #[test]
    fn items_in_sync_folders_open_as_the_setting_and_the_user_say() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Synced folder");
        // Dropbox keeps this marker in the top folder it syncs.
        std::fs::write(fx.root.join(".dropbox"), b"{}").unwrap();
        let open = |edit: Option<bool>| {
            let args = OpenArgs {
                path: launcher.clone(),
                password: Some(password()),
                read_only: false,
                sync_edit: edit,
                launch: false,
            };
            match fx.backend.open_item(args).unwrap() {
                OpenOutcome::Unlocked(session) => session,
                other => panic!("expected an unlock, got {other:?}"),
            }
        };
        let sync = |fx: &Fixture| fx.backend.inspect_item(&launcher).unwrap().sync.expect("in a sync folder");
        let set = |policy| {
            let update = SettingsUpdate { sync_folders: Some(policy), ..Default::default() };
            fx.backend.catalogue.update_settings(&update).unwrap();
        };

        // The default: read-only, even when editing is asked for.
        let view = sync(&fx);
        assert_eq!((view.service.as_str(), view.policy, view.read_only), ("Dropbox", SyncFolderPolicy::ReadOnly, true));
        let session = open(Some(true));
        assert!(session.read_only);
        assert!(session.notice.as_deref().unwrap_or_default().contains("opened read-only"), "{session:?}");
        fx.backend.lock(session.session_id).unwrap();

        // Ask: read-only the first time, then the user's choice, which is remembered.
        set(SyncFolderPolicy::Ask);
        assert!(sync(&fx).read_only);
        assert!(open(None).read_only, "no choice yet: read-only");
        fx.backend.lock(fx.backend.list_sessions()[0].session_id).unwrap();
        let session = open(Some(true));
        assert!(!session.read_only);
        fx.backend.lock(session.session_id).unwrap();
        assert!(!sync(&fx).read_only, "the choice is remembered");
        let session = open(None);
        assert!(!session.read_only, "no choice: the last one");
        fx.backend.lock(session.session_id).unwrap();

        // Allow: editing, with the warning.
        set(SyncFolderPolicy::Allow);
        let session = open(Some(false));
        assert!(!session.read_only, "the choice only counts under ask");
        assert!(session.notice.as_deref().unwrap_or_default().contains("can conflict"), "{session:?}");
        fx.backend.lock(session.session_id).unwrap();

        // Outside a sync folder nothing changes.
        std::fs::remove_file(fx.root.join(".dropbox")).unwrap();
        assert_eq!(fx.backend.inspect_item(&launcher).unwrap().sync, None);
    }

    /// A lock whose engine counted failed writes still locks, and the count reaches the lock
    /// reply and the lock-all result. A drive that ended without a confirmed flush ends the
    /// session with an error that says what to do, instead of keeping it for retries that
    /// can't help.
    #[test]
    fn locks_report_failed_writes_and_end_sessions_whose_drive_ended_unconfirmed() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Saved folder");
        let open = || {
            let args = OpenArgs {
                path: launcher.clone(),
                password: Some(password()),
                read_only: false,
                sync_edit: None,
                launch: false,
            };
            match fx.backend.open_item(args).unwrap() {
                OpenOutcome::Unlocked(session) => session,
                other => panic!("expected an unlock, got {other:?}"),
            }
        };
        let session = open();
        fx.engine.set_failed_writes(2);
        assert_eq!(fx.backend.lock_with_report(session.session_id).unwrap(), LockReport { failed_writes: 2 });
        assert!(fx.backend.list_sessions().is_empty());

        let session = open();
        let all = fx.backend.lock_all();
        assert_eq!(all.locked, [session.session_id]);
        assert_eq!(all.failed_writes.len(), 1);
        assert_eq!(
            (all.failed_writes[0].failed_writes, all.failed_writes[0].display_name.as_str()),
            (2, "Saved folder")
        );

        fx.engine.set_failed_writes(0);
        let session = open();
        fx.engine.set_unmount_report(CloseReport::Uncertain);
        fx.engine.set_unmount_ends_mount(true);
        let error = fx.backend.lock(session.session_id).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("recover-claim"), "{error}");
        assert!(fx.backend.list_sessions().is_empty(), "the session ended");
    }

    #[test]
    fn reminders_are_shown_on_request_and_need_the_password_to_change() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Reminded folder");
        assert!(!fx.backend.inspect_item(&launcher).unwrap().has_reminder);
        assert_eq!(fx.backend.show_reminder(&launcher).unwrap(), None);
        let set = |password: &str, reminder: Option<&str>| {
            fx.backend.set_reminder(SetReminderArgs {
                path: launcher.clone(),
                password: Secret::from_string(password.to_owned()),
                reminder: reminder.map(str::to_owned),
            })
        };
        assert_eq!(
            set("a wrong synthetic password", Some("x")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        assert_eq!(set(PASSWORD, Some(PASSWORD)).unwrap_err().code, ErrorCode::InvalidSelection);
        assert_eq!(set(PASSWORD, Some("my first pet")).unwrap().as_deref(), Some("my first pet"));
        assert!(fx.backend.inspect_item(&launcher).unwrap().has_reminder);
        assert_eq!(fx.backend.show_reminder(&launcher).unwrap().as_deref(), Some("my first pet"));
        // A password change without a new reminder removes the old one.
        let changed = fx.change_password(&launcher, PASSWORD, "a new synthetic password").unwrap();
        assert_eq!(changed.notice, None);
        assert!(!fx.backend.inspect_item(&launcher).unwrap().has_reminder);
    }

    /// An automatic lock that lost changes tells the user: the notice is kept in the
    /// catalogue until it's dismissed, and the desktop app is asked to show it.
    #[test]
    fn an_automatic_lock_that_lost_changes_keeps_and_shows_a_notice() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Idle folder");
        let session = fx.unlock(&launcher);
        let tiny = Duration::from_millis(20);
        std::thread::sleep(tiny * 2);
        fx.engine.set_failed_writes(2);
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Warned);
        assert!(fx.warnings.lock().unwrap().is_empty(), "nothing to tell before the lock");
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Locked);
        assert_eq!(fx.warnings.lock().unwrap().as_slice(), std::slice::from_ref(&launcher));
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            (notices[0].launcher.as_path(), notices[0].display_name.as_str()),
            (launcher.as_path(), "Idle folder")
        );
        assert!(notices[0].message.contains("last changes to 2 files couldn't be saved"), "{}", notices[0].message);
        fx.backend.catalogue.dismiss_lock_notice(notices[0].package_id).unwrap();
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty());

        // A lock the user asked for reports in its reply, and keeps no notice.
        let session = fx.unlock(&launcher);
        assert_eq!(fx.backend.lock_with_report(session.session_id).unwrap().failed_writes, 2);
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty());
        assert_eq!(fx.warnings.lock().unwrap().len(), 1);
    }

    /// A session that ended without a clean lock during a lock-all isn't "still unlocked": it
    /// doesn't keep a shutdown waiting. Nobody sees a shutdown's reply, so its message is
    /// kept as a notice. A lock-all the user asked for shows it in the reply instead.
    #[test]
    fn lock_all_reports_ended_sessions_apart_from_unlocked_ones() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Ending folder");
        let session = fx.unlock(&launcher);
        fx.engine.set_unmount_report(CloseReport::Uncertain);
        fx.engine.set_unmount_ends_mount(true);
        let all = fx.backend.lock_all();
        assert!(all.still_unlocked.is_empty() && all.locked.is_empty(), "{all:?}");
        assert_eq!(all.ended.len(), 1);
        assert_eq!((all.ended[0].session_id, all.ended[0].code), (session.session_id, ErrorCode::RecoveryRequired));
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty(), "the user saw it in the reply");
        assert!(fx.backend.list_sessions().is_empty());

        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.engine.set_unmount_ends_mount(false);
        // The claim of the ended session stays for the guided recovery, so a second item.
        let other = fx.protect("Other folder");
        fx.unlock(&other);
        fx.engine.set_unmount_report(CloseReport::Uncertain);
        fx.engine.set_unmount_ends_mount(true);
        let all = fx.backend.lock_all_unattended();
        assert_eq!((all.ended.len(), all.still_unlocked.len()), (1, 0));
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("recover-claim"), "{}", notices[0].message);
        assert_eq!(fx.warnings.lock().unwrap().as_slice(), std::slice::from_ref(&other));
    }

    #[test]
    fn an_idle_item_is_warned_then_locked() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Idle folder");
        let session = fx.unlock(&launcher);
        let tiny = Duration::from_millis(20);
        std::thread::sleep(tiny * 2);

        // The first idle step only warns, and the session shows when it locks.
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Warned);
        assert_eq!(fx.notices.lock().unwrap().as_slice(), std::slice::from_ref(&launcher));
        let listed = fx.backend.list_sessions();
        assert!(listed[0].auto_lock_at_unix.is_some(), "{listed:?}");

        // Keep unlocked calls it off and starts the idle time again.
        let kept = fx.backend.keep_unlocked(session.session_id).unwrap();
        assert_eq!(kept.auto_lock_at_unix, None);
        assert_eq!(fx.backend.list_sessions()[0].auto_lock_at_unix, None);

        // Idle again: a warning, then the lock at the next step.
        std::thread::sleep(tiny * 2);
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Warned);
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Locked);
        assert!(fx.backend.list_sessions().is_empty());
        assert_eq!(fx.notices.lock().unwrap().len(), 2);
        assert_eq!(
            fx.backend.keep_unlocked(session.session_id).unwrap_err().code,
            ErrorCode::InvalidSelection,
            "nothing is left to keep unlocked"
        );
    }

    #[test]
    fn file_activity_on_the_drive_keeps_an_item_unlocked() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Busy folder");
        let session = fx.unlock(&launcher);
        let tiny = Duration::from_millis(20);
        std::thread::sleep(tiny * 2);
        // A file is open on the drive right now.
        fx.engine.set_mount_activity(MountActivity { open_handles: 1, idle: Duration::ZERO, failed_writes: 0 });
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Active);
        assert!(fx.notices.lock().unwrap().is_empty(), "no warning while the item is used");
        assert!(fx.backend.list_sessions()[0].idle_secs < 1, "the use counts as activity");

        // A warning already shown is called off by file activity too.
        fx.engine.set_mount_activity(MountActivity { open_handles: 0, idle: Duration::MAX, failed_writes: 0 });
        std::thread::sleep(tiny * 2);
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Warned);
        fx.engine.set_mount_activity(MountActivity { open_handles: 0, idle: Duration::ZERO, failed_writes: 0 });
        assert_eq!(fx.backend.auto_lock(session.session_id, tiny).unwrap(), AutoLock::Active);
        assert_eq!(fx.backend.list_sessions()[0].auto_lock_at_unix, None);
        fx.backend.lock(session.session_id).unwrap();
    }

    #[test]
    fn claims_get_heartbeats_and_a_lost_claim_locks_the_item() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared folder");
        let session = fx.unlock(&launcher);
        let coordination =
            lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher)).coordination_dir;
        fx.backend.maintain_claims();
        assert!(lockwell_coordinator::read_heartbeat(&coordination).unwrap().is_some(), "a heartbeat was written");
        assert_eq!(fx.backend.list_sessions().len(), 1);

        // Another device clears the claim (it thought this one was gone) and takes it.
        let observed = lockwell_coordinator::inspect(&coordination).unwrap();
        lockwell_coordinator::clear_stale(&coordination, &observed).unwrap();
        let theirs = lockwell_coordinator::acquire(
            &coordination,
            lockwell_coordinator::ClaimPurpose::Session,
            lockwell_coordinator::ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap();
        // The next check finds out and locks the item here, leaving their claim alone.
        fx.backend.heartbeat_now(session.session_id);
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty(), "the item was locked here");
        assert!(matches!(
            lockwell_coordinator::inspect(&coordination).unwrap(),
            lockwell_coordinator::ClaimStatus::Held(info) if info.device_label.as_deref() == Some("Other laptop")
        ));
        lockwell_coordinator::release(theirs).unwrap();
    }

    #[test]
    fn a_claim_left_by_a_stopped_controller_is_cleared_after_confirmation() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Left behind");
        f.leave_stale_claim(&launcher);
        assert_eq!(f.open(&launcher, None).unwrap_err().code, ErrorCode::ItemBusy, "every open says busy");
        let view = f.backend.inspect_claim(&launcher).unwrap();
        assert_eq!(view.display_name, "Left behind");
        let ObservedClaim::Held { record } = &view.claim else { panic!("expected a held claim, got {view:?}") };
        assert_eq!(record.purpose, lockwell_coordinator::ClaimPurpose::Session);
        assert!(view.description.contains("for an unlock session"), "{}", view.description);

        let refused = f.clear_claim(&launcher, view.claim.clone(), false).unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidSelection, "{refused}");
        assert_eq!(f.open(&launcher, None).unwrap_err().code, ErrorCode::ItemBusy, "nothing was cleared");

        let cleared = f.clear_claim(&launcher, view.claim.clone(), true).unwrap();
        assert!(cleared.cleared);
        assert_eq!((cleared.package_id, cleared.display_name.as_str()), (view.package_id, "Left behind"));
        assert!(matches!(f.open(&launcher, None).unwrap(), OpenOutcome::NeedsPassword(_)));
        let session = f.unlock(&launcher);
        f.backend.lock(session.session_id).unwrap();
        // The clear is recorded in the local operation history.
        let rows = f.backend.catalogue.list_operations().unwrap();
        assert!(
            rows.iter().any(|row| row.kind == "clearStaleClaim"
                && row.package_id == Some(view.package_id)
                && row.phase == "complete"),
            "{rows:?}"
        );
        // Nothing left to clear.
        let again = f.backend.inspect_claim(&launcher).unwrap();
        assert_eq!(again.claim, ObservedClaim::Free {});
        assert!(!f.clear_claim(&launcher, again.claim, true).unwrap().cleared);
    }

    #[test]
    fn this_controllers_own_session_keeps_its_claim() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Open here");
        let session = f.unlock(&launcher);
        let error = f.backend.inspect_claim(&launcher).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("lockwell lock"), "{error}");
        // The exact claim, confirmed: still refused.
        let layout = lockwell_core::PackageLayout::new(launcher.parent().unwrap(), session.package_id);
        let observed = ObservedClaim::from(lockwell_coordinator::inspect(&layout.coordination_dir).unwrap());
        assert_eq!(f.clear_claim(&launcher, observed, true).unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(f.backend.list_sessions().len(), 1, "the item stays unlocked");
        f.backend.lock(session.session_id).unwrap();
        assert_eq!(f.backend.inspect_claim(&launcher).unwrap().claim, ObservedClaim::Free {});
    }

    #[test]
    fn a_lockwell_drive_this_controller_cant_account_for_stops_the_clear() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Orphaned drive");
        let other = f.protect("Open here");
        let own = f.unlock(&other);
        f.leave_stale_claim(&launcher);
        let drive = PathBuf::from(r"W:\");
        f.foreign_mounts.lock().unwrap().push(drive.clone());
        let error = f.backend.inspect_claim(&launcher).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains(&drive.display().to_string()), "{error}");
        // The scan was told to skip this controller's own mount, and only that.
        assert_eq!(f.scans.lock().unwrap().last().unwrap(), &vec![own.mount_point.clone()]);
        let observed = ObservedClaim::from(
            lockwell_coordinator::inspect(
                &lockwell_core::PackageLayout::new(launcher.parent().unwrap(), f.package_id(&launcher))
                    .coordination_dir,
            )
            .unwrap(),
        );
        assert_eq!(f.clear_claim(&launcher, observed.clone(), true).unwrap_err().code, ErrorCode::ItemBusy);
        // Once the drive is gone the claim can go.
        f.foreign_mounts.lock().unwrap().clear();
        assert!(f.clear_claim(&launcher, observed, true).unwrap().cleared);
        f.backend.lock(own.session_id).unwrap();
    }

    const NEW_PASSWORD: &str = "synthetic replacement backend password";

    #[test]
    fn open_checks_the_mount_provider_before_asking_for_a_password() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("No driver");
        f.engine.enable_fake_mount(false);
        let hellos = f.engine.calls("hello");
        for _ in 0..2 {
            assert_eq!(f.open(&launcher, None).unwrap_err().code, ErrorCode::DependencyMissing);
        }
        assert_eq!(f.engine.calls("hello") - hellos, 1, "a second double-click reuses the answer");
        assert!(f.backend.inspect_item(&launcher).unwrap().claim.state == ClaimState::Free);
        assert!(f.backend.list_sessions().is_empty());
    }

    #[test]
    fn a_ready_mount_provider_still_gets_the_password_prompt_and_an_open_item_stays_reachable() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Driver");
        assert!(matches!(f.open(&launcher, None).unwrap(), OpenOutcome::NeedsPassword(_)));
        let session = f.unlock(&launcher);
        // Already unlocked: the existing view opens without any check or prompt.
        f.engine.enable_fake_mount(false);
        let hellos = f.engine.calls("hello");
        match f.open(&launcher, None).unwrap() {
            OpenOutcome::AlreadyUnlocked(view) => assert_eq!(view.session_id, session.session_id),
            other => panic!("expected the existing session, got {other:?}"),
        }
        assert_eq!(f.engine.calls("hello"), hellos);
        f.backend.lock(session.session_id).unwrap();
    }

    #[test]
    fn change_password_and_restore_lock_this_controllers_session_first() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Maintained");
        f.unlock(&launcher);
        f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap();
        assert!(f.backend.list_sessions().is_empty(), "the session was locked first");
        assert!(f.backend.inspect_item(&launcher).unwrap().unlocked_session.is_none());
        let session = match f.open(&launcher, Some(Secret::from_string(NEW_PASSWORD.into()))).unwrap() {
            OpenOutcome::Unlocked(session) => session,
            other => panic!("expected a fresh unlock, got {other:?}"),
        };
        f.backend.lock(session.session_id).unwrap();
        f.change_password(&launcher, NEW_PASSWORD, PASSWORD).unwrap();

        f.unlock(&launcher);
        let restored = f.restore(&launcher, "Restored").unwrap();
        assert!(restored.restored.join("fixture.txt").is_file());
        assert!(f.backend.list_sessions().is_empty(), "the session was locked first");
    }

    #[test]
    fn open_files_stop_change_password_and_restore_before_anything_changes() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Busy files");
        let session = f.unlock(&launcher);
        f.engine.set_unmount_report(CloseReport::OpenHandles);
        assert_eq!(f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap_err().code, ErrorCode::OpenHandles);
        assert_eq!(f.restore(&launcher, "Restored").unwrap_err().code, ErrorCode::OpenHandles);
        assert!(!f.root.join("Restored").exists(), "nothing was restored");
        assert_eq!(f.pending(), 0, "no operation was started");
        let listed = f.backend.list_sessions();
        assert_eq!(listed.len(), 1, "the item stays unlocked");
        assert_eq!(listed[0].needs_attention, Some(ErrorCode::OpenHandles));
        // The password is unchanged: the old one still unlocks the item.
        f.engine.set_unmount_report(CloseReport::Clean);
        f.backend.lock(session.session_id).unwrap();
        f.unlock(&launcher);
    }

    #[test]
    fn a_request_that_cant_succeed_leaves_the_open_item_unlocked() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Still open");
        let session = f.unlock(&launcher);
        let op = f.backend.operations().begin(OperationId::new_random(), LongOperation::ChangePassword).unwrap();
        let secret = |text: &str| Secret::from_string(text.to_owned());
        let mismatched = ChangePasswordArgs {
            path: launcher.clone(),
            old: password(),
            new: secret(NEW_PASSWORD),
            confirmation: secret("a different synthetic confirmation"),
            reminder: None,
        };
        let error = f.backend.change_password(&op, mismatched, &mut NoProgress).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection);
        let unacknowledged = RemoveProtectionArgs {
            path: launcher.clone(),
            password: password(),
            destination_name: None,
            delete_package: false,
            acknowledged_plaintext: false,
        };
        let error = f.backend.remove_protection(&op, unacknowledged, &mut NoProgress).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection);
        f.backend.operations().finish(op.id);
        let listed = f.backend.list_sessions();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].session_id, listed[0].needs_attention), (session.session_id, None));
        f.backend.lock(session.session_id).unwrap();
    }

    #[test]
    fn another_devices_claim_still_makes_change_password_and_restore_busy() {
        use lockwell_coordinator::{ClaimIds, ClaimPurpose};
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Elsewhere");
        let package_id = f.backend.inspect_item(&launcher).unwrap().package_id;
        let layout = lockwell_core::PackageLayout::new(launcher.parent().unwrap(), package_id);
        let other = lockwell_coordinator::acquire(
            &layout.coordination_dir,
            ClaimPurpose::Session,
            ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            None,
        )
        .unwrap();
        assert_eq!(f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(f.restore(&launcher, "Restored").unwrap_err().code, ErrorCode::ItemBusy);
        assert!(!f.root.join("Restored").exists());
        assert_eq!(f.pending(), 0);
        lockwell_coordinator::release(other).unwrap();
    }

    /// Run `work` on another thread and fail if it doesn't finish in time. `on_timeout`
    /// runs first, so blocked threads can end.
    fn finishes_in_time<T: Send + 'static>(
        what: &str,
        work: impl FnOnce() -> T + Send + 'static,
        on_timeout: impl FnOnce(),
    ) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(value) => value,
            Err(_) => {
                on_timeout();
                panic!("{what} was held back by work on another item");
            }
        }
    }

    #[test]
    fn busy_lock_leaves_the_item_open_and_reopenable() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Busy");
        let session = f.unlock(&launcher);
        f.engine.set_unmount_report(CloseReport::OpenHandles);
        assert_eq!(f.backend.lock(session.session_id).unwrap_err().code, ErrorCode::OpenHandles);
        // Still unlocked with a healthy mount: a double-click opens the existing view.
        match f.open(&launcher, None).unwrap() {
            OpenOutcome::AlreadyUnlocked(view) => {
                assert_eq!(view.session_id, session.session_id);
                assert_eq!(view.needs_attention, Some(ErrorCode::OpenHandles));
            }
            other => panic!("expected the existing session, got {other:?}"),
        }
        f.engine.set_unmount_report(CloseReport::Clean);
        f.backend.lock(session.session_id).unwrap();
        assert!(matches!(f.open(&launcher, None).unwrap(), OpenOutcome::NeedsPassword(_)));
    }

    #[test]
    fn uncertain_lock_keeps_the_session_but_refuses_to_reopen_it() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Uncertain");
        let session = f.unlock(&launcher);
        f.engine.set_unmount_report(CloseReport::Uncertain);
        assert_eq!(f.backend.lock(session.session_id).unwrap_err().code, ErrorCode::WriteOutcomeUnknown);
        assert_eq!(f.open(&launcher, None).unwrap_err().code, ErrorCode::RecoveryRequired);
        let listed = f.backend.list_sessions();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].needs_attention, Some(ErrorCode::WriteOutcomeUnknown));
        f.engine.set_unmount_report(CloseReport::Clean);
        f.backend.lock(session.session_id).unwrap();
        assert!(f.backend.list_sessions().is_empty());
    }

    #[test]
    fn a_slow_unlock_doesnt_hold_back_other_items() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let first = f.protect("First");
        let second = f.protect("Second");
        let unlocked = f.unlock(&first);
        f.spawn.arm();
        let backend = Arc::clone(&f.backend);
        let path = second.clone();
        let slow = std::thread::spawn(move || {
            backend.open_item(OpenArgs {
                path,
                password: Some(password()),
                read_only: false,
                launch: false,
                sync_edit: None,
            })
        });
        f.spawn.wait_caught();
        let release = || f.spawn.release();

        let backend = Arc::clone(&f.backend);
        let listed = finishes_in_time("listing sessions", move || backend.list_sessions(), release);
        assert_eq!(listed.len(), 1);
        let backend = Arc::clone(&f.backend);
        let path = second.clone();
        let again = finishes_in_time(
            "a second unlock of the same item",
            move || {
                backend.open_item(OpenArgs {
                    path,
                    password: Some(password()),
                    read_only: false,
                    launch: false,
                    sync_edit: None,
                })
            },
            release,
        );
        assert_eq!(again.unwrap_err().code, ErrorCode::ItemBusy);
        let backend = Arc::clone(&f.backend);
        let id = unlocked.session_id;
        finishes_in_time("locking another item", move || backend.lock(id), release).unwrap();

        f.spawn.release();
        assert!(matches!(slow.join().unwrap().unwrap(), OpenOutcome::Unlocked(_)));
        assert_eq!(f.backend.list_sessions().len(), 1);
        assert!(f.backend.registry().opening.is_empty());
    }

    #[test]
    fn a_slow_lock_doesnt_hold_back_other_items() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let first = f.protect("First");
        let second = f.protect("Second");
        let a = f.unlock(&first);
        let b = f.unlock(&second);
        f.unmount.arm();
        let backend = Arc::clone(&f.backend);
        let slow = std::thread::spawn(move || backend.lock(a.session_id));
        f.unmount.wait_caught();
        let release = || f.unmount.release();

        let backend = Arc::clone(&f.backend);
        let listed = finishes_in_time("listing sessions", move || backend.list_sessions(), release);
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|view| view.session_id == a.session_id && view.locking));
        let backend = Arc::clone(&f.backend);
        let activity = finishes_in_time("the idle check", move || backend.session_activity(), release);
        assert!(activity.iter().any(|entry| entry.session_id == a.session_id && entry.locking));
        let backend = Arc::clone(&f.backend);
        let path = first.clone();
        let reopen = finishes_in_time(
            "opening the item being locked",
            move || {
                backend.open_item(OpenArgs { path, password: None, read_only: false, launch: false, sync_edit: None })
            },
            release,
        );
        assert_eq!(reopen.unwrap_err().code, ErrorCode::ItemBusy);
        let backend = Arc::clone(&f.backend);
        let twice = finishes_in_time("a second lock of the same item", move || backend.lock(a.session_id), release);
        assert_eq!(twice.unwrap_err().code, ErrorCode::ItemBusy);
        let backend = Arc::clone(&f.backend);
        let inspected = finishes_in_time("inspecting the item", move || backend.inspect_item(&first), release);
        assert_eq!(inspected.unwrap().unlocked_session, Some(a.session_id));
        let backend = Arc::clone(&f.backend);
        finishes_in_time("locking another item", move || backend.lock(b.session_id), release).unwrap();

        f.unmount.release();
        slow.join().unwrap().unwrap();
        assert!(f.backend.list_sessions().is_empty());
        assert!(f.backend.registry().locking.is_empty());
    }

    #[test]
    fn an_item_taken_out_for_a_check_is_still_unlocked() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Checked");
        let session = f.unlock(&launcher);
        // As during a claim heartbeat or a look at the drive's file activity.
        let out = f.backend.check_out(session.session_id).expect("the session can be taken out");
        assert_eq!(f.backend.inspect_item(&launcher).unwrap().unlocked_session, Some(session.session_id));
        assert_eq!(f.backend.list_sessions().len(), 1);
        drop(out);
        assert_eq!(f.backend.inspect_item(&launcher).unwrap().unlocked_session, Some(session.session_id));
        f.backend.lock(session.session_id).unwrap();
        assert_eq!(f.backend.inspect_item(&launcher).unwrap().unlocked_session, None);
    }

    #[test]
    fn reopening_an_item_doesnt_hold_back_others_while_its_drive_answers() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let first = f.protect("First");
        let second = f.protect("Second");
        let a = f.unlock(&first);
        let b = f.unlock(&second);
        f.drive.arm();
        let backend = Arc::clone(&f.backend);
        let path = first.clone();
        let slow = std::thread::spawn(move || {
            backend.open_item(OpenArgs { path, password: None, read_only: false, launch: false, sync_edit: None })
        });
        f.drive.wait_caught();
        let release = || f.drive.release();

        let backend = Arc::clone(&f.backend);
        let listed = finishes_in_time("listing sessions", move || backend.list_sessions(), release);
        assert_eq!(listed.len(), 2, "the item being checked is still listed");
        let backend = Arc::clone(&f.backend);
        let path = first.clone();
        let inspected = finishes_in_time("inspecting the item", move || backend.inspect_item(&path), release);
        assert_eq!(inspected.unwrap().unlocked_session, Some(a.session_id), "it's still unlocked");
        let backend = Arc::clone(&f.backend);
        let path = first.clone();
        let again = finishes_in_time(
            "a second open of the same item",
            move || {
                backend.open_item(OpenArgs { path, password: None, read_only: false, launch: false, sync_edit: None })
            },
            release,
        );
        assert_eq!(again.unwrap_err().code, ErrorCode::ItemBusy);
        let backend = Arc::clone(&f.backend);
        let path = second.clone();
        let other = finishes_in_time(
            "opening another item",
            move || {
                backend.open_item(OpenArgs { path, password: None, read_only: false, launch: false, sync_edit: None })
            },
            release,
        );
        assert!(matches!(other.unwrap(), OpenOutcome::AlreadyUnlocked(view) if view.session_id == b.session_id));
        let backend = Arc::clone(&f.backend);
        finishes_in_time("locking another item", move || backend.lock(b.session_id), release).unwrap();

        f.drive.release();
        assert!(
            matches!(slow.join().unwrap().unwrap(), OpenOutcome::AlreadyUnlocked(view) if view.session_id == a.session_id)
        );
        assert!(f.backend.registry().checking.is_empty(), "the session was put back");
        f.backend.lock(a.session_id).unwrap();
        assert!(f.backend.list_sessions().is_empty());
    }

    #[test]
    fn a_failing_catalogue_never_blocks_protecting_or_opening() {
        let f = fixture(|root| {
            let catalogue = Catalogue::open(&root.join("data").join("catalogue.sqlite3"));
            catalogue.refuse_writes_for_tests();
            catalogue
        });
        let launcher = f.protect("Catalogue");
        let session = f.unlock(&launcher);
        assert!(f.backend.catalogue.list_items().unwrap().is_empty(), "the write should have failed");
        assert!(matches!(f.open(&launcher, None).unwrap(), OpenOutcome::AlreadyUnlocked(_)));
        f.backend.lock(session.session_id).unwrap();
    }

    #[test]
    fn a_file_is_protected_unlocked_and_opened_again_by_its_rules() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let source = f.root.join("Tax return 2025.pdf");
        std::fs::write(&source, b"synthetic tax return").unwrap();
        let preflight = f.backend.preflight_protect_file(&source).unwrap();
        assert_eq!((preflight.kind, preflight.files, preflight.bytes), (ItemKind::File, 1, 20));
        assert_eq!(preflight.name, "Tax return 2025.pdf");
        assert!(f.backend.preflight_protect(&source).is_err(), "a file isn't a folder");
        assert!(f.backend.preflight_protect_file(&f.root).is_err(), "a folder isn't a file");
        std::fs::remove_file(&source).unwrap();
        let launcher = f.protect_file("Tax return 2025.pdf", b"synthetic tax return");
        assert_eq!(launcher, f.root.join("Tax return 2025.pdf.lwfile"));
        assert!(!source.exists(), "the original goes once the copy is verified");
        let item = f.backend.inspect_item(&launcher).unwrap();
        assert_eq!((item.kind, item.display_name.as_str()), (ItemKind::File, "Tax return 2025.pdf"));
        let known = f.backend.catalogue.list_items().unwrap();
        assert_eq!(known.iter().map(|known| known.kind).collect::<Vec<_>>(), [ItemKind::File]);
        assert!(
            matches!(f.open(&launcher, None).unwrap(), OpenOutcome::NeedsPassword(item) if item.kind == ItemKind::File)
        );

        // Unlocked without launching: nothing starts, and the view names the file.
        let session = f.unlock(&launcher);
        assert_eq!(session.kind, ItemKind::File);
        let primary = session.mount_point.join("Tax return 2025.pdf");
        assert_eq!(session.primary_file.as_ref(), Some(&primary));
        // The first unlock on Windows carries the one-time notice about Java programs.
        let expected_notice = cfg!(windows).then_some(JAVA_SAVE_NOTICE);
        assert_eq!(session.notice.as_deref(), expected_notice);
        assert_eq!(f.opened(), (vec![], vec![]));

        // Opened again: the file opens with its default app, and nothing else does.
        f.show_on_mount(&session);
        let again = f.reopen(&launcher, true);
        assert_eq!((again.session_id, again.notice.as_deref()), (session.session_id, None));
        assert_eq!(again.primary_file.as_ref(), Some(&primary));
        assert_eq!(f.opened(), (vec![], vec![primary.clone()]));
        // Without launching, nothing starts.
        f.reopen(&launcher, false);
        assert_eq!(f.opened(), (vec![], vec![primary.clone()]));
        // Renamed through the mount: the folder opens instead, with a notice.
        std::fs::remove_file(&primary).unwrap();
        let moved = f.reopen(&launcher, true);
        assert!(moved.notice.as_deref().is_some_and(|notice| notice.contains("isn't in its unlocked folder")));
        assert_eq!(f.opened(), (vec![session.mount_point.clone()], vec![primary.clone()]));
        assert_eq!(f.backend.list_sessions()[0].kind, ItemKind::File);
        f.backend.lock(session.session_id).unwrap();
        assert!(f.backend.list_sessions().is_empty());
    }

    #[test]
    fn a_program_or_script_never_starts_and_a_folder_opens_by_the_launch_flag() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect_file("install.cmd", b"synthetic script");
        let session = match f.open_with(&launcher, Some(password()), true).unwrap() {
            OpenOutcome::Unlocked(session) => session,
            other => panic!("expected a fresh unlock, got {other:?}"),
        };
        assert!(session.notice.as_deref().is_some_and(|notice| notice.contains("programs or scripts")));
        assert_eq!(f.opened(), (vec![session.mount_point.clone()], vec![]));
        let script = f.show_on_mount(&session);
        let again = f.reopen(&launcher, true);
        assert!(again.notice.as_deref().is_some_and(|notice| notice.contains("programs or scripts")));
        assert_eq!(f.opened(), (vec![session.mount_point.clone(); 2], vec![]));
        std::fs::remove_file(script).unwrap();
        f.backend.lock(session.session_id).unwrap();

        let folder = f.protect("Folder");
        let session = f.unlock(&folder);
        assert_eq!(
            (session.kind, session.primary_file.as_ref(), session.notice.as_ref()),
            (ItemKind::Directory, None, None)
        );
        let before = f.opened().0.len();
        f.reopen(&folder, false);
        assert_eq!(f.opened().0.len(), before, "nothing starts without launching");
        let again = f.reopen(&folder, true);
        assert_eq!(again.notice, None);
        assert_eq!(f.opened().0.last(), Some(&session.mount_point));
        f.backend.lock(session.session_id).unwrap();
    }

    #[test]
    fn a_file_keeps_its_password_rules_and_restores_with_its_extra_files() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect_file("Notes.txt", b"synthetic notes");
        f.unlock(&launcher);
        f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap();
        assert!(f.backend.list_sessions().is_empty(), "the session was locked first");
        let error = f.open(&launcher, Some(password())).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
        let session = match f.open(&launcher, Some(Secret::from_string(NEW_PASSWORD.into()))).unwrap() {
            OpenOutcome::Unlocked(session) => session,
            other => panic!("expected a fresh unlock, got {other:?}"),
        };
        f.backend.lock(session.session_id).unwrap();
        f.change_password(&launcher, NEW_PASSWORD, PASSWORD).unwrap();

        // An editor left a file next to it in the unlocked folder.
        let vault = lockwell_core::PackageLayout::new(&f.root, f.package_id(&launcher)).vault_dir;
        let mut engine = MockEngine::new();
        let handle = engine.authenticate(&vault, &password()).unwrap();
        engine.write_vault_file(&handle, "content/~$Notes.txt", b"synthetic sidecar").unwrap();
        engine.close(handle).unwrap();
        f.unlock(&launcher);
        let removed = f.restore_as(&launcher, None).unwrap();
        assert!(f.backend.list_sessions().is_empty(), "the session was locked first");
        assert_eq!(removed.restored, f.root.join("Notes.txt"));
        assert_eq!(std::fs::read(&removed.restored).unwrap(), b"synthetic notes");
        let extra = removed.extra_files.clone().expect("the sidecar has its own folder");
        assert_eq!(extra, f.root.join("Notes.txt.lockwell-extra-files"));
        assert_eq!(std::fs::read(extra.join("~$Notes.txt")).unwrap(), b"synthetic sidecar");
        assert!(matches!(removed.package, PackageView::Retained { .. }));

        // Without extra files there's no folder for them.
        let single = f.protect_file("Single.txt", b"synthetic file");
        let removed = f.restore_as(&single, Some("Single copy.txt")).unwrap();
        assert_eq!(removed.extra_files, None);
        assert!(!f.root.join("Single copy.txt.lockwell-extra-files").exists());
    }

    #[test]
    fn the_catalogue_never_holds_a_password() {
        let f = fixture(|root| Catalogue::open(&root.join("data").join("catalogue.sqlite3")));
        let launcher = f.protect("Secretive");
        let session = f.unlock(&launcher);
        f.backend.lock(session.session_id).unwrap();
        let items = f.backend.catalogue.list_items().unwrap();
        assert_eq!(items.len(), 1, "the item should be recorded");
        let data = f.root.join("data");
        let utf16: Vec<u8> = PASSWORD.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut checked = 0;
        for entry in std::fs::read_dir(&data).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            checked += 1;
            for needle in [PASSWORD.as_bytes(), &utf16[..]] {
                assert!(!bytes.windows(needle.len()).any(|window| window == needle), "a password in the catalogue");
            }
        }
        assert!(checked >= 1);
    }
}
