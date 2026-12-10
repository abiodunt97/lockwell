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
    ItemStatus, LockResult, UnlockRequest, UnlockedSession, check_mount_provider, inspect_item, lock_or_keep,
    reopen_item, unlock,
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
use crate::mounts::{MountPointState, MountScan, VolumeCheck};
use crate::protocol::{
    ChangePasswordArgs, ClaimClearedView, ClaimRecoveryView, ClaimState, ClaimTakenOver, ClaimView,
    ClearStaleClaimArgs, ConversionClaimClearedView, ConversionClaimView, EndedSession, FailedWrites, ItemView,
    LockAllView, LockNotice, MAX_LIST_BYTES, MAX_WARNINGS, MarkerView, MovedProtectView, OpenArgs, OriginalView,
    PackageView, PasswordChangedView, PendingView, PreflightView, ProtectArgs, ProtectedView, RecoverArgs,
    RecoveredView, RecoveryChoice, RemoveProtectionArgs, RemovedView, SessionView, SetReminderArgs, StillUnlocked,
    SyncFolderPolicy, SyncView, UnreadableRecordView, json_size, truncate_to_fit,
};

/// How long the answer of the mount provider check is reused.
pub const MOUNT_CHECK_TTL: Duration = Duration::from_secs(30);
/// How long an idle item stays unlocked after the automatic lock was announced. The
/// inactivity check runs every 30 seconds, so the lock comes 60 to 90 seconds after the
/// announcement, unless the item is used or kept unlocked first.
pub const AUTO_LOCK_WARNING: Duration = Duration::from_secs(60);
/// Claim heartbeats that fail in a row before the user is told. Checks come every 30
/// seconds, and other devices treat a claim without a heartbeat for 3 minutes as unused.
pub const HEARTBEAT_FAILURES_BEFORE_WARNING: u32 = 3;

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
    /// What's at a session's mount point, at every check ([`crate::mounts::mount_point_state`]).
    volume_check: VolumeCheck,
    /// The sleep the monotonic clock didn't count (macOS and Linux), and when the computer
    /// last woke, on the clock of [`LocalBackend::now`].
    sleep: Mutex<SleepClock>,
    /// Sessions to lock at their next check because the computer woke from sleep and the
    /// user wants items locked then.
    lock_after_sleep: Mutex<HashSet<SessionId>>,
    /// Sessions whose stalled check the user was told about, until a heartbeat works again.
    stalled_told: Mutex<HashSet<SessionId>>,
}

/// [`LocalBackend::now`]'s view of sleep.
#[derive(Debug, Default)]
struct SleepClock {
    /// Time asleep that `Instant` didn't count, added to every reading.
    asleep: Duration,
    /// When the computer last woke up.
    woke_at: Option<Instant>,
}

/// The item a lock was for, kept before the lock consumes its session.
#[derive(Clone)]
struct LockedItem {
    package_id: PackageId,
    launcher: PathBuf,
    display_name: String,
}

impl LockedItem {
    fn of(session: &UnlockedSession) -> Self {
        Self {
            package_id: session.package_id,
            launcher: session.launcher.clone(),
            display_name: session.display_name.clone(),
        }
    }

    fn of_view(view: &SessionView) -> Self {
        Self { package_id: view.package_id, launcher: view.launcher.clone(), display_name: view.display_name.clone() }
    }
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
    /// Packages with an unlock running, and their items.
    opening: HashMap<PackageId, LockedItem>,
    /// Sessions with a lock attempt running, as they were when it started.
    locking: HashMap<SessionId, (SessionView, Instant)>,
    /// Sessions taken out for a moment to ask their worker or their storage something
    /// ([`CheckOut`]), as they were when it started.
    checking: HashMap<SessionId, (SessionView, Instant)>,
    /// Sessions the user asked to lock while a check of theirs didn't end. They're locked at
    /// their first check after it ends.
    lock_when_checked: HashSet<SessionId>,
}

impl Registry {
    fn busy_with(&self, package_id: PackageId) -> Option<&'static str> {
        if self.opening.contains_key(&package_id) {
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

/// Why a lock asked for during a check that doesn't end didn't run.
const CHECK_STALLED: &str = "Lockwell's check of this item isn't finishing, because its storage or Lockwell's engine \
for it doesn't answer. Lockwell locks it as soon as the check ends, and says how that went";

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
    /// closed (as of the last inactivity check). On the clock of [`LocalBackend::now`], which
    /// counts sleep.
    last_activity: Instant,
    /// The automatic lock was announced and happens at this time unless the item is used
    /// or kept unlocked first. On the clock of [`LocalBackend::now`].
    auto_lock_due: Option<Instant>,
    needs_attention: Option<ErrorCode>,
    /// With `needs_attention`: why, for the user.
    attention: Option<String>,
    /// The mount is in place and usable. A lock attempt that found open files keeps this
    /// (the item is simply still unlocked). One that left the storage or the write state
    /// in doubt clears it, and the session then can't be reopened until it's sorted out.
    healthy: bool,
    /// The claim was cleared or taken over on another device. The drive was switched to
    /// read-only (when it could be) and the user was told. Every check tries to lock again,
    /// writes no heartbeat, and the status stays `RECOVERY_REQUIRED` until it's locked.
    claim_lost: bool,
    /// Claim heartbeats that failed in a row.
    heartbeat_failures: u32,
}

impl Active {
    fn view(&self, now: Instant) -> SessionView {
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
            idle_secs: now.saturating_duration_since(self.last_activity).as_secs(),
            auto_lock_at_unix: self.auto_lock_due.map(|due| {
                let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                (wall + due.saturating_duration_since(now)).as_secs()
            }),
            locking: false,
            needs_attention: self.needs_attention,
            needs_attention_message: self.needs_attention.and(self.attention.clone()),
        }
    }

    fn new(session: UnlockedSession, now: Instant) -> Self {
        Self {
            session,
            last_activity: now,
            auto_lock_due: None,
            needs_attention: None,
            attention: None,
            healthy: true,
            claim_lost: false,
            heartbeat_failures: 0,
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
            volume_check: Arc::new(crate::mounts::mount_point_state),
            sleep: Mutex::default(),
            lock_after_sleep: Mutex::default(),
            stalled_told: Mutex::default(),
        }
    }

    /// Now, on a clock that counts the time the computer slept ([`Backend::woke_up`]). Idle
    /// times and lock times are measured on it, so an item doesn't stay unlocked past its
    /// timeout because the computer slept. `Instant` doesn't count sleep on macOS and Linux.
    fn now(&self) -> Instant {
        let asleep = self.sleep.lock().unwrap_or_else(PoisonError::into_inner).asleep;
        Instant::now().checked_add(asleep).unwrap_or_else(Instant::now)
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
    /// lock that didn't run (busy with something else, or no such session). A lock asked for
    /// while a check of the session doesn't end runs once the check ends.
    fn lock_session(&self, session_id: SessionId) -> LwResult<(LockedItem, LockEnd)> {
        // Read first: this lock and the registry's are never held together.
        let stalled = self.stalled_told.lock().unwrap_or_else(PoisonError::into_inner).contains(&session_id);
        let active = {
            let mut registry = self.registry();
            if registry.locking.contains_key(&session_id) {
                return Err(LwError::new(ErrorCode::ItemBusy, "a lock attempt for this item is running right now"));
            }
            if registry.checking.contains_key(&session_id) {
                if stalled {
                    registry.lock_when_checked.insert(session_id);
                    return Err(LwError::new(ErrorCode::ItemBusy, CHECK_STALLED));
                }
                return Err(LwError::new(ErrorCode::ItemBusy, CHECK_RUNNING));
            }
            let active = registry
                .sessions
                .remove(&session_id)
                .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "there is no such unlocked session"))?;
            registry.lock_when_checked.remove(&session_id);
            let mut view = active.view(self.now());
            view.locking = true;
            registry.locking.insert(session_id, (view, active.last_activity));
            active
        };
        let _locking = MarkGuard { registry: &self.registry, mark: Mark::Locking(session_id) };
        let Active { session, last_activity, auto_lock_due, claim_lost, heartbeat_failures, .. } = active;
        let item = LockedItem::of(&session);
        let result = match lock_or_keep(&self.context, session) {
            Ok(result) => result,
            // A bug. The session is kept, so its drive stays listed and the controller keeps
            // running while it may still be mounted, and no later lock releases its claim.
            Err(session) => {
                tracing::error!("a lock stopped on an internal error, so its item stays listed as unlocked");
                let error = LwError::internal(internal_lock_error_message(&item));
                self.tell(&item, error.message.clone());
                self.put_back(Active {
                    session: *session,
                    last_activity,
                    auto_lock_due,
                    needs_attention: Some(ErrorCode::Internal),
                    attention: Some(error.message.clone()),
                    healthy: false,
                    claim_lost,
                    heartbeat_failures,
                });
                return Ok((item, LockEnd::Kept(error)));
            }
        };
        let (session, error, healthy) = match result {
            LockResult::Locked { failed_writes, claim_taken_over, .. } => {
                if failed_writes > 0 {
                    tracing::warn!(files = failed_writes, "an item was locked, but some files' last changes were lost");
                }
                let claim_taken_over = claim_taken_over || claim_lost;
                return Ok((item, LockEnd::Locked(LockReport { failed_writes, claim_taken_over })));
            }
            // The session ended without a clean lock. The claim stays for the guided recovery,
            // unless another device took it over: the error says which.
            LockResult::EngineGone { error, .. }
            | LockResult::WritesUnconfirmed { error, .. }
            | LockResult::ClaimKept { error, .. } => return Ok((item, LockEnd::Ended(error))),
            LockResult::Busy { session, error } => (session, error, true),
            LockResult::NeedsAttention { session, error } => (session, error, false),
        };
        // A session that lost its claim keeps saying so: open files are why it isn't locked
        // yet, not what's wrong with it.
        let (needs_attention, attention) = if claim_lost {
            (ErrorCode::RecoveryRequired, claim_lost_attention())
        } else {
            (error.code, error.message.clone())
        };
        self.put_back(Active {
            session,
            last_activity,
            auto_lock_due,
            needs_attention: Some(needs_attention),
            attention: Some(attention),
            healthy,
            claim_lost,
            heartbeat_failures,
        });
        Ok((item, LockEnd::Kept(error)))
    }

    /// Put a session whose lock didn't end it back in the registry.
    fn put_back(&self, active: Active) {
        let session_id = active.session.session_id;
        let mut registry = self.registry();
        registry.locking.remove(&session_id);
        registry.sessions.insert(session_id, active);
    }

    /// Lock `session_id`, which nobody asked to lock, and tell the user what it lost or that
    /// it ended without a clean lock ([`LocalBackend::tell`]).
    fn lock_unasked(&self, session_id: SessionId) -> LwResult<()> {
        let (item, end) = self.lock_session(session_id)?;
        match end {
            LockEnd::Locked(report) => {
                self.tell_locked(&item, report);
                Ok(())
            }
            LockEnd::Ended(error) => {
                self.tell(&item, error.message.clone());
                Err(error)
            }
            LockEnd::Kept(error) => Err(error),
        }
    }

    /// Tell the user what a lock nobody asked for has to say about `item`, which it locked:
    /// that another device had taken it over, and what it lost. Nothing when it's neither.
    fn tell_locked(&self, item: &LockedItem, report: LockReport) {
        if report.claim_taken_over {
            self.tell(item, claim_taken_over_message(&item.display_name, report.failed_writes));
        } else if report.failed_writes > 0 {
            self.tell(item, lost_changes_message(&item.display_name, report.failed_writes));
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

    /// The item of `session_id` while it's still unlocked here (also while it's being checked
    /// or locked), for a notice.
    fn unlocked_item(&self, session_id: SessionId) -> Option<LockedItem> {
        let registry = self.registry();
        if let Some(active) = registry.sessions.get(&session_id) {
            return Some(LockedItem::of(&active.session));
        }
        registry.checking.get(&session_id).or_else(|| registry.locking.get(&session_id)).map(|(view, _)| LockedItem {
            package_id: view.package_id,
            launcher: view.launcher.clone(),
            display_name: view.display_name.clone(),
        })
    }

    /// Lock a session whose claim was cleared or taken over on another device, and tell the
    /// user how it ended. `first` is the check that found out: a session that stays unlocked
    /// is told about by the caller. At a later check only the lock is news.
    fn lock_after_claim_lost(&self, session_id: SessionId, first: bool) {
        match self.lock_session(session_id) {
            Ok((item, LockEnd::Locked(report))) => {
                self.tell(&item, claim_lost_locked_message(&item.display_name, first, report.failed_writes));
            }
            Ok((item, LockEnd::Ended(error))) => {
                tracing::warn!(code = %error.code, "an item that lost its claim ended without a clean lock");
                self.tell(&item, error.message);
            }
            // Files are open: the drive takes no changes, and the next check tries again.
            Ok((_, LockEnd::Kept(error))) => {
                tracing::info!(code = %error.code, "an item that lost its claim stays unlocked for now");
            }
            Err(error) => tracing::info!(code = %error.code, "an item that lost its claim couldn't be locked yet"),
        }
    }

    /// The volume of `session_id` went away without Lockwell, so its mount point is an
    /// ordinary folder. Nothing can be made in it any more, what programs saved there is moved
    /// aside and the user told where, and the session is locked, which ends it.
    fn volume_vanished(&self, session_id: SessionId, item: &LockedItem, mount_point: &Path) {
        tracing::warn!("the drive of an unlocked item went away without Lockwell, so its session ends");
        #[cfg(unix)]
        match crate::mounts::secure_vanished(mount_point) {
            Ok(Some((unsaved, moved))) => self.tell(item, unsaved_files_message(&item.display_name, &unsaved, moved)),
            Ok(None) => {}
            Err(error) => tracing::warn!(
                os_error = error.raw_os_error(),
                "the folder of a drive that went away couldn't be made safe"
            ),
        }
        #[cfg(not(unix))]
        let _ = (item, mount_point);
        if let Err(error) = self.lock_unasked(session_id) {
            tracing::warn!(code = %error.code, "the session of a drive that went away couldn't end yet");
        }
    }

    /// Lock `session_id` because the computer woke from sleep and the user wants items locked
    /// then. A session that stays unlocked is told about, once.
    fn lock_after_waking(&self, session_id: SessionId) {
        match self.lock_session(session_id) {
            Ok((item, LockEnd::Locked(report))) => self.tell_locked(&item, report),
            Ok((item, LockEnd::Ended(error))) => self.tell(&item, error.message),
            Ok((item, LockEnd::Kept(error))) => {
                self.tell(&item, still_unlocked_after_sleep(&item.display_name, &error))
            }
            Err(error) => {
                if let Some(item) = self.unlocked_item(session_id) {
                    self.tell(&item, still_unlocked_after_sleep(&item.display_name, &error));
                }
            }
        }
    }

    /// Lock `session_id`, which the user asked to lock while a check of it didn't end. They
    /// were told it locks once the check ends, so they're told how that went, whatever it was.
    fn lock_after_check(&self, session_id: SessionId) {
        match self.lock_session(session_id) {
            Ok((item, LockEnd::Locked(report))) => {
                let mut message = format!("{} is locked now: Lockwell's check of it ended.", item.display_name);
                if report.claim_taken_over {
                    message = claim_taken_over_message(&item.display_name, report.failed_writes);
                } else if report.failed_writes > 0 {
                    message = lost_changes_message(&item.display_name, report.failed_writes);
                }
                self.tell(&item, message);
            }
            Ok((item, LockEnd::Ended(error))) => self.tell(&item, error.message),
            Ok((item, LockEnd::Kept(error))) => self.tell(&item, still_unlocked_message(&item.display_name, &error)),
            Err(error) => {
                if let Some(item) = self.unlocked_item(session_id) {
                    self.tell(&item, still_unlocked_message(&item.display_name, &error));
                }
            }
        }
    }

    /// Every session locked, as [`Backend::lock_all`] reports it, and with `tell` the notices
    /// of what nobody saw. The sessions are locked at the same time: each waits for its own
    /// engine and storage, and when the OS stops the controller there's little time.
    fn lock_all_sessions(&self, tell: bool) -> LockAllView {
        let sessions = self.list_sessions();
        let ends: Vec<LwResult<(LockedItem, LockEnd)>> = std::thread::scope(|scope| {
            let started: Vec<_> = sessions
                .iter()
                .map(|session| {
                    let session_id = session.session_id;
                    let lock = move || self.lock_session(session_id);
                    // Without a thread of its own the lock runs here, after the others started.
                    std::thread::Builder::new().name("lockwell-lock".into()).spawn_scoped(scope, lock).map_err(|_| lock)
                })
                .collect();
            started
                .into_iter()
                .map(|started| match started {
                    Ok(thread) => thread
                        .join()
                        .unwrap_or_else(|_| Err(LwError::internal("locking this item stopped on an internal error"))),
                    Err(lock) => lock(),
                })
                .collect()
        });
        let mut view = LockAllView::default();
        for (session, end) in sessions.into_iter().zip(ends) {
            let (item, end) = match end {
                Ok(done) => done,
                Err(error) => {
                    view.still_unlocked.push(StillUnlocked::new(session.session_id, session.display_name, &error));
                    continue;
                }
            };
            match end {
                LockEnd::Locked(report) => {
                    view.locked.push(session.session_id);
                    if tell {
                        self.tell_locked(&item, report);
                    }
                    if report.claim_taken_over {
                        view.claim_taken_over.push(ClaimTakenOver {
                            session_id: session.session_id,
                            display_name: session.display_name.clone(),
                        });
                    }
                    if report.failed_writes > 0 {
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

    /// Look at mount points with `check` instead of the real file system (tests: a fake mount
    /// is an ordinary folder).
    #[cfg(test)]
    fn with_volume_check(mut self, check: VolumeCheck) -> Self {
        self.volume_check = check;
        self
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
        registry.checking.insert(session_id, (active.view(self.now()), active.last_activity));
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

    /// Plan 6.6, checked before [`LocalBackend::lock_own_session`]: what would stop the
    /// maintenance `op` anyway must not lock the user's open item first. An operation pending
    /// on the item needs recovery (`RECOVERY_REQUIRED`). Another long operation of this
    /// controller, or of another Lockwell process on this computer (a recovery from the command
    /// line), holds the journal's lock that every maintenance takes (`ITEM_BUSY`).
    fn check_maintenance_can_start(&self, op: &RunningOperation, status: &ItemStatus) -> LwResult<()> {
        if let Some(marker) = &status.pending_operation {
            return Err(LwError::new(
                ErrorCode::RecoveryRequired,
                format!("operation {} is still pending on this item. Finish it first", marker.operation_id),
            ));
        }
        let busy = || LwError::new(ErrorCode::ItemBusy, "another conversion or recovery is active");
        if self.operations.running().iter().any(|(id, _)| *id != op.id) {
            return Err(busy());
        }
        // The same lock file the journal takes (`Journal::lock_conversion`). Only looked at:
        // the maintenance takes it itself and reports anything else.
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.context.journal.dir().join("conversion.lock"));
        if let Ok(file) = lock_file {
            match file.try_lock() {
                Ok(()) => {
                    let _ = file.unlock();
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(busy()),
                Err(std::fs::TryLockError::Error(_)) => {}
            }
        }
        Ok(())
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
            for package_id in registry.opening.keys() {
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
        let mut view = ProtectedView {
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
            warnings: Vec::new(),
        };
        // The protect is done, so its reply must never fail for its size: the warnings are cut
        // to what fits in 1 frame beside the rest, and `warnings_total` still counts them all.
        let budget = MAX_LIST_BYTES.saturating_sub(json_size(&view));
        view.warnings = truncate_to_fit(outcome.warnings, MAX_WARNINGS, budget).0;
        view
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
        // Another copy of the item (a backup) carries the same package ID. Only a session of
        // this copy, in the same folder, is this item's: as in `open_item`.
        let here = |launcher: &Path| launcher.parent() == status.launcher.parent();
        // A session being locked, or taken out for a moment for a check (the claim heartbeat,
        // the drive's file activity), is still unlocked.
        let current = registry
            .sessions
            .values()
            .find(|active| active.session.package_id == status.package_id && here(&active.session.launcher))
            .map(|active| active.session.session_id)
            .or_else(|| {
                registry
                    .locking
                    .values()
                    .chain(registry.checking.values())
                    .find(|(view, _)| view.package_id == status.package_id && here(&view.launcher))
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
            let now = self.now();
            let active = out.active();
            active.last_activity = now;
            active.auto_lock_due = None;
            let mut view = active.view(now);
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
        let item = LockedItem {
            package_id: info.package_id,
            launcher: info.launcher.clone(),
            display_name: info.display_name.clone(),
        };
        registry.opening.insert(info.package_id, item.clone());
        drop(registry);
        let _opening = MarkGuard { registry: &self.registry, mark: Mark::Opening(info.package_id) };
        let mode = if self.opens_read_only(&info, sync.as_ref(), args.read_only, args.sync_edit) {
            AccessMode::ReadOnly
        } else {
            AccessMode::ReadWrite
        };
        let request = UnlockRequest { launcher: args.path, password, mode, open_file_manager: args.launch };
        let session = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unlock(&self.context, request))) {
            Ok(unlocked) => unlocked?,
            // A bug. Its claim may be left behind with a drive, so the user hears what to do.
            Err(_) => {
                tracing::error!("an unlock stopped on an internal error");
                let error = LwError::internal(internal_unlock_error_message(&item));
                self.tell(&item, error.message.clone());
                return Err(error);
            }
        };
        let now = self.now();
        let mut active = Active::new(session, now);
        if cfg!(windows) && self.catalogue.first_time(JAVA_SAVE_NOTICE_KEY) {
            active.session.notice = Some(match active.session.notice.take() {
                Some(first) => format!("{first} {JAVA_SAVE_NOTICE}"),
                None => JAVA_SAVE_NOTICE.to_string(),
            });
        }
        let view = active.view(now);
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

    /// The OS stops the controller (logout, shutdown, a termination signal) and its locks are
    /// over: an item that's still unlocked gets a notice, because its drive outlives the
    /// controller only until its files close, and its claim then needs the guided recovery.
    /// One whose unlock or lock is still running may end either way, so its notice says what
    /// to do in both cases.
    fn tell_stopping(&self, last: Option<&LockAllView>) -> usize {
        let (unlocked, locking, opening) = {
            let registry = self.registry();
            let unlocked: Vec<(SessionId, LockedItem, bool)> = registry
                .sessions
                .values()
                .map(|active| (active.session.session_id, LockedItem::of(&active.session), active.claim_lost))
                .chain(registry.checking.values().map(|(view, _)| (view.session_id, LockedItem::of_view(view), false)))
                .collect();
            let locking: Vec<LockedItem> =
                registry.locking.values().map(|(view, _)| LockedItem::of_view(view)).collect();
            let opening: Vec<LockedItem> = registry.opening.values().cloned().collect();
            (unlocked, locking, opening)
        };
        for (session_id, item, claim_lost) in &unlocked {
            if *claim_lost {
                self.tell(item, stopped_after_takeover_message(&item.display_name));
                continue;
            }
            let why = last
                .and_then(|view| view.still_unlocked.iter().find(|still| still.session_id == *session_id))
                .map_or("its files were still open", |still| still.message.as_str());
            self.tell(item, stopped_while_unlocked_message(item, why));
        }
        for item in &locking {
            self.tell(item, stopped_while_busy_message(item, "locking"));
        }
        for item in &opening {
            self.tell(item, stopped_while_busy_message(item, "unlocking"));
        }
        unlocked.len() + locking.len() + opening.len()
    }

    fn unlocks_running(&self) -> usize {
        self.registry().opening.len()
    }

    fn list_sessions(&self) -> Vec<SessionView> {
        let now = self.now();
        let registry = self.registry();
        let mut list: Vec<_> = registry
            .sessions
            .values()
            .map(|active| active.view(now))
            .chain(registry.locking.values().map(|(view, _)| view.clone()))
            .chain(registry.checking.values().map(|(view, _)| view.clone()))
            .collect();
        list.sort_by_key(|view| view.session_id);
        list
    }

    fn session_activity(&self) -> Vec<SessionActivity> {
        let now = self.now();
        let registry = self.registry();
        let unlocked = registry.sessions.values().map(|active| SessionActivity {
            session_id: active.session.session_id,
            package_id: active.session.package_id,
            idle: now.saturating_duration_since(active.last_activity),
            locking: false,
        });
        let locking = registry.locking.values().map(|(view, last_activity)| SessionActivity {
            session_id: view.session_id,
            package_id: view.package_id,
            idle: now.saturating_duration_since(*last_activity),
            locking: true,
        });
        let checking = registry.checking.values().map(|(view, last_activity)| SessionActivity {
            session_id: view.session_id,
            package_id: view.package_id,
            idle: now.saturating_duration_since(*last_activity),
            locking: false,
        });
        unlocked.chain(locking).chain(checking).collect()
    }

    fn auto_lock(&self, session_id: SessionId, limit: Duration) -> LwResult<AutoLock> {
        let Some(mut out) = self.check_out(session_id) else {
            return Ok(AutoLock::Skipped);
        };
        let now = self.now();
        // The drive's idle time is on the worker's clock, which may not count sleep. A use it
        // reports from before the last wake can't be placed, so only later ones count.
        let since_wake = self
            .sleep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .woke_at
            .map_or(Duration::MAX, |woke| now.saturating_duration_since(woke));
        let step = {
            let active = out.active();
            match active.session.mount_activity() {
                Ok(activity) => {
                    if activity.idle <= since_wake
                        && let Some(used) = now.checked_sub(activity.idle)
                        && used > active.last_activity
                    {
                        active.last_activity = used;
                    }
                }
                // An engine that can't report it: only use through Lockwell counts, as the
                // settings describe.
                Err(error) => tracing::info!(code = %error.code, "the drive's file activity can't be read"),
            }
            if now.saturating_duration_since(active.last_activity) < limit {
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
        let now = self.now();
        active.last_activity = now;
        active.auto_lock_due = None;
        Ok(active.view(now))
    }

    fn show_reminder(&self, path: &Path) -> LwResult<Option<String>> {
        lockwell_operations::reminder::item_reminder(path)
    }

    fn set_reminder(&self, args: SetReminderArgs) -> LwResult<Option<String>> {
        lockwell_operations::reminder::set_reminder(&self.context, &args.path, &args.password, args.reminder.as_deref())
    }

    fn maintain_claim(&self, session_id: SessionId) {
        // The user asked to lock it while a check of it didn't end. That check is over now.
        if self.registry().lock_when_checked.remove(&session_id) {
            self.lock_after_check(session_id);
            return;
        }
        let Some(mut out) = self.check_out(session_id) else {
            return;
        };
        // An engine that stopped serves nothing any more, and must not look in use to other
        // devices: the lock ends the session, keeps the claim without this device's heartbeat
        // and tells the user.
        if out.active().session.engine_exited() {
            drop(out);
            tracing::warn!("the engine of an unlocked item stopped, so its session ends");
            if let Err(error) = self.lock_unasked(session_id) {
                tracing::warn!(code = %error.code, "the session of a stopped engine couldn't end yet");
            }
            return;
        }
        let mount_point = out.active().session.mount_point.clone();
        if (self.volume_check)(&mount_point) == MountPointState::Vanished {
            let item = LockedItem::of(&out.active().session);
            drop(out);
            self.volume_vanished(session_id, &item, &mount_point);
            return;
        }
        if out.active().claim_lost {
            // Told already. The heartbeat isn't this device's to write any more. A drive that
            // couldn't be made read-only is tried again: files may stay open for a long time.
            let active = out.active();
            if active.session.mode != AccessMode::ReadOnly {
                match active.session.switch_to_read_only() {
                    Ok(()) => active.session.mode = AccessMode::ReadOnly,
                    Err(error) => {
                        tracing::info!(code = %error.code, "a drive that lost its claim still can't be made read-only")
                    }
                }
            }
            drop(out);
            self.lock_after_claim_lost(session_id, false);
            return;
        }
        // The user wants items locked after sleep. That comes before the heartbeat, so neither
        // a slow share nor heartbeats that keep failing hold it back. A lock that finds the
        // claim taken over says so itself.
        if self.lock_after_sleep.lock().unwrap_or_else(PoisonError::into_inner).remove(&session_id) {
            drop(out);
            self.lock_after_waking(session_id);
            // Still unlocked (files are open): its claim is kept up as at every check.
            let Some(again) = self.check_out(session_id) else {
                return;
            };
            out = again;
        }
        match out.active().session.heartbeat() {
            Ok(()) => {
                out.active().heartbeat_failures = 0;
                self.stalled_told.lock().unwrap_or_else(PoisonError::into_inner).remove(&session_id);
            }
            Err(error) if error.code == ErrorCode::RecoveryRequired => {
                // The claim was cleared or taken over on another device, so that device may be
                // writing to the item now. The drive stops taking changes at once, the user is
                // told, and the item locks (gracefully, so open files keep it unlocked until a
                // later check tries again).
                tracing::warn!(code = %error.code, "an unlocked item lost its claim, so it's read-only now and is being locked");
                let active = out.active();
                active.claim_lost = true;
                active.needs_attention = Some(ErrorCode::RecoveryRequired);
                active.attention = Some(claim_lost_attention());
                let switched = active.session.switch_to_read_only();
                match &switched {
                    Ok(()) => active.session.mode = AccessMode::ReadOnly,
                    Err(error) => {
                        tracing::warn!(code = %error.code, "a drive that lost its claim couldn't be made read-only")
                    }
                }
                drop(out);
                self.lock_after_claim_lost(session_id, true);
                // Told only when it's still unlocked: a lock that worked says it all.
                if let Some(item) = self.unlocked_item(session_id) {
                    self.tell(&item, claim_lost_message(&item.display_name, switched.err()));
                }
            }
            Err(error) => {
                let active = out.active();
                active.heartbeat_failures += 1;
                tracing::info!(code = %error.code, failures = active.heartbeat_failures, "the claim heartbeat couldn't be written");
                if active.heartbeat_failures == HEARTBEAT_FAILURES_BEFORE_WARNING {
                    let item = LockedItem::of(&active.session);
                    drop(out);
                    self.tell(&item, heartbeat_failing_message(&item.display_name, &error));
                }
            }
        }
    }

    fn supervision_stalled(&self, session_id: SessionId) {
        if !self.stalled_told.lock().unwrap_or_else(PoisonError::into_inner).insert(session_id) {
            return;
        }
        let view = {
            let registry = self.registry();
            registry
                .checking
                .get(&session_id)
                .or_else(|| registry.locking.get(&session_id))
                .map(|(view, _)| view.clone())
        };
        if let Some(view) = view {
            tracing::warn!("the check of an unlocked item doesn't end: its storage or its engine doesn't answer");
            let item =
                LockedItem { package_id: view.package_id, launcher: view.launcher, display_name: view.display_name };
            self.tell(&item, stalled_message(&item.display_name));
        }
    }

    fn woke_up(&self, asleep: Duration, lock: bool) {
        {
            let mut sleep = self.sleep.lock().unwrap_or_else(PoisonError::into_inner);
            sleep.asleep = sleep.asleep.saturating_add(asleep);
        }
        let now = self.now();
        self.sleep.lock().unwrap_or_else(PoisonError::into_inner).woke_at = Some(now);
        // Every session unlocked now. One from an earlier wake that has ended is forgotten.
        let sessions = if lock {
            self.list_sessions().into_iter().map(|view| view.session_id).collect()
        } else {
            HashSet::new()
        };
        *self.lock_after_sleep.lock().unwrap_or_else(PoisonError::into_inner) = sessions;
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
        let status = inspect_item(&self.context, &request.launcher)?;
        // Nothing that would stop the change locks the open item for nothing.
        self.check_maintenance_can_start(op, &status)?;
        self.lock_own_session(&status)?;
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
        self.check_maintenance_can_start(op, &status)?;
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
            moved_protect: report
                .moved_protect
                .map(|(operation_id, recorded_folder)| MovedProtectView { operation_id, recorded_folder }),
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
    let warnings: Vec<String> = sync.into_iter().chain(described).collect();
    let mut view = PreflightView {
        source: result.source,
        parent: result.parent,
        name: result.name,
        kind: result.kind,
        files: result.inventory.files,
        dirs: result.inventory.dirs,
        bytes: result.inventory.bytes,
        warnings: Vec::new(),
        warnings_total: total,
        required_bytes: result.required_bytes,
        available_bytes: result.available_bytes,
        is_network: result.is_network,
    };
    // Long paths in the warnings must never make the reply too large for 1 frame.
    let budget = MAX_LIST_BYTES.saturating_sub(json_size(&view));
    view.warnings = truncate_to_fit(warnings, MAX_WARNINGS, budget).0;
    view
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

/// "1 file" or "`n` files".
fn files_text(n: u64) -> String {
    if n == 1 {
        "1 file".to_string()
    } else {
        format!("{n} files")
    }
}

/// What the user is told when another device took over `name` while it was unlocked here, and
/// it couldn't be locked at once because files are open. `switch_failed` says why the drive
/// couldn't be made read-only, if it couldn't.
fn claim_lost_message(name: &str, switch_failed: Option<LwError>) -> String {
    let how = match switch_failed {
        None => "Lockwell made it read-only here, so nothing more you save to it is kept, and it locks as soon as its \
                 files are closed. Close them now."
            .to_string(),
        Some(error) => format!(
            "Lockwell couldn't make it read-only here ({}), so save nothing more to it, close its files now and lock it.",
            error.code
        ),
    };
    format!(
        "{name} is in use on another device now: its claim was cleared or taken over there, so 2 devices could change \
         it at once. {how} Changes saved here after the other device took it over may conflict with its changes: check \
         the files you changed last."
    )
}

/// What the user is told when an item that lost its claim was locked. `first`: it was locked
/// by the check that found out, so nothing was said yet.
fn claim_lost_locked_message(name: &str, first: bool, failed_writes: u64) -> String {
    let mut text = if first {
        format!(
            "{name} was locked here because it's in use on another device now: its claim was cleared or taken over \
             there. Changes saved here after that may conflict with its changes: check the files you changed last."
        )
    } else {
        format!("{name} is locked now that its files are closed.")
    };
    if failed_writes > 0 {
        text.push_str(&format!(" The last changes to {} couldn't be saved.", files_text(failed_writes)));
    }
    text
}

/// What the user is told when the claim heartbeat of `name` failed several times in a row.
fn heartbeat_failing_message(name: &str, error: &LwError) -> String {
    format!(
        "Lockwell can't reach the storage of {name} to show other devices that it's in use here ({}). Another device \
         may offer to take it over once it hasn't been seen for 3 minutes. Save your work and lock it, or check the \
         connection.",
        error.code
    )
}

/// What the user is told when the check of `name` doesn't end.
fn stalled_message(name: &str) -> String {
    format!(
        "Lockwell's check of {name} isn't finishing: its storage or Lockwell's engine for it doesn't answer. Other \
         devices may soon see it as unused. Save your work, close its files and lock it. While the check still \
         runs, the lock waits for it to end, and you're told how it went."
    )
}

/// `lockwell recover-claim "<launcher>"`, the command that clears the claim of an item.
fn recover_claim_command(launcher: &Path) -> String {
    format!("lockwell recover-claim \"{}\"", launcher.display())
}

/// Why a session whose claim was cleared or taken over on another device still needs
/// attention ([`SessionView::needs_attention_message`]).
fn claim_lost_attention() -> String {
    "Another device took it over: its claim was cleared or taken over there. Its drive takes no more changes here \
     where Lockwell could make it read-only, and it locks as soon as its files are closed."
        .to_string()
}

/// What the user is told when a lock nobody asked for locked `name`, and found that another
/// device had cleared or taken over its claim before. With the files whose last changes
/// didn't reach storage.
fn claim_taken_over_message(name: &str, failed_writes: u64) -> String {
    let mut text = format!(
        "{name} was locked, but another device had taken it over before: its claim was cleared or taken over there. \
         Changes saved here after that may conflict with its changes: check the files you changed last."
    );
    if failed_writes > 0 {
        text.push_str(&format!(" The last changes to {} couldn't be saved.", files_text(failed_writes)));
    }
    text
}

/// What the user is told when a lock the user asked for during a check that didn't end, and
/// that ran once the check ended, left `name` unlocked.
fn still_unlocked_message(name: &str, error: &LwError) -> String {
    format!("{name} is still unlocked ({}: {}). Lock it once that's sorted out.", error.code, error.message)
}

/// The error and the notice of a lock of `item` that stopped on an internal error (a bug).
fn internal_lock_error_message(item: &LockedItem) -> String {
    format!(
        "Lockwell ran into an internal error while locking {}, so it can't tell whether the item is still open. \
         Close its files and save nothing more to it. Lockwell keeps it listed as unlocked. After you log out or \
         restart the computer, check its files, then clear its claim with {}. Please report this issue",
        item.display_name,
        recover_claim_command(&item.launcher)
    )
}

/// The error and the notice of an unlock of `item` that stopped on an internal error (a bug).
fn internal_unlock_error_message(item: &LockedItem) -> String {
    format!(
        "Lockwell ran into an internal error while unlocking {}. If its unlocked files opened, close them and save \
         nothing to them. If the item then says its claim is still held, check its files and clear the claim with \
         {} about 3 minutes later. Please report this issue",
        item.display_name,
        recover_claim_command(&item.launcher)
    )
}

/// What the user is told when programs saved `count` items into the empty folder where the
/// drive of `name` was, after the drive went away. They were moved, never deleted, to `moved_to`.
#[cfg(unix)]
fn unsaved_files_message(name: &str, moved_to: &Path, count: usize) -> String {
    let items = if count == 1 {
        "1 item".to_string()
    } else {
        format!("{count} items")
    };
    let temporary = if cfg!(target_os = "linux") {
        " That folder is in a temporary place that the system empties when you log out, so move them soon."
    } else {
        ""
    };
    format!(
        "The drive of {name} went away while it was unlocked, and programs then saved {items} into the empty folder \
         where it was. They aren't encrypted, and they aren't in {name}. Lockwell moved them to {} and deleted \
         nothing.{temporary} Unlock {name}, move them into it, then delete that folder.",
        moved_to.display()
    )
}

/// What the user is told when `name` stayed unlocked after the computer woke from sleep.
fn still_unlocked_after_sleep(name: &str, error: &LwError) -> String {
    format!(
        "{name} wasn't locked after the computer woke from sleep ({}: {}). Lock it once that's sorted out.",
        error.code, error.message
    )
}

/// What the user is told when the controller had to stop while `item` was still unlocked.
/// Its heartbeat stays (its drive may still take changes), so the guided clear of its claim
/// waits until it's 3 minutes old.
fn stopped_while_unlocked_message(item: &LockedItem, why: &str) -> String {
    format!(
        "Lockwell had to stop while {} was unlocked ({why}). Its drive closes by itself once its files are closed, \
         but without a clean lock. Before you open it again, check its files, then clear its claim with {}. That \
         works once its files are closed and Lockwell has been stopped for about 3 minutes.",
        item.display_name,
        recover_claim_command(&item.launcher)
    )
}

/// What the user is told when the controller had to stop while `name` was still unlocked here
/// after another device took it over. The claim is that device's: nothing to clear.
fn stopped_after_takeover_message(name: &str) -> String {
    format!(
        "Lockwell had to stop while {name} was still unlocked here, after another device took it over. Its drive \
         closes by itself once its files are closed. Its claim is that device's now, so there's nothing to clear \
         here. Changes saved here after the takeover may conflict with its changes: check the files you changed \
         last."
    )
}

/// What the user is told when the controller had to stop while it was still `doing`
/// (locking or unlocking) `item`. That may still have ended well before the process ended.
fn stopped_while_busy_message(item: &LockedItem, doing: &str) -> String {
    let name = &item.display_name;
    format!(
        "Lockwell had to stop while it was still {doing} {name}. If {name} opens normally next time, nothing more is \
         needed. If it says its claim is still held, close what still shows its unlocked files, check them, then \
         clear the claim with {} about 3 minutes after Lockwell stopped.",
        recover_claim_command(&item.launcher)
    )
}

/// What a lock nobody asked for tells the user when the last changes to `files` files of the
/// item `name` didn't reach storage. How many files, never which.
pub fn lost_changes_message(name: &str, files: u64) -> String {
    let files = files_text(files);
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
        /// The next start, or the next unmount, panics, as a bug would.
        bugs: Arc<Bugs>,
    }

    #[derive(Default)]
    struct Bugs {
        spawn: std::sync::atomic::AtomicBool,
        unmount: std::sync::atomic::AtomicBool,
    }

    impl EngineFactory for Factory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            self.spawn.pass();
            if self.bugs.spawn.swap(false, std::sync::atomic::Ordering::SeqCst) {
                panic!("a synthetic bug while starting an engine");
            }
            Ok(Box::new(TrappedEngine {
                inner: MockEngine::with_controller(self.engine.clone()),
                unmount: Arc::clone(&self.unmount),
                bugs: Arc::clone(&self.bugs),
            }))
        }
    }

    /// The mock engine, with a trap in front of `unmount`.
    struct TrappedEngine {
        inner: MockEngine,
        unmount: Arc<Trap>,
        bugs: Arc<Bugs>,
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
        fn set_read_only(&mut self, vault: &VaultHandle) -> LwResult<()> {
            self.inner.set_read_only(vault)
        }
        fn has_exited(&mut self) -> bool {
            self.inner.has_exited()
        }
        fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport> {
            self.unmount_outcome(vault).map(|outcome| outcome.report)
        }
        fn unmount_outcome(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
            self.unmount.pass();
            if self.bugs.unmount.swap(false, std::sync::atomic::Ordering::SeqCst) {
                panic!("a synthetic bug while unmounting");
            }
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
        /// Mount points whose volume the fake volume check reports as gone. Every other mount
        /// point counts as mounted: a fake mount is an ordinary folder.
        vanished: Arc<Mutex<Vec<PathBuf>>>,
        bugs: Arc<Bugs>,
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
        let bugs = Arc::new(Bugs::default());
        let context = OpContext {
            engines: Arc::new(Factory {
                engine: engine.clone(),
                spawn: Arc::clone(&spawn),
                unmount: Arc::clone(&unmount),
                bugs: Arc::clone(&bugs),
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
        let vanished = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let volume_check: VolumeCheck = {
            let vanished = Arc::clone(&vanished);
            Arc::new(move |mount_point: &Path| {
                if vanished.lock().unwrap().iter().any(|gone| gone == mount_point) {
                    MountPointState::Vanished
                } else {
                    MountPointState::Mounted
                }
            })
        };
        let mut backend = LocalBackend::new(context, catalogue)
            .with_mount_scan(scan)
            .with_drive_check(drive_check)
            .with_volume_check(volume_check)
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
            vanished,
            bugs,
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

        /// What a controller that stopped while the item was unlocked leaves behind, long
        /// enough ago for the guided clear: the session's claim on the share, and nothing in
        /// this controller's registry.
        fn leave_stale_claim(&self, launcher: &Path) {
            let request = UnlockRequest {
                launcher: launcher.to_path_buf(),
                password: password(),
                mode: AccessMode::ReadWrite,
                open_file_manager: false,
            };
            let session = unlock(&self.backend.context, request).unwrap();
            let coordination = lockwell_core::PackageLayout::new(launcher.parent().unwrap(), session.package_id);
            drop(session);
            lockwell_operations::stale_claim::age_claim_for_tests(&coordination.coordination_dir);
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
        assert_eq!(
            fx.backend.lock_with_report(session.session_id).unwrap(),
            LockReport { failed_writes: 2, claim_taken_over: false }
        );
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
        fx.unlock(&launcher);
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
        // The next check finds out and locks the item here, leaving their claim alone, and
        // the user hears why.
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty(), "the item was locked here");
        assert!(matches!(
            lockwell_coordinator::inspect(&coordination).unwrap(),
            lockwell_coordinator::ClaimStatus::Held(info) if info.device_label.as_deref() == Some("Other laptop")
        ));
        assert_eq!(fx.warnings.lock().unwrap().as_slice(), std::slice::from_ref(&launcher));
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("was locked here because it's in use on another device"), "{notices:?}");
        lockwell_coordinator::release(theirs).unwrap();
    }

    /// Audit 2026-12-08 finding 2: a device that lost its claim while a file is open stops
    /// taking changes at once, tells the user once, keeps saying it needs recovery, and locks
    /// as soon as the file is closed, saying so and counting the changes it refused.
    #[test]
    fn a_lost_claim_with_open_files_makes_the_drive_read_only_and_tells_at_once() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared folder");
        let session = fx.unlock(&launcher);
        let coordination =
            lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher)).coordination_dir;
        fx.backend.maintain_claims();
        let observed = lockwell_coordinator::inspect(&coordination).unwrap();
        lockwell_coordinator::clear_stale(&coordination, &observed).unwrap();
        let theirs = lockwell_coordinator::acquire(
            &coordination,
            lockwell_coordinator::ClaimPurpose::Session,
            lockwell_coordinator::ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap();
        // A file is open on the drive here.
        fx.engine.set_unmount_report(CloseReport::OpenHandles);
        fx.backend.maintain_claims();
        let listed = fx.backend.list_sessions();
        assert_eq!(listed.len(), 1, "still unlocked while the file is open");
        assert_eq!(listed[0].needs_attention, Some(ErrorCode::RecoveryRequired), "not OPEN_HANDLES");
        assert!(listed[0].read_only, "the drive takes no more changes");
        assert_eq!(fx.engine.calls("setReadOnly"), 1);
        assert_eq!(fx.warnings.lock().unwrap().len(), 1, "told at once");
        let told = fx.backend.catalogue.lock_notices().unwrap();
        assert!(told[0].message.contains("in use on another device now"), "{told:?}");
        assert!(told[0].message.contains("read-only"), "{told:?}");

        // Every later check tries again, and tells nothing new while nothing changed.
        for _ in 0..2 {
            fx.backend.maintain_claims();
        }
        assert_eq!(fx.backend.list_sessions()[0].needs_attention, Some(ErrorCode::RecoveryRequired));
        assert_eq!(fx.warnings.lock().unwrap().len(), 1);
        assert_eq!(fx.backend.catalogue.lock_notices().unwrap(), told);
        assert_eq!(fx.engine.calls("setReadOnly"), 1);
        // A user's lock while the file is open says so, and the status still says recovery.
        assert_eq!(fx.backend.lock(session.session_id).unwrap_err().code, ErrorCode::OpenHandles);
        assert_eq!(fx.backend.list_sessions()[0].needs_attention, Some(ErrorCode::RecoveryRequired));
        // Reopening it is refused: it isn't this device's any more.
        assert_eq!(fx.open(&launcher, None).unwrap_err().code, ErrorCode::RecoveryRequired);

        // The file closes, and a save it tried was refused: the lock says both.
        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.engine.set_failed_writes(1);
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty());
        assert_eq!(fx.warnings.lock().unwrap().len(), 2);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("is locked now"), "{notices:?}");
        assert!(notices[0].message.contains("1 file couldn't be saved"), "{notices:?}");
        assert!(matches!(
            lockwell_coordinator::inspect(&coordination).unwrap(),
            lockwell_coordinator::ClaimStatus::Held(info) if info.device_label.as_deref() == Some("Other laptop")
        ));
        lockwell_coordinator::release(theirs).unwrap();
    }

    /// A drive that can't be switched (an older worker) is reported as such: the user is
    /// told to save nothing more.
    #[test]
    fn a_lost_claim_whose_drive_cant_be_switched_says_so() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared folder");
        let session = fx.unlock(&launcher);
        let coordination =
            lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher)).coordination_dir;
        let observed = lockwell_coordinator::inspect(&coordination).unwrap();
        lockwell_coordinator::clear_stale(&coordination, &observed).unwrap();
        fx.engine.fail_next("setReadOnly", ErrorCode::DependencyMissing);
        fx.engine.set_unmount_report(CloseReport::OpenHandles);
        fx.backend.maintain_claims();
        let listed = fx.backend.list_sessions();
        assert!(!listed[0].read_only);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("couldn't make it read-only here (DEPENDENCY_MISSING)"), "{notices:?}");
        // Audit 2026-12-09: the session says why it needs attention.
        let why = listed[0].needs_attention_message.as_deref().unwrap_or_default();
        assert!(why.contains("Another device took it over"), "{listed:?}");
        // Audit 2026-12-09: the next check tries the switch again, while files stay open.
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions()[0].read_only, "the drive takes no more changes");
        assert_eq!(fx.engine.calls("setReadOnly"), 2);
        fx.backend.maintain_claims();
        assert_eq!(fx.engine.calls("setReadOnly"), 2, "once is enough");
        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-08, controller: a worker that died isn't reported as in use by the
    /// heartbeat. Its session ends at the next check, with its heartbeat gone and its claim
    /// kept for the guided recovery, and the user is told.
    #[test]
    fn a_session_whose_engine_stopped_ends_and_stops_its_heartbeat() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Crashed");
        fx.unlock(&launcher);
        let coordination =
            lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher)).coordination_dir;
        fx.backend.maintain_claims();
        assert!(lockwell_coordinator::read_heartbeat(&coordination).unwrap().is_some());
        fx.engine.set_exited(true);
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty(), "the session ended");
        assert!(lockwell_coordinator::read_heartbeat(&coordination).unwrap().is_none(), "no heartbeat left behind");
        assert!(matches!(lockwell_coordinator::inspect(&coordination).unwrap(), ClaimStatus::Held(_)));
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("recover-claim"), "{notices:?}");
        assert_eq!(fx.warnings.lock().unwrap().as_slice(), std::slice::from_ref(&launcher));
    }

    /// Audit 2026-12-08 finding 10: claim heartbeats that keep failing are reported once, and
    /// a working one starts the count again.
    #[cfg(unix)]
    #[test]
    fn heartbeats_that_keep_failing_are_reported_once() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: plain queries.
        if unsafe { libc::geteuid() } == 0 {
            println!("SKIPPED: root writes to any folder");
            return;
        }
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Flaky share");
        let session = fx.unlock(&launcher);
        let claim_dir = lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher))
            .coordination_dir
            .join("claim");
        assert!(claim_dir.is_dir());
        std::fs::set_permissions(&claim_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        for _ in 0..HEARTBEAT_FAILURES_BEFORE_WARNING - 1 {
            fx.backend.maintain_claims();
        }
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty(), "not yet");
        for _ in 0..3 {
            fx.backend.maintain_claims();
        }
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("can't reach the storage"), "{notices:?}");
        assert_eq!(fx.warnings.lock().unwrap().len(), 1, "told once");
        assert_eq!(fx.backend.list_sessions().len(), 1, "still unlocked: the claim is still this device's");
        std::fs::set_permissions(&claim_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        fx.backend.maintain_claims();
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-09: the lock after a wake from sleep comes before the claim heartbeat, so
    /// heartbeats that keep failing (a share that's gone) never hold it back.
    #[cfg(unix)]
    #[test]
    fn the_lock_after_sleep_comes_before_a_failing_heartbeat() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: plain queries.
        if unsafe { libc::geteuid() } == 0 {
            println!("SKIPPED: root writes to any folder");
            return;
        }
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Asleep on a flaky share");
        fx.unlock(&launcher);
        let claim_dir = lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(&launcher))
            .coordination_dir
            .join("claim");
        std::fs::set_permissions(&claim_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        for _ in 0..HEARTBEAT_FAILURES_BEFORE_WARNING - 1 {
            fx.backend.maintain_claims();
        }
        let unmounts = fx.engine.calls("unmount");
        fx.backend.woke_up(Duration::from_secs(60), true);
        // The check that sees the heartbeat fail for the third time.
        fx.backend.maintain_claims();
        let tried = fx.engine.calls("unmount") > unmounts;
        // Gone when the lock released the claim.
        let _ = std::fs::set_permissions(&claim_dir, std::fs::Permissions::from_mode(0o700));
        assert!(tried, "the lock after sleep ran");
    }

    /// Audit 2026-12-08 finding 10: a check that doesn't end is reported once per session.
    #[test]
    fn a_stalled_check_is_reported_once() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Stalled");
        let session = fx.unlock(&launcher);
        let out = fx.backend.check_out(session.session_id).unwrap();
        fx.backend.supervision_stalled(session.session_id);
        fx.backend.supervision_stalled(session.session_id);
        drop(out);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("isn't finishing"), "{notices:?}");
        assert_eq!(fx.warnings.lock().unwrap().len(), 1);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-08 finding 10: idle time counts the time asleep, and a drive's own idle
    /// time from before the wake doesn't hide it.
    #[test]
    fn idle_time_counts_sleep() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Sleepy");
        let session = fx.unlock(&launcher);
        let hour = Duration::from_secs(3600);
        fx.backend.woke_up(hour, false);
        assert!(fx.backend.session_activity()[0].idle >= hour);
        assert!(fx.backend.list_sessions()[0].idle_secs >= 3600);
        // The worker's clock didn't count the sleep: its last use looks recent, but it came
        // before the wake, so it doesn't count.
        fx.engine.set_mount_activity(MountActivity { open_handles: 0, idle: Duration::from_secs(5), failed_writes: 0 });
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(fx.backend.auto_lock(session.session_id, hour).unwrap(), AutoLock::Warned);
        // A use after the wake does.
        fx.engine.set_mount_activity(MountActivity { open_handles: 1, idle: Duration::ZERO, failed_writes: 0 });
        assert_eq!(fx.backend.auto_lock(session.session_id, hour).unwrap(), AutoLock::Active);
        assert!(fx.backend.list_sessions()[0].idle_secs < 5);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-08 finding 11: with the setting on, a wake from sleep locks every item at
    /// its next check, and one that can't lock is reported.
    #[test]
    fn a_wake_from_sleep_locks_items_when_the_setting_says_so() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let first = fx.protect("First");
        let second = fx.protect("Second");
        fx.unlock(&first);
        fx.backend.woke_up(Duration::from_secs(60), false);
        fx.backend.maintain_claims();
        assert_eq!(fx.backend.list_sessions().len(), 1, "the setting is off");
        fx.backend.woke_up(Duration::from_secs(60), true);
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty());
        assert!(fx.warnings.lock().unwrap().is_empty(), "nothing to tell");

        let session = fx.unlock(&second);
        fx.engine.set_unmount_report(CloseReport::OpenHandles);
        fx.backend.woke_up(Duration::from_secs(60), true);
        fx.backend.maintain_claims();
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("wasn't locked after the computer woke from sleep"), "{notices:?}");
        // Asked once per wake.
        fx.backend.maintain_claims();
        assert_eq!(fx.warnings.lock().unwrap().len(), 1);
        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-08 finding 11: when the OS stops the controller, an item that stays
    /// unlocked gets a notice that says what to do.
    #[test]
    fn stopping_with_an_item_still_unlocked_leaves_a_notice() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Busy at logout");
        let session = fx.unlock(&launcher);
        fx.engine.set_unmount_report(CloseReport::OpenHandles);
        let view = fx.backend.lock_all_unattended();
        assert_eq!(view.still_unlocked.len(), 1);
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty(), "nothing to tell while it may still lock");
        assert_eq!(fx.backend.tell_stopping(Some(&view)), 1);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("Lockwell had to stop while Busy at logout was unlocked"), "{notices:?}");
        // Audit 2026-12-09: the command names the item, and says when it works.
        let command = format!("lockwell recover-claim \"{}\"", launcher.display());
        assert!(notices[0].message.contains(&command) && notices[0].message.contains("3 minutes"), "{notices:?}");
        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Another device clears the claim of the item behind `launcher` and takes it.
    fn take_over(fx: &Fixture, launcher: &Path) -> lockwell_coordinator::HeldClaim {
        let coordination =
            lockwell_core::PackageLayout::new(launcher.parent().unwrap(), fx.package_id(launcher)).coordination_dir;
        let observed = lockwell_coordinator::inspect(&coordination).unwrap();
        lockwell_coordinator::clear_stale(&coordination, &observed).unwrap();
        lockwell_coordinator::acquire(
            &coordination,
            lockwell_coordinator::ClaimPurpose::Session,
            lockwell_coordinator::ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap()
    }

    /// Audit 2026-12-09 finding 4: a lock that finds the claim taken over before this device's
    /// check noticed says so on every path: in the reply of a lock and a lock-all the user
    /// asked for, and as a notice for a lock nobody asked for.
    #[test]
    fn a_lock_after_a_takeover_says_so_on_every_path() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared folder");
        let session = fx.unlock(&launcher);
        let theirs = take_over(&fx, &launcher);
        let report = fx.backend.lock_with_report(session.session_id).unwrap();
        assert_eq!(report, LockReport { failed_writes: 0, claim_taken_over: true });
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty(), "the user saw it in the reply");
        lockwell_coordinator::release(theirs).unwrap();

        let session = fx.unlock(&launcher);
        let theirs = take_over(&fx, &launcher);
        let all = fx.backend.lock_all();
        assert_eq!(all.locked, [session.session_id]);
        let taken = ClaimTakenOver { session_id: session.session_id, display_name: "Shared folder".into() };
        assert_eq!(all.claim_taken_over, [taken]);
        assert!(fx.backend.catalogue.lock_notices().unwrap().is_empty());
        lockwell_coordinator::release(theirs).unwrap();

        // An automatic lock, a shutdown, a maintenance lock: kept as a notice and shown.
        fx.unlock(&launcher);
        let theirs = take_over(&fx, &launcher);
        fx.engine.set_failed_writes(1);
        assert_eq!(fx.backend.lock_all_unattended().claim_taken_over.len(), 1);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("another device had taken it over"), "{notices:?}");
        assert!(notices[0].message.contains("1 file couldn't be saved"), "{notices:?}");
        assert_eq!(fx.warnings.lock().unwrap().as_slice(), std::slice::from_ref(&launcher));
        lockwell_coordinator::release(theirs).unwrap();
    }

    /// Audit 2026-12-09 finding 4: a session that ends without a clean lock after a takeover
    /// doesn't send the user to recover-claim: the claim is the other device's.
    #[test]
    fn an_ended_session_after_a_takeover_asks_for_no_claim_recovery() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared folder");
        let session = fx.unlock(&launcher);
        let theirs = take_over(&fx, &launcher);
        fx.engine.set_exited(true);
        let error = fx.backend.lock(session.session_id).unwrap_err();
        assert_eq!(error.code, ErrorCode::WriteOutcomeUnknown, "{error}");
        assert!(error.message.contains("another device") && !error.message.contains("recover-claim"), "{error}");
        assert!(fx.backend.list_sessions().is_empty());
        lockwell_coordinator::release(theirs).unwrap();
    }

    /// Copy the folder `from` into `to`, as a backup would.
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    /// Audit 2026-12-09, desktop app: a backup copy of an unlocked item carries the same package
    /// ID, but isn't the unlocked one. Lock now on the copy must not lock the original.
    #[test]
    fn a_backup_copy_of_an_unlocked_item_isnt_unlocked() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Original");
        let backup = fx.root.join("Backup");
        std::fs::create_dir(&backup).unwrap();
        std::fs::copy(&launcher, backup.join(launcher.file_name().unwrap())).unwrap();
        copy_tree(
            &fx.root.join(lockwell_core::layout::RESERVED_DATA_DIR),
            &backup.join(lockwell_core::layout::RESERVED_DATA_DIR),
        );
        let copy = backup.join(launcher.file_name().unwrap());
        let session = fx.unlock(&launcher);
        assert_eq!(fx.backend.inspect_item(&launcher).unwrap().unlocked_session, Some(session.session_id));
        let other = fx.backend.inspect_item(&copy).unwrap();
        assert_eq!(other.package_id, session.package_id);
        assert_eq!(other.unlocked_session, None, "the copy isn't unlocked");
        // Also while the session is taken out for a check.
        let out = fx.backend.check_out(session.session_id).unwrap();
        assert_eq!(fx.backend.inspect_item(&copy).unwrap().unlocked_session, None);
        assert_eq!(fx.backend.inspect_item(&launcher).unwrap().unlocked_session, Some(session.session_id));
        drop(out);
        fx.backend.lock(session.session_id).unwrap();
    }

    /// Audit 2026-12-09: a lock asked for while a check of the item doesn't end isn't lost.
    /// The answer says it locks once the check ends, and the first check after it locks it and
    /// says how that went.
    #[test]
    fn a_lock_asked_for_during_a_stalled_check_runs_once_it_ends() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Stalled");
        let session = fx.unlock(&launcher);
        let out = fx.backend.check_out(session.session_id).unwrap();
        // Before it's reported as stalled, a check is just busy for a moment.
        let error = fx.backend.lock(session.session_id).unwrap_err();
        assert_eq!((error.code, error.message.as_str()), (ErrorCode::ItemBusy, CHECK_RUNNING));
        fx.backend.supervision_stalled(session.session_id);
        let error = fx.backend.lock(session.session_id).unwrap_err();
        assert_eq!((error.code, error.message.as_str()), (ErrorCode::ItemBusy, CHECK_STALLED));
        drop(out);
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty(), "locked at the first check after the stall");
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("Stalled is locked now"), "{notices:?}");
    }

    /// Audit 2026-12-09: a panic while locking keeps the session listed (its drive may still be
    /// there, so the controller keeps running) and tells the user what to do. Nothing releases
    /// its claim afterwards.
    #[test]
    fn a_lock_that_panics_keeps_the_session_and_says_what_to_do() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Buggy");
        let session = fx.unlock(&launcher);
        fx.bugs.unmount.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = fx.backend.lock(session.session_id).unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.contains("recover-claim"), "{error}");
        let listed = fx.backend.list_sessions();
        assert_eq!(listed.len(), 1, "still listed");
        assert_eq!(listed[0].needs_attention, Some(ErrorCode::Internal));
        assert!(!listed[0].locking);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("internal error while locking Buggy"), "{notices:?}");
        // Every later lock asks for the guided recovery and releases nothing.
        assert_eq!(fx.backend.lock(session.session_id).unwrap_err().code, ErrorCode::RecoveryRequired);
        assert!(!fx.backend.inspect_item(&launcher).unwrap().claim.state.eq(&ClaimState::Free));
        assert_eq!(fx.open(&launcher, None).unwrap_err().code, ErrorCode::RecoveryRequired, "not reopened");
    }

    /// Audit 2026-12-09: a panic while unlocking tells the user what to do about a claim it may
    /// leave behind, and leaves nothing marked as opening.
    #[test]
    fn an_unlock_that_panics_says_what_to_do() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Buggy unlock");
        fx.bugs.spawn.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = fx.open(&launcher, Some(password())).unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("internal error while unlocking Buggy unlock"), "{notices:?}");
        assert_eq!(fx.backend.unlocks_running(), 0);
    }

    /// Audit 2026-12-09 finding 4: an item another device took over that's still unlocked when
    /// the controller stops isn't sent to recover-claim: the claim is that device's.
    #[test]
    fn stopping_after_a_takeover_asks_for_no_claim_recovery() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Shared at logout");
        let session = fx.unlock(&launcher);
        let theirs = take_over(&fx, &launcher);
        fx.engine.set_unmount_report(CloseReport::OpenHandles);
        fx.backend.maintain_claims();
        fx.backend.catalogue.dismiss_lock_notice(fx.package_id(&launcher)).unwrap();
        let view = fx.backend.lock_all_unattended();
        assert_eq!(fx.backend.tell_stopping(Some(&view)), 1);
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("after another device took it over"), "{notices:?}");
        assert!(!notices[0].message.contains("recover-claim"), "{notices:?}");
        fx.engine.set_unmount_report(CloseReport::Clean);
        fx.backend.lock(session.session_id).unwrap();
        lockwell_coordinator::release(theirs).unwrap();
    }

    /// Audit 2026-12-09: the controller that stops tells about an unlock or a lock that's still
    /// running too, in words that hold whichever way it ends.
    #[test]
    fn stopping_during_an_unlock_or_a_lock_says_what_to_do_either_way() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let opening = fx.protect("Opening");
        let item = |launcher: &Path, name: &str| LockedItem {
            package_id: fx.package_id(launcher),
            launcher: launcher.to_path_buf(),
            display_name: name.into(),
        };
        let unlocking = item(&opening, "Opening");
        fx.backend.registry().opening.insert(unlocking.package_id, unlocking.clone());
        assert_eq!(fx.backend.unlocks_running(), 1);
        assert_eq!(fx.backend.tell_stopping(None), 1);
        fx.backend.registry().opening.clear();
        let notices = fx.backend.catalogue.lock_notices().unwrap();
        assert!(notices[0].message.contains("while it was still unlocking Opening"), "{notices:?}");
        assert!(notices[0].message.contains("If Opening opens normally next time"), "{notices:?}");
        assert!(notices[0].message.contains(&format!("recover-claim \"{}\"", opening.display())), "{notices:?}");
    }

    /// Audit 2026-12-08, platform: after the drive went away its folder is an ordinary one. It
    /// takes nothing new, what programs saved there is moved aside and never deleted, the user
    /// is told where, and the session ends.
    #[test]
    fn a_drive_that_went_away_ends_its_session_and_keeps_what_was_saved_there() {
        let fx = fixture(|_| Catalogue::open_in_memory());
        let launcher = fx.protect("Ejected");
        let session = fx.unlock(&launcher);
        fx.backend.maintain_claims();
        assert_eq!(fx.backend.list_sessions().len(), 1, "a mounted drive is left alone");
        std::fs::write(session.mount_point.join("Saved by path.txt"), b"synthetic plaintext").unwrap();
        fx.vanished.lock().unwrap().push(session.mount_point.clone());
        fx.backend.maintain_claims();
        assert!(fx.backend.list_sessions().is_empty(), "the session ended");
        if cfg!(windows) {
            // Windows never reports a vanished drive: a drive letter that went away leaves no
            // folder. If it did, the folder and what was saved there would stay.
            assert_eq!(std::fs::read(session.mount_point.join("Saved by path.txt")).unwrap(), b"synthetic plaintext");
        } else {
            assert!(!session.mount_point.exists(), "its folder is gone");
            let unsaved = crate::mounts::unsaved_folder(&session.mount_point);
            assert_eq!(std::fs::read(unsaved.join("Saved by path.txt")).unwrap(), b"synthetic plaintext");
            let notices = fx.backend.catalogue.lock_notices().unwrap();
            assert!(notices[0].message.contains(&unsaved.display().to_string()), "{notices:?}");
            assert!(notices[0].message.contains("deleted nothing"), "{notices:?}");
        }
    }

    /// The folder of a drive that went away takes nothing new, even before its session ends.
    #[cfg(unix)]
    #[test]
    fn the_folder_of_a_vanished_drive_takes_nothing_new() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mount_point = tmp.path().join("4a8d7c1e-31f6-4e2a-9b52-6f4e0a1c2d3e");
        std::fs::create_dir(&mount_point).unwrap();
        assert_eq!(crate::mounts::mount_point_state(&mount_point), MountPointState::Vanished);
        assert_eq!(crate::mounts::secure_vanished(&mount_point).unwrap(), None, "nothing to move");
        assert_eq!(std::fs::metadata(&mount_point).unwrap().permissions().mode() & 0o777, 0o500);
        // SAFETY: plain query.
        if unsafe { libc::geteuid() } != 0 {
            assert!(std::fs::write(mount_point.join("new.txt"), b"x").is_err(), "nothing can be made in it");
        }
        std::fs::set_permissions(&mount_point, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(mount_point.join("a.txt"), b"1").unwrap();
        std::fs::create_dir(mount_point.join("folder")).unwrap();
        let (unsaved, moved) = crate::mounts::secure_vanished(&mount_point).unwrap().unwrap();
        assert_eq!(moved, 2);
        assert_eq!(std::fs::read(unsaved.join("a.txt")).unwrap(), b"1");
        assert!(unsaved.join("folder").is_dir());
        // Another one with the same name later doesn't replace the first.
        std::fs::set_permissions(&mount_point, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(mount_point.join("a.txt"), b"2").unwrap();
        crate::mounts::secure_vanished(&mount_point).unwrap();
        assert_eq!(std::fs::read(unsaved.join("a.txt")).unwrap(), b"1");
        assert_eq!(std::fs::read(unsaved.join("a.txt (2)")).unwrap(), b"2");
        assert_eq!(std::fs::read_dir(&mount_point).unwrap().count(), 0);
        assert_eq!(crate::mounts::mount_point_state(&tmp.path().join("gone")), MountPointState::Gone);
    }

    /// Audit 2026-12-08, controller: change password and remove protection check that nothing
    /// stands in their way before they lock the open item.
    #[test]
    fn maintenance_that_cant_start_leaves_the_open_item_unlocked() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let launcher = f.protect("Open item");
        let session = f.unlock(&launcher);
        // Another long operation of this controller runs.
        let other = f.backend.operations().begin(OperationId::new_random(), LongOperation::Protect).unwrap();
        assert_eq!(f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(f.restore(&launcher, "Restored").unwrap_err().code, ErrorCode::ItemBusy);
        f.backend.operations().finish(other.id);
        let listed = f.backend.list_sessions();
        assert_eq!((listed.len(), listed[0].needs_attention), (1, None), "the item stayed unlocked");
        // Another process holds the journal's lock (a recovery from the command line).
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(f.backend.context.journal.dir().join("conversion.lock"))
            .unwrap();
        held.lock().unwrap();
        assert_eq!(f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(f.backend.list_sessions().len(), 1, "the item stayed unlocked");
        held.unlock().unwrap();
        f.change_password(&launcher, PASSWORD, NEW_PASSWORD).unwrap();
        assert!(f.backend.list_sessions().is_empty(), "now it was locked first");
        let _ = session;
    }

    /// Audit 2026-12-08, controller: a protect that worked is never reported as failed because
    /// its warnings name long paths. They're cut to fit, and the total still counts them all.
    #[test]
    fn a_protect_reply_with_long_warnings_fits_in_1_frame() {
        let f = fixture(|_| Catalogue::open_in_memory());
        let op = f.backend.operations().begin(OperationId::new_random(), LongOperation::Protect).unwrap();
        let long = format!("A file with a long name in a deep folder {} was skipped", "x".repeat(3000));
        let outcome = ProtectOutcome {
            operation_id: OperationId::new_random(),
            launcher: f.root.join("Missing.lwfolder"),
            package_id: PackageId::new_random(),
            engine_vault_id: EngineVaultId::new_random(),
            files: 1,
            dirs: 0,
            bytes: 1,
            original: OriginalDisposition::Deleted,
            warnings: vec![long; MAX_WARNINGS],
        };
        let view = f.backend.protected(&op, outcome);
        assert_eq!(view.warnings_total, MAX_WARNINGS as u64);
        assert!(!view.warnings.is_empty() && view.warnings.len() < MAX_WARNINGS);
        let frame = crate::protocol::ServerFrame::new(
            u64::MAX,
            crate::protocol::ServerMessage::Ok(Box::new(crate::protocol::Reply::Protected(view))),
        );
        crate::framing::encode_frame(&frame).expect("the reply fits in 1 frame");
        f.backend.operations().finish(op.id);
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
