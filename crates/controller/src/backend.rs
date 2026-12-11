//! The work behind the commands, as a trait so the server can be tested with a fake.
//!
//! Methods are synchronous and may block for a long time (engine workers, network storage).
//! The server always calls them through `spawn_blocking`.
//!
//! Command routing: `ping`, `shutdown` and `cancel` are handled by the server (shutdown
//! through [`Backend::lock_all`], cancel through [`Backend::cancel`]). `listKnownItems`,
//! `getSettings`, `updateSettings` and `clearCatalogue` go to the catalogue. Every other
//! command maps to 1 method here. The single-file and stale claim methods have a default
//! that refuses, so a backend without them still builds.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult, OperationId, PackageId, ProgressSink, SessionId};

use crate::protocol::{
    ChangePasswordArgs, ClaimClearedView, ClaimRecoveryView, ClaimTakenOver, ClearStaleClaimArgs,
    ConversionClaimClearedView, ConversionClaimView, FailedWrites, ItemView, LockAllView, LongOperation, OpenArgs,
    PasswordChangedView, PendingView, PreflightView, ProtectArgs, ProtectedView, RecoverArgs, RecoveredView,
    RemoveProtectionArgs, RemovedView, Reply, SessionView, SetReminderArgs, StillUnlocked, UnreadableRecordView,
};

/// Result of [`Backend::list_pending`]: the operations that can be recovered, and the
/// journal files that couldn't be read. One doesn't hide the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingList {
    pub operations: Vec<PendingView>,
    pub unreadable: Vec<UnreadableRecordView>,
}

/// Result of `openProtectedItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenOutcome {
    /// Same package already unlocked here. Unless the request said not to launch anything,
    /// it was opened again from the existing mount: a folder in the file manager, a
    /// protected file with its default app (or its folder, see [`Backend::open_item`]).
    AlreadyUnlocked(SessionView),
    /// Locked and no password was given. Only returned once a mount provider was found, so
    /// the password the user then types can be used (plan 6.3 step 2).
    NeedsPassword(ItemView),
    /// Freshly unlocked and mounted.
    Unlocked(SessionView),
}

impl From<OpenOutcome> for Reply {
    fn from(outcome: OpenOutcome) -> Reply {
        match outcome {
            OpenOutcome::AlreadyUnlocked(session) => Reply::AlreadyUnlocked { session },
            OpenOutcome::NeedsPassword(item) => Reply::NeedsPassword { item },
            OpenOutcome::Unlocked(session) => Reply::Unlocked { session },
        }
    }
}

/// What the idle supervisor needs to know about a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionActivity {
    pub session_id: SessionId,
    pub package_id: PackageId,
    /// Time since the last use the controller knows of (the unlock, an `openProtectedItem`,
    /// file activity on the drive), time the computer slept included.
    pub idle: Duration,
    /// A lock attempt is running.
    pub locking: bool,
}

/// A long operation that is running, as handed to the backend.
#[derive(Debug, Clone)]
pub struct RunningOperation {
    pub id: OperationId,
    pub kind: LongOperation,
    pub cancel: CancelToken,
}

/// Running long operations and their cancel tokens. Owned by the backend.
#[derive(Debug, Default)]
pub struct OperationRegistry {
    running: Mutex<HashMap<OperationId, RunningOperation>>,
}

impl OperationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> MutexGuard<'_, HashMap<OperationId, RunningOperation>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register a new operation. `INTERNAL` if the ID is already in use.
    pub fn begin(&self, id: OperationId, kind: LongOperation) -> LwResult<RunningOperation> {
        let mut map = self.map();
        if map.contains_key(&id) {
            return Err(LwError::internal("operation ID already in use"));
        }
        let op = RunningOperation { id, kind, cancel: CancelToken::new() };
        map.insert(id, op.clone());
        Ok(op)
    }

    /// Forget a finished operation. Safe to call more than once.
    pub fn finish(&self, id: OperationId) {
        self.map().remove(&id);
    }

    /// Ask an operation to stop at its next safe point.
    pub fn cancel(&self, id: OperationId) -> LwResult<()> {
        match self.map().get(&id) {
            Some(op) => {
                op.cancel.cancel();
                Ok(())
            }
            None => {
                Err(LwError::new(ErrorCode::InvalidSelection, format!("no running operation {id} on this controller")))
            }
        }
    }

    /// Ask every running operation to stop. Returns how many there were.
    pub fn cancel_all(&self) -> usize {
        let map = self.map();
        for op in map.values() {
            op.cancel.cancel();
        }
        map.len()
    }

    pub fn running(&self) -> Vec<(OperationId, LongOperation)> {
        let mut v: Vec<_> = self.map().values().map(|op| (op.id, op.kind)).collect();
        v.sort_by_key(|(id, _)| *id);
        v
    }

    pub fn is_running(&self, id: OperationId) -> bool {
        self.map().contains_key(&id)
    }
}

/// What one [`Backend::auto_lock`] step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoLock {
    /// The item was locked.
    Locked,
    /// The item will lock at its announced time unless it's used or kept unlocked.
    Warned,
    /// Files on the drive were used recently, so the item isn't idle.
    Active,
    /// The session is busy with something else or gone. Nothing was done.
    Skipped,
}

/// What a lock that worked has to tell the user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockReport {
    /// Files whose last changes didn't reach storage ([`crate::protocol::Reply::Locked`]).
    pub failed_writes: u64,
    /// The claim had been cleared or taken over on another device before the lock
    /// ([`crate::protocol::Reply::Locked`]).
    pub claim_taken_over: bool,
}

/// Everything the controller does with protected items, sessions and operations.
pub trait Backend: Send + Sync + 'static {
    /// The registry of running long operations.
    fn operations(&self) -> &OperationRegistry;

    fn preflight_protect(&self, path: &Path) -> LwResult<PreflightView>;

    fn protect_folder(
        &self,
        op: &RunningOperation,
        args: ProtectArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<ProtectedView>;

    /// Plan section 10: validate a single file before the protect dialog asks for a
    /// password.
    fn preflight_protect_file(&self, _path: &Path) -> LwResult<PreflightView> {
        Err(no_file_protection())
    }

    /// Plan section 10: protect a single file, with the same transaction as a folder.
    fn protect_file(
        &self,
        _op: &RunningOperation,
        _args: ProtectArgs,
        _progress: &mut dyn ProgressSink,
    ) -> LwResult<ProtectedView> {
        Err(no_file_protection())
    }

    fn inspect_item(&self, path: &Path) -> LwResult<ItemView>;

    /// Plan 6.3: an item already unlocked here opens its existing mount without a password
    /// and without a second worker. A locked item without a password checks for a mount
    /// provider first: `DEPENDENCY_MISSING` instead of a password prompt when there's none.
    /// With `launch`, a folder opens in the file manager and a protected file with its
    /// default app. A program or script isn't started, and a file that isn't on the mount
    /// any more can't be: its folder opens instead, and the session view carries a notice.
    /// Without `launch` nothing starts.
    fn open_item(&self, args: OpenArgs) -> LwResult<OpenOutcome>;

    /// Graceful lock of 1 session. Busy or uncertain: the session stays unlocked and the
    /// error says why. Never forced.
    fn lock(&self, session_id: SessionId) -> LwResult<()>;

    /// [`Backend::lock`], with what the user must hear about a lock that worked. The default
    /// reports nothing.
    fn lock_with_report(&self, session_id: SessionId) -> LwResult<LockReport> {
        self.lock(session_id).map(|()| LockReport::default())
    }

    /// [`Backend::lock_all`] when nobody sees the result (a shutdown). A backend that can,
    /// keeps what the user must hear as lock notices. The default only locks.
    fn lock_all_unattended(&self) -> LockAllView {
        self.lock_all()
    }

    /// The controller stops because the OS asks it to (logout, shutdown, a termination
    /// signal), and its rounds of [`Backend::lock_all_unattended`] are over: `last` is the
    /// last one that ended, if one did. Nobody sees a reply, so a backend that can keeps a
    /// notice for every item that's still unlocked, or still being unlocked or locked, that
    /// says what to do next. Locks nothing, so it's quick. Returns how many items it told
    /// about. The default tells nothing.
    fn tell_stopping(&self, last: Option<&LockAllView>) -> usize {
        let _ = last;
        0
    }

    /// Unlocks running right now. The controller waits for them before it stops, so it can
    /// lock what they unlock. The default knows of none.
    fn unlocks_running(&self) -> usize {
        0
    }

    /// Try to lock every session. Busy ones stay unlocked and are listed.
    fn lock_all(&self) -> LockAllView {
        let mut view = LockAllView::default();
        for session in self.list_sessions() {
            match self.lock_with_report(session.session_id) {
                Ok(report) => {
                    view.locked.push(session.session_id);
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
                Err(e) => view.still_unlocked.push(StillUnlocked::new(session.session_id, session.display_name, &e)),
            }
        }
        view
    }

    fn list_sessions(&self) -> Vec<SessionView>;

    fn session_activity(&self) -> Vec<SessionActivity>;

    /// One step of the inactivity lock for a session whose Lockwell activity is older than
    /// `limit`. A backend that can see the drive counts file activity too, and warns before
    /// it locks: the first idle step only warns and sets the lock time
    /// ([`SessionView::auto_lock_at_unix`]), a later one locks. The default locks at once.
    fn auto_lock(&self, session_id: SessionId, limit: Duration) -> LwResult<AutoLock> {
        let _ = limit;
        self.lock(session_id).map(|()| AutoLock::Locked)
    }

    /// Keep a session unlocked: its idle time starts again and a pending automatic lock is
    /// called off.
    fn keep_unlocked(&self, session_id: SessionId) -> LwResult<SessionView> {
        let _ = session_id;
        Err(LwError::new(ErrorCode::UnsupportedFormat, "this controller can't keep items unlocked"))
    }

    /// The password reminder of the item at `path`, if it has one.
    fn show_reminder(&self, path: &Path) -> LwResult<Option<String>> {
        let _ = path;
        Err(LwError::new(ErrorCode::UnsupportedFormat, "this controller has no password reminders"))
    }

    /// Set, change or remove an item's password reminder. Needs the item's password.
    /// Returns the reminder as it's kept.
    fn set_reminder(&self, args: SetReminderArgs) -> LwResult<Option<String>> {
        let _ = args;
        Err(LwError::new(ErrorCode::UnsupportedFormat, "this controller has no password reminders"))
    }

    /// [`Backend::maintain_claim`] for every session, one after another (tests and tools: the
    /// controller's supervisor checks each session on a task of its own).
    fn maintain_claims(&self) {
        for session in self.session_activity() {
            self.maintain_claim(session.session_id);
        }
    }

    /// Check 1 session, at every inactivity check and at once after the computer woke up: a
    /// session whose engine stopped ends, a drive that went away ends its session, the claim
    /// heartbeat is written, and a session whose claim was cleared or taken over on another
    /// device is switched to read-only, reported and locked (gracefully, retried while files
    /// are open). A session the user wanted locked after sleep is locked. The default does
    /// nothing.
    fn maintain_claim(&self, session_id: SessionId) {
        let _ = session_id;
    }

    /// The check of a session ([`Backend::maintain_claim`] or [`Backend::auto_lock`]) has run
    /// for longer than it should: its storage or its engine doesn't answer. A backend that can
    /// tells the user once. The default does nothing.
    fn supervision_stalled(&self, session_id: SessionId) {
        let _ = session_id;
    }

    /// The computer woke from sleep. `asleep` is how much longer the wall clock ran than the
    /// monotonic one since the last look, which on macOS and Linux is the time asleep: idle
    /// times count it from now on. With `lock`, every session is locked at its next check
    /// (the setting to lock when the computer sleeps). The default does nothing.
    fn woke_up(&self, asleep: Duration, lock: bool) {
        let _ = (asleep, lock);
    }

    /// Plan 6.6: an item this controller has unlocked is locked first (graceful lock, never
    /// forced). Open files stop it with `OPEN_HANDLES` before anything changes.
    fn change_password(
        &self,
        op: &RunningOperation,
        args: ChangePasswordArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<PasswordChangedView>;

    /// Like [`Backend::change_password`], an item unlocked here is locked first.
    fn remove_protection(
        &self,
        op: &RunningOperation,
        args: RemoveProtectionArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<RemovedView>;

    fn list_pending(&self) -> LwResult<PendingList>;

    fn recover(
        &self,
        op: &RunningOperation,
        args: RecoverArgs,
        progress: &mut dyn ProgressSink,
    ) -> LwResult<RecoveredView>;

    /// Ask a running long operation to stop at its next safe point.
    fn cancel(&self, operation_id: OperationId) -> LwResult<()> {
        self.operations().cancel(operation_id)
    }

    /// Plan 7.2 guided stale claim recovery, step 1: the claim of the item at `path`, for
    /// the user to look at. Refuses what [`Backend::clear_stale_claim`] would refuse. A free
    /// claim isn't refused: there's nothing to clear. Changes nothing.
    fn inspect_claim(&self, _path: &Path) -> LwResult<ClaimRecoveryView> {
        Err(no_claim_recovery())
    }

    /// Step 2: clear the claim the user was shown, once they confirmed that no device has
    /// the item open. Refused while this controller uses the item, while an operation on it
    /// is pending, while a Lockwell drive it can't account for is mounted, and when the
    /// claim changed since it was shown. Never runs by itself.
    fn clear_stale_claim(&self, _args: ClearStaleClaimArgs) -> LwResult<ClaimClearedView> {
        Err(no_claim_recovery())
    }

    /// Guided clear of the claim that lets only 1 protect run at a time in the folder at
    /// `path`, step 1: the claim, for the user to look at. Refuses what
    /// [`Backend::clear_conversion_claim`] would refuse, apart from a claim that's too
    /// recent. A free claim isn't refused. Changes nothing.
    fn inspect_conversion_claim(&self, _path: &Path) -> LwResult<ConversionClaimView> {
        Err(no_claim_recovery())
    }

    /// Step 2: clear the claim the user was shown, once they confirmed that no device is
    /// protecting anything in the folder. Refused while a protect, a recovery or another
    /// change runs on this computer, while this computer's journal has an unfinished protect
    /// in the folder or of the claim's operation, while the claim is recent, and when it
    /// changed since it was shown. Never runs by itself.
    fn clear_conversion_claim(&self, _args: ClearStaleClaimArgs) -> LwResult<ConversionClaimClearedView> {
        Err(no_claim_recovery())
    }
}

fn no_file_protection() -> LwError {
    LwError::new(ErrorCode::UnsupportedFormat, "this controller can't protect single files")
}

fn no_claim_recovery() -> LwError {
    LwError::new(ErrorCode::UnsupportedFormat, "this controller can't recover stale claims")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lifecycle() {
        let reg = OperationRegistry::new();
        let id = OperationId::new_random();
        let op = reg.begin(id, LongOperation::Protect).unwrap();
        assert_eq!(reg.begin(id, LongOperation::Protect).unwrap_err().code, ErrorCode::Internal);
        assert!(reg.is_running(id));
        assert_eq!(reg.running(), vec![(id, LongOperation::Protect)]);
        assert!(!op.cancel.is_cancelled());
        reg.cancel(id).unwrap();
        assert!(op.cancel.is_cancelled());
        reg.finish(id);
        reg.finish(id);
        assert!(!reg.is_running(id));
        assert_eq!(reg.cancel(id).unwrap_err().code, ErrorCode::InvalidSelection);
    }

    #[test]
    fn cancel_all_reaches_every_operation() {
        let reg = OperationRegistry::new();
        let a = reg.begin(OperationId::new_random(), LongOperation::Protect).unwrap();
        let b = reg.begin(OperationId::new_random(), LongOperation::Recover).unwrap();
        assert_eq!(reg.cancel_all(), 2);
        assert!(a.cancel.is_cancelled() && b.cancel.is_cancelled());
    }
}
