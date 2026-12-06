//! Change password by rewrapping the masterkey (plan section 6.6).
use std::path::PathBuf;

use lockwell_core::secret::{validate_existing_password, validate_new_password};
use lockwell_core::{
    CancelToken, ErrorCode, ItemState, LwError, LwResult, OperationId, OperationKind, Progress, ProgressPhase,
    ProgressSink, Secret,
};

use crate::context::OpContext;
use crate::journal::{JournalRecord, ReminderChange};
use crate::maintenance;
use crate::protect::authenticate;
use crate::recovery::{RecoveryDecision, RecoveryOutcome};
use crate::reminder::{check_reminder_for_change, journaled_reminder, write_reminder};
use crate::session::resolve_item;
use crate::tx::Tx;

pub struct ChangePasswordRequest {
    pub launcher: PathBuf,
    pub old: Secret,
    pub new: Secret,
    pub confirmation: Secret,
    /// The password reminder for the new password ([`crate::reminder`]). It replaces the old
    /// one, which describes the old password. `None` removes the old one. It may hold neither
    /// password. It's journaled, so a change that recovery finishes puts it in place too.
    pub reminder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ChangePasswordOutcome {
    pub operation_id: OperationId,
    /// The old password no longer unlocks the live key file. Old backups and snapshots may
    /// still accept it (plan 4.2).
    pub old_password_rejected: bool,
    /// Something the user should know, such as a reminder that couldn't be saved. `None`
    /// when there's nothing to say.
    pub notice: Option<String>,
}

/// Change password: validate the new password (policy plus confirmation), load the
/// launcher, acquire a maintenance claim (fails with `ITEM_BUSY` if any session or
/// operation holds the package, including one on this client), shared marker, journal,
/// authenticate with the old password and compare the vault ID, rewrap stage, commit,
/// verify the new password opens the vault with the same vault ID, finish (old rejected),
/// clear marker, release claim. Never re-encrypts files. Never puts a password in the
/// journal.
pub fn change_password(
    ctx: &OpContext,
    request: ChangePasswordRequest,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<ChangePasswordOutcome> {
    check_request(&request)?;
    let reminder = check_reminder_for_change(request.reminder.as_deref(), &request.new, &request.old)?;
    cancel.check()?;
    let _local_lock = ctx.journal.lock_conversion()?;
    let item = resolve_item(&request.launcher)?;
    let mut record = maintenance::record_for(&item, OperationKind::ChangePassword)?;
    // So a change that recovery finishes puts the same reminder in place.
    record.new_reminder = Some(ReminderChange { reminder: reminder.clone() });
    let record = maintenance::begin(ctx, &item, record)?;
    let op = record.operation_id;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    let vault = &item.layout.vault_dir;
    let id = item.descriptor.engine_vault_id;
    let mut notice = None;
    let result = (|| {
        let mut engine = ctx.engines.spawn()?;
        let handle = authenticate(engine.as_mut(), vault, &request.old, id)?;
        engine.close(handle)?;
        cancel.check()?;
        report(progress, 0);
        tx.phase("staging")?;
        engine.rewrap_stage(vault, op, &request.old, &request.new)?;
        tx.phase("staged")?;
        cancel.check()?;
        tx.phase("committing")?;
        engine.rewrap_commit(vault, op, &request.new)?;
        tx.phase("committed")?;
        let handle = authenticate(engine.as_mut(), vault, &request.new, id)?;
        engine.close(handle)?;
        require_old_rejected(engine.rewrap_finish(vault, op, &request.new, &request.old)?)?;
        engine.shutdown()?;
        report(progress, 1);
        notice = save_reminder(&item.layout.package_dir, Ok(reminder.as_deref()), op).map(|code| {
            format!("The password changed, but its reminder couldn't be saved ({code}). {SET_REMINDER_AGAIN}")
        });
        tx.phase("complete")?;
        maintenance::finish(ctx, &item, tx.record())
    })();
    if let Err(error) = result {
        if tx.record().phase == "claimed" && !crate::context::is_injected_crash(&error) {
            return Err(maintenance::abort_claimed(ctx, &item, &mut tx, error));
        }
        return Err(maintenance::failure(&mut tx, error));
    }
    Ok(ChangePasswordOutcome { operation_id: op, old_password_rejected: true, notice })
}

/// Put the reminder for the new password in place, after the password changed. A reminder
/// that can't be saved doesn't undo the change: the caller tells the user, who can set it
/// again ([`SET_REMINDER_AGAIN`]). Returns the error code when it couldn't be saved.
fn save_reminder(
    package_dir: &std::path::Path,
    reminder: LwResult<Option<&str>>,
    op: OperationId,
) -> Option<ErrorCode> {
    let error = reminder.and_then(|reminder| write_reminder(package_dir, reminder, op)).err()?;
    tracing::warn!(code = %error.code, "the password reminder couldn't be saved after a password change");
    Some(error.code)
}

const SET_REMINDER_AGAIN: &str = "Set it again from the item's Password reminder action";

/// The checks that need no storage and no engine: the current password's shape, the new
/// password's policy and confirmation, and that the 2 differ. `INVALID_SELECTION`.
/// [`change_password`] runs them first. Callers can run them before anything else, for
/// example before locking an unlocked item.
pub fn check_request(request: &ChangePasswordRequest) -> LwResult<()> {
    validate_existing_password(&request.old).map_err(|e| LwError::new(ErrorCode::InvalidSelection, e.to_string()))?;
    validate_new_password(&request.new, &request.confirmation)
        .map_err(|e| LwError::new(ErrorCode::InvalidSelection, e.to_string()))?;
    // The worker normalises both to NFC, so 2 passwords that differ only in how an accented
    // letter is encoded are the same password to it. The change would commit and then fail
    // its final check (the old password still works) and stay stuck.
    if request.old.same_after_nfc(&request.new) {
        return Err(LwError::new(ErrorCode::InvalidSelection, "choose a password different from the current password"));
    }
    Ok(())
}

/// Reconcile an interrupted password change. Before commit: abort (remove the staged key
/// file). After commit: needs the passwords to finish or to tell which one the live key
/// file accepts. Never deletes the `lockwell-old-` backup unless the live file is verified.
pub(crate) fn recover(
    ctx: &OpContext,
    record: JournalRecord,
    password: Option<&Secret>,
    decision: RecoveryDecision,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    resume(ctx, record.operation_id, password, None, decision, progress, cancel)
}

pub(crate) fn describe(record: &JournalRecord) -> (String, bool) {
    (
        format!("Password change stopped at phase {}", record.phase),
        !matches!(record.phase.as_str(), "validated" | "claimed" | "complete" | "aborted"),
    )
}

/// Reconcile a password change whose commit may have reached the live key file.
pub fn recover_password_change(
    ctx: &OpContext,
    op: OperationId,
    old: &Secret,
    new: &Secret,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    if old.same_after_nfc(new) {
        return Err(LwError::new(ErrorCode::InvalidSelection, "the current and replacement passwords must differ"));
    }
    resume(ctx, op, Some(old), Some(new), RecoveryDecision::Automatic, progress, cancel)
}

fn resume(
    ctx: &OpContext,
    op: OperationId,
    old: Option<&Secret>,
    new: Option<&Secret>,
    decision: RecoveryDecision,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    let _local_lock = ctx.journal.lock_conversion()?;
    let record = ctx.journal.load(op)?;
    if record.kind != OperationKind::ChangePassword {
        return Err(LwError::new(ErrorCode::InvalidSelection, "the pending operation is not a password change"));
    }
    let item = maintenance::resolve_record(&record)?;
    let held = maintenance::check_claim(&item, &record)?;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    cancel.check()?;
    let mut swapped = false;
    let changed = match tx.record().phase.as_str() {
        "complete" => true,
        "aborted" | "validated" | "claimed" => false,
        "staging" | "staged" | "committing" | "committed" => {
            let ambiguous = matches!(tx.record().phase.as_str(), "committing" | "committed");
            let vault = &item.layout.vault_dir;
            let id = item.descriptor.engine_vault_id;
            let old =
                old.ok_or_else(|| maintenance::recovery("enter the current password to recover the password change"))?;
            let mut engine = ctx.engines.spawn()?;
            report(progress, 0);
            let mut changed = false;
            if ambiguous {
                let new = new.ok_or_else(|| {
                    maintenance::recovery(
                        "both the current and replacement passwords are required after the commit started",
                    )
                })?;
                match authenticate(engine.as_mut(), vault, new, id) {
                    Ok(handle) => {
                        engine.close(handle)?;
                        if decision == RecoveryDecision::RollBack {
                            return Err(maintenance::recovery("the new password is already active"));
                        }
                        require_old_rejected(engine.rewrap_finish(vault, op, new, old)?)?;
                        changed = true;
                    }
                    Err(error) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => {}
                    Err(error) => return Err(error),
                }
            }
            if !changed {
                if decision == RecoveryDecision::RollForward {
                    return Err(maintenance::recovery("the new password has not been committed"));
                }
                let handle = authenticate(engine.as_mut(), vault, old, id)?;
                engine.close(handle)?;
                match engine.rewrap_abort(vault, op) {
                    Ok(()) => {}
                    // The commit happened, yet the live key file opens with the password given
                    // as the current one: the 2 passwords were entered the other way round.
                    // Finishing with them swapped checks that the live file accepts the one it
                    // opened with and rejects the other, then tidies up as a normal finish does.
                    Err(error) if error.code == ErrorCode::RecoveryRequired && ambiguous && new.is_some() => {
                        let new = new.ok_or(error)?;
                        require_old_rejected(engine.rewrap_finish(vault, op, old, new)?)?;
                        changed = true;
                        swapped = true;
                    }
                    Err(error) => return Err(error),
                }
            }
            engine.shutdown()?;
            report(progress, 1);
            changed
        }
        _ => return Err(maintenance::recovery("the password change has an unknown journal phase")),
    };
    // The reminder the change asked for, as the change itself would have put it in place.
    // Without the claim, the change got as far as releasing it, so the reminder is in place.
    let reminder_failed = match &tx.record().new_reminder {
        Some(change) if changed && held => {
            save_reminder(&item.layout.package_dir, journaled_reminder(change.reminder.as_deref()), op)
        }
        _ => None,
    };
    if held && !matches!(tx.record().phase.as_str(), "complete" | "aborted") {
        tx.phase(if changed { "complete" } else { "aborted" })?;
    }
    maintenance::finish(ctx, &item, tx.record())?;
    let mut message = if swapped {
        "The password change had finished. The password you entered as the current one is the new password, and it \
         opens the item now"
    } else if changed {
        "The new password is active"
    } else {
        "The original password is still active"
    }
    .to_string();
    if let Some(code) = reminder_failed {
        message.push_str(&format!(", but its reminder couldn't be saved ({code}). {SET_REMINDER_AGAIN}"));
    }
    Ok(RecoveryOutcome { operation_id: op, state: ItemState::Locked, message })
}

fn require_old_rejected(rejected: bool) -> LwResult<()> {
    if rejected {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::VerificationFailed, "the live key still accepts the old password"))
    }
}

fn report(progress: &mut dyn ProgressSink, done: u64) {
    progress.report(Progress {
        phase: ProgressPhase::Rewrapping,
        files_done: done,
        files_total: 1,
        bytes_done: 0,
        bytes_total: 0,
    });
}
