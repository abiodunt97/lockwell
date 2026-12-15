//! Change password by rewrapping the masterkey (plan section 6.6).
use std::path::{Path, PathBuf};

use lockwell_core::secret::{validate_existing_password, validate_new_password};
use lockwell_core::{
    CancelToken, EngineVaultId, ErrorCode, ItemState, LwError, LwResult, OperationId, OperationKind, PackageLayout,
    Progress, ProgressPhase, ProgressSink, Secret,
};
use lockwell_descriptor::ResolvedPackage;
use lockwell_engine_api::{KeyFileState, RewrapStatus, VaultEngine};
use lockwell_storage::fsx;

use crate::context::OpContext;
use crate::journal::{JournalRecord, ReminderChange};
use crate::maintenance;
use crate::protect::authenticate;
use crate::recovery::{RecoveryDecision, RecoveryOutcome};
use crate::reminder::{check_reminder_for_change, journaled_reminder, write_reminder};
use crate::selection::{check_directory_chain, exists};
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

/// Reconcile an interrupted password change. Whether the commit happened is decided from
/// this change's own key files ([`commit_happened`]), never from which password opens the
/// item. Not committed: abort (remove the staged key file), with the password entered as the
/// current or the new one. Committed: finish, with both passwords in either order. A live key
/// file a replace that isn't crash-safe left missing is put back from the right one first.
/// Never deletes the `lockwell-old-` backup unless the live file is verified, and never the
/// only working key file.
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

/// Where a password change stopped, for the pending list: which item, in words a user knows.
/// The phase is reported on its own.
pub(crate) fn describe(record: &JournalRecord) -> (String, bool) {
    (
        crate::recovery::interrupted(record),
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
    let item = resolve_change(&record)?;
    if maintenance::cleared_elsewhere(&item, &record)? {
        ctx.journal.complete(op)?;
        return Ok(RecoveryOutcome {
            operation_id: op,
            state: ItemState::Locked,
            message: format!(
                "{}. The item opens with the new password or with the one from before",
                maintenance::CLEARED_ELSEWHERE
            ),
        });
    }
    let held = maintenance::check_claim(&item, &record)?;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    cancel.check()?;
    let mut swapped = false;
    let changed = match tx.record().phase.as_str() {
        "complete" => true,
        "aborted" | "validated" | "claimed" => false,
        "staging" | "staged" | "committing" | "committed" | "aborting" => {
            let vault = &item.layout.vault_dir;
            let id = item.descriptor.engine_vault_id;
            let old =
                old.ok_or_else(|| maintenance::recovery("enter the current password to recover the password change"))?;
            let mut engine = ctx.engines.spawn()?;
            report(progress, 0);
            // Whether the commit happened is read from this change's own key files, never from
            // which password opens the item: the 2 passwords may have been entered the other
            // way round, and the vault opens with whichever one its live key file has.
            let status = engine.rewrap_status(vault, op)?;
            let committed = match commit_happened(&status, tx.record().phase.as_str())? {
                Some(committed) => committed,
                // Only a person removing key files by hand leads here: the passwords as they
                // were entered decide, as before.
                None => new.is_some_and(|new| opens(engine.as_mut(), vault, new, id).unwrap_or(false)),
            };
            let changed = if committed {
                if decision == RecoveryDecision::RollBack {
                    return Err(maintenance::recovery("the new password is already active"));
                }
                let new = new.ok_or_else(|| {
                    maintenance::recovery(
                        "the change reached the item's key file, so both the current and the new password are \
                         required (lockwell recover-password-change)",
                    )
                })?;
                // From here a finish that stopped half-way is never taken for a change that
                // didn't happen, whatever key files it had removed.
                if tx.record().phase != "committed" {
                    tx.phase("committed")?;
                }
                // The live key file accepts the new password. If it accepts the one entered as
                // the current one, the 2 were entered the other way round. With no live key
                // file, the finish puts the committed one in place first.
                swapped = match engine.rewrap_finish(vault, op, new, old) {
                    Ok(rejected) => {
                        require_old_rejected(rejected)?;
                        false
                    }
                    Err(error) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => {
                        require_old_rejected(engine.rewrap_finish(vault, op, old, new)?)?;
                        true
                    }
                    Err(error) => return Err(error),
                };
                let handle = authenticate(engine.as_mut(), vault, if swapped { old } else { new }, id)?;
                engine.close(handle)?;
                true
            } else {
                if decision == RecoveryDecision::RollForward {
                    return Err(maintenance::recovery("the new password has not been committed"));
                }
                // Which password opens the item, checked before anything changes. With no live
                // key file, the abort puts the backup (the key file from before the change)
                // back first.
                if status.live {
                    swapped = current_is_swapped(engine.as_mut(), vault, id, old, new)?;
                }
                // So an abort that stopped after removing the key files is never mistaken for
                // a finish that did.
                if tx.record().phase != "aborting" {
                    tx.phase("aborting")?;
                }
                engine.rewrap_abort(vault, op)?;
                if !status.live {
                    swapped = current_is_swapped(engine.as_mut(), vault, id, old, new)?;
                }
                false
            };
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
    let mut message = match (changed, swapped) {
        (true, true) => {
            "The password change had finished. The password you entered as the current one is the new password, and \
             it opens the item now"
        }
        (true, false) => "The new password is active",
        (false, true) => {
            "The password change didn't happen. The password you entered as the new one is still the item's \
             password, and it opens the item. Change the password again"
        }
        (false, false) => "The original password is still active",
    }
    .to_string();
    if let Some(code) = reminder_failed {
        message.push_str(&format!(", but its reminder couldn't be saved ({code}). {SET_REMINDER_AGAIN}"));
    }
    Ok(RecoveryOutcome { operation_id: op, state: ItemState::Locked, message })
}

/// Whether the commit of a password change happened, from its own key files
/// ([`RewrapStatus`]) and, only where they can't tell, its journal phase:
///
/// * No live key file (a replace that isn't crash-safe stopped half-way): a backup means the
///   replace never finished, so it didn't. Only a staged file left means it did: that file
///   becomes the live one. Neither: `RECOVERY_REQUIRED`.
/// * A staged file with the live file's bytes: it did (the replace left the name behind).
/// * A staged file that differs: it didn't, unless a backup differs too, which no step of a
///   change leaves (`RECOVERY_REQUIRED`, nothing changes).
/// * A backup that differs from the live file: it did. One equal to it: it didn't.
/// * Neither file: a finish removed them (phase `committed`, which recovery journals before
///   it finishes), an abort did (`aborting`, journaled before it aborts), or the commit never
///   started (`staging`, `staged`). At `committing` only a person removing them by hand leaves
///   none, and nothing can tell: `None`.
fn commit_happened(status: &RewrapStatus, phase: &str) -> LwResult<Option<bool>> {
    use KeyFileState::{Differs, Missing, SameAsLive};
    let unclear = || {
        maintenance::recovery(
            "the password change's key files don't show whether it was committed. Nothing was changed. Follow the \
             recovery runbook section on interrupted password changes",
        )
    };
    if !status.live {
        return match (status.backup, status.staged) {
            (Missing, Missing) => Err(maintenance::recovery(
                "the item's key file is missing, and this password change left no key file to put in its place",
            )),
            (Missing, _) => Ok(Some(true)),
            _ => Ok(Some(false)),
        };
    }
    Ok(match (status.staged, status.backup) {
        (SameAsLive, SameAsLive) | (Differs, Differs) => return Err(unclear()),
        (SameAsLive, _) => Some(true),
        (Differs, _) => Some(false),
        (Missing, Differs) => Some(true),
        (Missing, SameAsLive) => Some(false),
        (Missing, Missing) => match phase {
            "committed" => Some(true),
            "committing" => None,
            _ => Some(false),
        },
    })
}

/// [`maintenance::resolve_record`] for a password change, which a missing live key file
/// doesn't stop: a replace that isn't crash-safe can leave none, and recovery puts one of
/// this change's key files back in its place. Everything else is checked as when an item is
/// opened.
fn resolve_change(record: &JournalRecord) -> LwResult<ResolvedPackage> {
    let error = match maintenance::resolve_record(record) {
        Err(error) if error.code == ErrorCode::PayloadMissing => error,
        resolved => return resolved,
    };
    let launcher = record.launcher_name.as_deref().ok_or_else(|| maintenance::recovery("journal has no launcher"))?;
    let classified = lockwell_descriptor::classify(&record.in_parent(launcher)?)?;
    check_directory_chain(&classified.parent)?;
    let (launcher, descriptor) = lockwell_descriptor::read_launcher(&classified.path)?;
    let layout = PackageLayout::new(&launcher.parent, descriptor.package_id);
    check_directory_chain(&layout.vault_dir)?;
    fsx::ensure_regular_file(&layout.vault_dir.join(lockwell_engine_api::VAULT_CONFIG_FILE))?;
    if exists(&layout.vault_dir.join(lockwell_engine_api::MASTERKEY_FILE))? {
        return Err(error);
    }
    if record.package_id != Some(descriptor.package_id)
        || record.engine_vault_id != Some(descriptor.engine_vault_id)
        || record.item_kind != Some(descriptor.kind)
    {
        return Err(maintenance::recovery("launcher no longer resolves to the package in the journal"));
    }
    let coordination_present = exists(&layout.coordination_dir)?;
    if coordination_present {
        check_directory_chain(&layout.coordination_dir)?;
    }
    Ok(ResolvedPackage { launcher, descriptor, layout, coordination_present })
}

/// True when `password` opens the vault in `vault` (with the expected vault ID). A wrong
/// password is `false`. Any other failure is an error.
fn opens(engine: &mut dyn VaultEngine, vault: &Path, password: &Secret, id: EngineVaultId) -> LwResult<bool> {
    match authenticate(engine, vault, password, id) {
        Ok(handle) => {
            engine.close(handle)?;
            Ok(true)
        }
        Err(error) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => Ok(false),
        Err(error) => Err(error),
    }
}

/// For a change that wasn't committed: `false` when the password entered as the current one
/// opens the item, `true` when only the one entered as the new one does (they were entered
/// the other way round). Neither: the error for the current one.
fn current_is_swapped(
    engine: &mut dyn VaultEngine,
    vault: &Path,
    id: EngineVaultId,
    old: &Secret,
    new: Option<&Secret>,
) -> LwResult<bool> {
    match authenticate(engine, vault, old, id) {
        Ok(handle) => {
            engine.close(handle)?;
            Ok(false)
        }
        Err(error) if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid => match new {
            Some(new) if opens(engine, vault, new, id)? => Ok(true),
            _ => Err(error),
        },
        Err(error) => Err(error),
    }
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
