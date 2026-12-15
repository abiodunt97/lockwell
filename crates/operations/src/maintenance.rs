use lockwell_coordinator::{self as coordination, ClaimIds, ClaimPurpose, ClaimStatus, HeldClaim};
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId, OperationKind};
use lockwell_descriptor::ResolvedPackage;

use crate::context::{OpContext, is_injected_crash};
use crate::journal::JournalRecord;
use crate::session::{require_no_transaction, resolve_item};
use crate::tx::Tx;

pub(crate) fn record_for(item: &ResolvedPackage, kind: OperationKind) -> LwResult<JournalRecord> {
    let mut record = JournalRecord::new(OperationId::new_random(), kind, "validated", &item.launcher.parent)?;
    record.package_id = Some(item.descriptor.package_id);
    record.engine_vault_id = Some(item.descriptor.engine_vault_id);
    record.item_kind = Some(item.descriptor.kind);
    record.launcher_name = Some(item.launcher.file_name.clone());
    Ok(record)
}

/// Journal the operation, take the maintenance claim, re-check the launcher under the
/// claim and write the shared marker (phase `claimed`).
///
/// Any failure after the claim was taken undoes what this call did (marker, claim, journal
/// record) before returning the error. If that undo fails: `RECOVERY_REQUIRED`, and the
/// journal record stays for recovery.
pub(crate) fn begin(ctx: &OpContext, item: &ResolvedPackage, record: JournalRecord) -> LwResult<JournalRecord> {
    require_no_transaction(item)?;
    let mut tx = Tx::begin(ctx, record)?;
    let kind = tx.record().kind.as_str();
    let coordination_dir = &item.layout.coordination_dir;
    let claim = match coordination::acquire(
        coordination_dir,
        ClaimPurpose::Maintenance,
        ClaimIds { operation_id: Some(tx.record().operation_id), session_id: None },
        ctx.device_label.as_deref(),
    ) {
        Ok(claim) => claim,
        Err(error) => {
            if error.code == ErrorCode::ItemBusy {
                ctx.journal.complete(tx.record().operation_id)?;
            }
            return Err(error);
        }
    };
    let claimed = (|| {
        // The claim exists but its token isn't journaled yet.
        ctx.fault(&format!("{kind}:after-acquire"))?;
        tx.record_mut().claim_token = Some(claim.token().clone());
        tx.save()?;
        let checked = resolve_item(&item.launcher.path)?;
        if checked.descriptor != item.descriptor {
            return Err(LwError::new(
                ErrorCode::VaultIdMismatch,
                "launcher changed while acquiring the maintenance claim",
            ));
        }
        require_no_transaction(&checked)?;
        coordination::verify_held(&claim)?;
        tx.set_marker_dir(Some(coordination_dir));
        tx.phase("claimed")
    })();
    match claimed {
        Ok(()) => Ok(tx.into_record()),
        Err(error) if is_injected_crash(&error) => Err(error),
        Err(error) => Err(abandon_claim(ctx, tx, claim, error)),
    }
}

/// Undo a [`begin`] that failed after taking the claim: clear this operation's marker (only
/// if the marker was written by it), release the claim, remove the journal record.
fn abandon_claim(ctx: &OpContext, mut tx: Tx<'_>, claim: HeldClaim, error: LwError) -> LwError {
    let op = tx.record().operation_id;
    let undone = (|| {
        if let Some(dir) = tx.marker_dir() {
            coordination::clear_txn_marker(dir, op)?;
        }
        coordination::release(claim)?;
        ctx.journal.complete(op)
    })();
    match undone {
        Ok(()) => error,
        Err(undo) => {
            tx.note_error(&error);
            recovery(format!(
                "operation {op} stopped ({}: {}) and couldn't be undone ({}): {}",
                error.code, error.message, undo.code, undo.message
            ))
        }
    }
}

/// A workflow failed while its record is still at phase `claimed` (nothing changed yet):
/// record `aborted`, clear the marker and release the claim, then report `error`. If that
/// fails: `RECOVERY_REQUIRED`, the journal record stays for recovery.
pub(crate) fn abort_claimed(ctx: &OpContext, item: &ResolvedPackage, tx: &mut Tx<'_>, error: LwError) -> LwError {
    let aborted = tx.phase("aborted").and_then(|()| finish(ctx, item, tx.record()));
    match aborted {
        Ok(()) => error,
        Err(abort) if is_injected_crash(&abort) => abort,
        Err(abort) => {
            tx.note_error(&error);
            recovery(format!(
                "operation {} stopped ({}: {}) and couldn't be rolled back ({}): {}",
                tx.record().operation_id,
                error.code,
                error.message,
                abort.code,
                abort.message
            ))
        }
    }
}

pub(crate) fn resolve_record(record: &JournalRecord) -> LwResult<ResolvedPackage> {
    let launcher = record.launcher_name.as_deref().ok_or_else(|| recovery("journal has no launcher"))?;
    let item = resolve_item(&record.in_parent(launcher)?)?;
    if record.package_id != Some(item.descriptor.package_id)
        || record.engine_vault_id != Some(item.descriptor.engine_vault_id)
        || record.item_kind != Some(item.descriptor.kind)
    {
        return Err(recovery("launcher no longer resolves to the package in the journal"));
    }
    Ok(item)
}

/// True when `claim` is this operation's maintenance claim. The token proves it. A record
/// without a token stopped between taking the claim and journaling its token (the
/// workflow journals it before anything else): then the claim's operation ID, which only
/// this operation uses, is the proof.
fn owns(claim: &ClaimStatus, record: &JournalRecord) -> bool {
    matches!(claim, ClaimStatus::Held(info)
        if info.purpose == ClaimPurpose::Maintenance
        && info.operation_id == Some(record.operation_id)
        && record.claim_token.as_ref().is_none_or(|token| token.ct_eq(&info.token)))
}

pub(crate) fn check_claim(item: &ResolvedPackage, record: &JournalRecord) -> LwResult<bool> {
    let status = coordination::inspect(&item.layout.coordination_dir)?;
    let belongs = owns(&status, record);
    let marker = coordination::read_txn_marker(&item.layout.coordination_dir)?;
    if let Some(marker) = &marker {
        if marker.operation_id != record.operation_id
            || marker.kind != record.kind
            || marker.package_id != record.package_id
        {
            return Err(recovery("the package has a different pending operation"));
        }
    } else if !matches!(record.phase.as_str(), "validated" | "claimed" | "complete" | "aborted") {
        return Err(recovery("the shared maintenance marker is missing"));
    }
    if belongs || (marker.is_none() && matches!(record.phase.as_str(), "complete" | "aborted")) {
        return Ok(belongs);
    }
    // At `validated` nothing was changed yet. A free claim, or one of another operation
    // (ours was released or cleared and someone else took the package), isn't ours to touch.
    // Nor is a claim folder without a readable record: this operation may have stopped
    // while it was creating it, but nothing proves that. It's left for the guided stale
    // claim recovery, which refuses while this journal record exists, so the record must
    // be able to finish here.
    if marker.is_none()
        && record.phase == "validated"
        && (status.is_free()
            || matches!(status, ClaimStatus::Incomplete | ClaimStatus::Unreadable(_))
            || matches!(status, ClaimStatus::Held(ref info) if info.operation_id != Some(record.operation_id)))
    {
        return Ok(false);
    }
    Err(recovery("the maintenance claim cannot be matched to the journal"))
}

/// What recovery says about an operation that the guided recovery on another computer cleared.
pub(crate) const CLEARED_ELSEWHERE: &str = "This operation was cleared on another computer, so there's nothing left to \
                                            finish here. Lockwell changed nothing and only removed its own record";

/// True when the operation's marker and claim are gone from the item although the journal says
/// they're there: the guided recovery on another computer cleared them, because it has no
/// record of the operation ([`crate::stale_claim`]). The item may be in use there since. From
/// the phase `claimed` on both are always there until the operation finishes, and a stop in
/// between leaves at least the claim.
pub(crate) fn cleared_elsewhere(item: &ResolvedPackage, record: &JournalRecord) -> LwResult<bool> {
    if matches!(record.phase.as_str(), "validated" | "complete" | "aborted") {
        return Ok(false);
    }
    let dir = &item.layout.coordination_dir;
    Ok(coordination::read_txn_marker(dir)?.is_none() && !owns(&coordination::inspect(dir)?, record))
}

pub(crate) fn finish(ctx: &OpContext, item: &ResolvedPackage, record: &JournalRecord) -> LwResult<()> {
    if check_claim(item, record)? {
        let dir = &item.layout.coordination_dir;
        coordination::clear_txn_marker(dir, record.operation_id)?;
        let observed = coordination::inspect(dir)?;
        if !owns(&observed, record) {
            return Err(recovery("the maintenance claim changed before release"));
        }
        coordination::clear_stale(dir, &observed)?;
    }
    ctx.journal.complete(record.operation_id)
}

pub(crate) fn failure(tx: &mut Tx<'_>, error: LwError) -> LwError {
    tx.note_error(&error);
    if is_injected_crash(&error) {
        return error;
    }
    recovery(format!("operation {} stopped ({}): {}", tx.record().operation_id, error.code, error.message))
}

pub(crate) fn recovery(message: impl Into<String>) -> LwError {
    LwError::new(ErrorCode::RecoveryRequired, message)
}
