//! Remove protection: restore verified plaintext as an ordinary folder or file (plan
//! sections 6.5 and 10).
//!
//! A protected file is restored under its original name from the vault's metadata, or a
//! chosen one. Other files found next to it in its vault (an editor's `~$` lock file, a
//! backup, anything a program saved there) are never dropped: they're restored too, into a
//! new folder `<restored name>.lockwell-extra-files` next to the file, with the same
//! verify-then-publish rules. That folder must not exist yet, and nothing is ever replaced.
//! So package deletion stays possible: everything the vault held is in plaintext again.
mod file;

use std::path::{Path, PathBuf};

use lockwell_coordinator::{self as coordination, ClaimStatus, TxnMarker};
use lockwell_core::layout::{TXN_MARKER_FILE, extra_files_name, is_reserved_name, restoring_name, temp_name};
use lockwell_core::{
    CancelToken, EngineVaultId, ErrorCode, ItemKind, ItemState, LwError, LwResult, OperationId, OperationKind,
    PackageLayout, ProgressSink, Secret,
};
use lockwell_descriptor::{Descriptor, ResolvedPackage};
use lockwell_engine_api::{MASTERKEY_FILE, TreeEntry, TreeEntryKind, VAULT_CONFIG_FILE, VaultEngine, VaultHandle};
use lockwell_storage::{
    fsx, names::check_portable_name, remove::remove_app_owned_tree, scan::scan_tree, space::available_bytes,
};

use crate::context::OpContext;
use crate::journal::JournalRecord;
use crate::maintenance;
use crate::protect::{authenticate, read_vault, rename, snapshot, tree_digest};
use crate::recovery::{RecoveryDecision, RecoveryOutcome};
use crate::selection::{check_directory_chain, exists, holds_no_data, require_absent, write_error};
use crate::session::resolve_item;
use crate::tx::Tx;
use crate::verify::{compare, expected_from_entries, inventory_for_compare, require_no_hidden_items};

pub struct RemoveProtectionRequest {
    pub launcher: PathBuf,
    pub password: Secret,
    /// Name of the restored folder or file in the launcher's parent. Defaults to the
    /// launcher's display name for a folder and to the original name kept inside the vault
    /// for a file. Must be a portable name and must not exist (never overwritten).
    pub destination_name: Option<String>,
    /// After a verified restore, delete the launcher and the encrypted package as a
    /// separate journaled commit. False keeps both and reports the duplicate.
    pub delete_package: bool,
    /// The user confirmed that this creates plaintext. Required.
    pub acknowledged_plaintext: bool,
    /// Restore what can be read, and leave out files and folders that are damaged inside the
    /// package ([`RemoveProtectionOutcome::damaged`]). Keeps the package: refused together
    /// with `delete_package`. Without it 1 damaged file stops the restore.
    pub skip_damaged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageDisposition {
    Deleted,
    /// Ciphertext still exists alongside the restored plaintext.
    Retained {
        launcher: PathBuf,
        package_dir: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct RemoveProtectionOutcome {
    pub operation_id: OperationId,
    /// The restored folder or file.
    pub restored: PathBuf,
    pub package: PackageDisposition,
    /// A protected file whose vault held other files next to it: the new folder they were
    /// restored into (`<restored name>.lockwell-extra-files`). `None` otherwise.
    pub extra_files: Option<PathBuf>,
    /// What was left out because it's damaged (`skip_damaged`), as sorted paths inside the
    /// item. Decrypted names: for the user only, never for a log.
    pub damaged: Vec<String>,
}

/// Start of the name a package gets in the data folder while a remove protection deletes it:
/// `.deleting-<operationId>`.
pub(crate) const DELETING_PREFIX: &str = ".deleting-";

/// What a listing of the vault in `handle` found, with hashes: every entry that can be read,
/// and with `skip` the sorted paths of the ones that are damaged. Without `skip` the first
/// damaged one is the error, which names it ([`damaged_item`]).
pub(super) fn list_source(
    engine: &mut dyn VaultEngine,
    handle: &VaultHandle,
    skip: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<(Vec<TreeEntry>, Vec<String>)> {
    let (mut entries, mut damaged) = (Vec::new(), Vec::new());
    if skip {
        engine.list_readable(
            handle,
            &mut |entry| entries.push(entry),
            &mut |path| damaged.push(path),
            progress,
            cancel,
        )?;
        damaged.sort();
    } else {
        engine.list_tree(handle, true, &mut |entry| entries.push(entry), progress, cancel).map_err(damaged_item)?;
    }
    Ok((entries, damaged))
}

/// [`list_source`] through a fresh handle.
pub(super) fn list_source_again(
    engine: &mut dyn VaultEngine,
    dir: &Path,
    password: &Secret,
    id: EngineVaultId,
    skip: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<(Vec<TreeEntry>, Vec<String>)> {
    let handle = authenticate(engine, dir, password, id)?;
    let listed = list_source(engine, &handle, skip, progress, cancel);
    let closed = engine.close(handle);
    let listed = listed?;
    closed?;
    Ok(listed)
}

/// Say what an integrity error about 1 entry of the vault means for the restore.
pub(super) fn damaged_item(mut error: LwError) -> LwError {
    if error.code == ErrorCode::VerificationFailed && error.entry().is_some() {
        error.message = format!("{}, so {}", error.message, lockwell_core::error::DAMAGED_ITEM);
    }
    error
}

/// `VERIFICATION_FAILED` unless the same entries were damaged each time the vault was read.
pub(super) fn same_damage(before: &[String], now: &[String]) -> LwResult<()> {
    if before == now {
        Ok(())
    } else {
        Err(LwError::new(
            ErrorCode::VerificationFailed,
            "what's damaged in the encrypted copy changed while it was read",
        ))
    }
}

/// Remove protection: load, maintenance claim, marker, journal, authenticate and compare
/// the vault ID, check free space, export to `<name>.lockwell-restoring-<op>` in the
/// parent, verify (fresh vault listing with hashes against a scan plus hashes of the
/// restored tree), publish with a no-replace rename to the destination name, then if asked
/// delete the package (rename the package dir to a tombstone in the data root, remove the
/// launcher, remove the tombstone), clear the marker, release the claim.
pub fn remove_protection(
    ctx: &OpContext,
    request: RemoveProtectionRequest,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RemoveProtectionOutcome> {
    check_request(&request)?;
    cancel.check()?;
    let _local_lock = ctx.journal.lock_conversion()?;
    let item = resolve_item(&request.launcher)?;
    if item.descriptor.kind == ItemKind::File {
        return file::remove_file_protection(ctx, &request, &item, progress, cancel);
    }
    let target = request.destination_name.as_deref().unwrap_or(&item.launcher.display_name);
    validate_name(target)?;
    if request.delete_package {
        require_single_launcher(&item)?;
    }
    let mut record = maintenance::record_for(&item, OperationKind::RemoveProtection)?;
    record.source_name = Some(target.into());
    record.staging_name = Some(restoring_name(target, record.operation_id));
    record.delete_package = Some(request.delete_package);
    record.skip_damaged = request.skip_damaged.then_some(true);
    let paths = RestorePaths::new(&record)?;
    require_absent(&paths.destination)?;
    require_absent(&paths.stage)?;
    require_absent(&paths.tombstone)?;
    let record = maintenance::begin(ctx, &item, record)?;
    let op = record.operation_id;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    let skip = request.skip_damaged;
    let mut left_out = Vec::new();
    let result = (|| {
        let mut engine = ctx.engines.spawn()?;
        let id = item.descriptor.engine_vault_id;
        let dir = &item.layout.vault_dir;
        let handle = authenticate(engine.as_mut(), dir, &request.password, id)?;
        let (source, damaged) = list_source(engine.as_mut(), &handle, skip, progress, cancel)?;
        if request.delete_package {
            require_whole_package(engine.as_mut(), &handle, cancel)?;
        }
        // The volume's own allocation unit, with folders counted (a little more than plaintext
        // folders take, which errs on the safe side).
        let files = source.iter().filter(|entry| entry.kind == TreeEntryKind::File);
        let required = lockwell_storage::space::required_bytes_for_tree(
            &item.launcher.parent,
            files.clone().map(|entry| entry.size).sum(),
            files.count() as u64,
            source.iter().filter(|entry| entry.kind == TreeEntryKind::Dir).count() as u64,
        );
        let available = available_bytes(&item.launcher.parent)
            .map_err(|error| fsx::map_io_error(ErrorCode::UnsupportedFs, "checking restore space", &error))?;
        if available < required {
            return Err(LwError::new(
                ErrorCode::InsufficientSpace,
                lockwell_storage::space::shortfall_message("removing protection", required, available),
            ));
        }
        let expected = expected_from_entries(&source)?;
        tx.phase("staging")?;
        fsx::create_dir_exclusive(&paths.stage)
            .map_err(|error| write_error(ErrorCode::Internal, "creating restore staging", &error))?;
        // The staging folder exists but doesn't have its marker yet.
        ctx.fault("removeProtection:after-create-stage")?;
        coordination::write_txn_marker(
            &paths.stage,
            &TxnMarker::new(op, tx.record().kind, "staging", tx.record().package_id)?,
        )?;
        let mut exported = Vec::new();
        let mut on_entry = |entry| exported.push(entry);
        if skip {
            let mut not_exported = Vec::new();
            let mut on_damaged = |path| not_exported.push(path);
            engine.export_readable(&handle, &paths.stage_content, &mut on_entry, &mut on_damaged, progress, cancel)?;
            not_exported.sort();
            same_damage(&damaged, &not_exported)?;
        } else {
            engine.export_tree(&handle, &paths.stage_content, &mut on_entry, progress, cancel).map_err(damaged_item)?;
        }
        engine.close(handle)?;
        compare(&expected, &expected_from_entries(&exported)?)?;
        let (fresh, still) = list_source_again(engine.as_mut(), dir, &request.password, id, skip, progress, cancel)?;
        engine.shutdown()?;
        same_damage(&damaged, &still)?;
        compare(&expected, &expected_from_entries(&fresh)?)?;
        let staged = scan_tree(&paths.stage_content, &ctx.scan_policy, cancel)?.into_inventory()?;
        compare(&expected, &snapshot(&staged, progress, cancel)?)?;
        cancel.check()?;
        tx.record_mut().verified_tree_digest = Some(tree_digest(&expected));
        tx.phase("publishing")?;
        rename(&paths.stage_content, &paths.destination)?;
        tx.phase("published")?;
        left_out = damaged;
        let commit = CancelToken::new();
        verify_restored(ctx, &paths, tx.record(), progress, &commit)?;
        clean_stage(&paths, tx.record())?;
        if request.delete_package {
            return delete_package(ctx, &paths, &item, &mut tx, &request.password, progress);
        }
        tx.phase("complete")?;
        maintenance::finish(ctx, &item, tx.record())?;
        Ok(PackageDisposition::Retained {
            launcher: item.launcher.path.clone(),
            package_dir: item.layout.package_dir.clone(),
        })
    })();
    let package = match result {
        Ok(package) => package,
        Err(error) if tx.record().phase == "claimed" && !crate::context::is_injected_crash(&error) => {
            return Err(maintenance::abort_claimed(ctx, &item, &mut tx, error));
        }
        Err(error) if !crate::context::is_injected_crash(&error) && unpublished(&paths, tx.record()) => {
            return Err(abort_staged(ctx, &item, &mut tx, &paths, error));
        }
        Err(error) => return Err(maintenance::failure(&mut tx, error)),
    };
    Ok(RemoveProtectionOutcome {
        operation_id: op,
        restored: paths.destination,
        package,
        extra_files: None,
        damaged: left_out,
    })
}

/// True when this restore stopped with its plaintext still in the restoring folder: at
/// `staging`, or at `publishing` with the restored content still in that folder (the publish
/// rename didn't happen). A path that can't be checked counts as published.
fn unpublished(paths: &RestorePaths, record: &JournalRecord) -> bool {
    match record.phase.as_str() {
        "staging" => true,
        "publishing" => exists(&paths.stage_content).unwrap_or(false),
        _ => false,
    }
}

/// Roll back a restore that failed or was cancelled before its plaintext was published, in
/// the same run: remove the decrypted copy in the restoring folder (only one this restore's
/// marker proves is its own, the plaintext first and the marker last), record `aborted`,
/// clear the marker and release the claim, then report `error`. The package was read whole
/// at the start of this run, so it stays the good copy, and the item opens again on every
/// device. If the rollback fails: `RECOVERY_REQUIRED`, and the journal record stays for
/// recovery.
fn abort_staged(
    ctx: &OpContext,
    item: &ResolvedPackage,
    tx: &mut Tx<'_>,
    paths: &RestorePaths,
    error: LwError,
) -> LwError {
    let undone = clean_stage(paths, tx.record()).and_then(|()| {
        tx.phase("aborted")?;
        maintenance::finish(ctx, item, tx.record())
    });
    match undone {
        Ok(()) => error,
        Err(undo) if crate::context::is_injected_crash(&undo) => undo,
        Err(undo) => {
            tx.note_error(&error);
            maintenance::recovery(format!(
                "operation {} stopped ({}: {}) and its decrypted copy couldn't be removed ({}): {}",
                tx.record().operation_id,
                error.code,
                error.message,
                undo.code,
                undo.message
            ))
        }
    }
}

/// The checks that need no storage and no engine: the plaintext acknowledgement and, when
/// one is given, the destination name. `INVALID_SELECTION`. [`remove_protection`] runs
/// them first. Callers can run them before anything else, for example before locking an
/// unlocked item.
pub fn check_request(request: &RemoveProtectionRequest) -> LwResult<()> {
    if !request.acknowledged_plaintext {
        return Err(LwError::new(ErrorCode::InvalidSelection, "confirm that restoring the folder creates plaintext"));
    }
    if request.skip_damaged && request.delete_package {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "leaving out what's damaged keeps the encrypted copy, so it can't be deleted at the same time",
        ));
    }
    if let Some(name) = &request.destination_name {
        validate_name(name)?;
    }
    Ok(())
}

/// Reconcile an interrupted remove-protection. Before publish: remove the restoring
/// sibling (app-owned plaintext copy, the package is intact). After publish: the restored
/// folder stays, package deletion resumes only with confirmation. A restored folder that
/// was moved away after publish, before the package was touched, lets recovery finish
/// while keeping the package. A package moved aside for deletion (`.deleting-<op>`) is put
/// back unless the deletion goes on now (`--finish`) with a restored item that still matches:
/// always while nothing was deleted yet, and after the deletion started when it's still
/// whole (read with the password). A restored item that changed in any way the scan sees
/// (content, a link, an extended attribute) never stops a recovery that keeps the package.
///
/// Once the deletion started and took part of the quarantined package, it can't be put back.
/// With a restored item that still matches, `--finish` deletes the rest. With one that changed
/// or is gone, nothing more is deleted: recovery finishes the record and leaves what's left
/// of the package as it is ([`finish_around_partial_package`]). Once neither the package nor
/// its quarantined copy is left, nothing remains to delete or check: recovery finishes (no
/// `--finish` needed) and says whether the restored item is still as it was. After a
/// deletion the empty data root is removed.
pub(crate) fn recover(
    ctx: &OpContext,
    record: JournalRecord,
    password: Option<&Secret>,
    decision: RecoveryDecision,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    let _local_lock = ctx.journal.lock_conversion()?;
    let record = ctx.journal.load(record.operation_id)?;
    if record.item_kind == Some(ItemKind::File) && record.source_name.is_none() {
        return file::recover_unnamed(ctx, record, decision);
    }
    let paths = RestorePaths::new(&record)?;
    check_directory_chain(&record.parent)?;
    cancel.check()?;
    let op = record.operation_id;
    let restored = exists(&paths.destination)?;
    let mut changed_since = false;
    let mut moved_away = false;
    let mut tombstone = exists(&paths.tombstone)?;
    if tombstone
        && record.delete_package == Some(true)
        && matches!(record.phase.as_str(), "quarantining" | "deleting")
        && !exists(&paths.layout.package_dir)?
    {
        // The package was moved aside for deletion. Unless the deletion is to go on now
        // (`--finish`) and the restored item still matches what it relies on, the package is
        // put back, so the item opens again and the user's changes to the restored item
        // never strand it: always while nothing was deleted yet (`quarantining`), and once
        // the deletion had started only when the quarantined package proves whole. One the
        // deletion already took part of can't come back: then the rest goes only with
        // `--finish` and a restored item that matches, and otherwise nothing more goes.
        let verifies = restored && restored_still_verifies(ctx, &paths, &record, progress, cancel)?;
        if !(decision == RecoveryDecision::RollForward && verifies) {
            match put_back_quarantined(ctx, &paths, &record, password, progress, cancel)? {
                PutBack::Done => tombstone = false,
                // The rest can go once it's confirmed, and the restored item still matches.
                PutBack::Partial(what) if verifies => {
                    return Err(maintenance::recovery(format!(
                        "the package deletion had started and already removed part of the encrypted package ({what}), \
                         so it can't be put back. The {} still matches the copy the deletion relied on. To finish \
                         deleting the rest, run lockwell recover {op} --finish --with-password",
                        restored_noun(paths.kind),
                    )));
                }
                PutBack::Partial(what) => {
                    return finish_around_partial_package(ctx, &paths, record, restored, decision, what);
                }
            }
        }
    }
    let package_present = exists(&paths.layout.package_dir)?;
    // The package deletion had started, and neither the package nor its quarantined copy is
    // left: it finished, or someone removed them. Nothing is left to delete or to check the
    // restored item for, so whatever happened to that item since doesn't stop recovery.
    let deleted_already =
        !tombstone && matches!(record.phase.as_str(), "quarantining" | "deleting" | "deleted") && !package_present;
    let disposition = if deleted_already {
        if decision == RecoveryDecision::RollBack {
            return Err(maintenance::recovery(
                "the encrypted package was already deleted, so nothing can be rolled back",
            ));
        }
        if record.delete_package != Some(true) {
            return Err(maintenance::recovery(
                "the encrypted package is gone, but this restore wasn't asked to delete it",
            ));
        }
        // A disconnected mount can leave a local directory at `record.parent`. Until the
        // journal completes, deletion leaves the data root behind on the original storage.
        if !exists(&paths.layout.data_root)? {
            return Err(LwError::new(
                ErrorCode::NetworkUnavailable,
                "the restore's data folder is missing. Reconnect the storage before resuming recovery",
            ));
        }
        check_directory_chain(&paths.layout.data_root)?;
        remove_launcher_of_deleted_package(&paths, &record)?;
        if restored {
            // Only for the message: nothing depends on it any more.
            changed_since = !restored_still_verifies(ctx, &paths, &record, progress, cancel)?;
        } else {
            moved_away = true;
        }
        ctx.journal.complete(op)?;
        tidy_data_root(&paths.layout);
        PackageDisposition::Deleted
    } else if tombstone {
        if !restored || decision != RecoveryDecision::RollForward {
            return Err(maintenance::recovery(
                "the encrypted package is waiting to be deleted. Check the restored folder, then run recover with --finish",
            ));
        }
        verify_restored(ctx, &paths, &record, progress, cancel)?;
        let mut tx = Tx::resume(ctx, record, None);
        if exists(&paths.tombstone)? {
            let password = password
                .ok_or_else(|| maintenance::recovery("enter the vault password to verify the quarantined package"))?;
            finish_quarantine(ctx, &paths, &mut tx, password, progress)?;
        } else {
            require_absent(&paths.launcher)?;
            require_absent(&paths.layout.package_dir)?;
            ctx.journal.complete(op)?;
            tidy_data_root(&paths.layout);
        }
        PackageDisposition::Deleted
    } else {
        let item = maintenance::resolve_record(&record)?;
        if maintenance::cleared_elsewhere(&item, &record)? {
            ctx.journal.complete(op)?;
            let mut message = maintenance::CLEARED_ELSEWHERE.to_string();
            for left in [&paths.destination, &paths.stage] {
                if exists(left)? {
                    message.push_str(&format!(". What was restored is at {}, unencrypted", left.display()));
                }
            }
            return Ok(RecoveryOutcome { operation_id: op, state: ItemState::Locked, message });
        }
        let held = maintenance::check_claim(&item, &record)?;
        let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
        // The destination is this restore's only if the publish rename happened: the phase
        // is past `publishing`, or it's `publishing` and the content left the staging folder.
        // A folder that appeared there while the staging folder still holds the content
        // belongs to someone else and is left alone. At `deleting` or `deleted` the package
        // is only here when it was put back above.
        let after_publish =
            matches!(tx.record().phase.as_str(), "published" | "quarantining" | "deleting" | "deleted" | "complete");
        let published = restored
            && match tx.record().phase.as_str() {
                "publishing" => !exists(&paths.stage_content)?,
                _ => after_publish,
            };
        if published {
            if decision == RecoveryDecision::RollBack {
                return Err(maintenance::recovery("the restored folder was already published"));
            }
            file::finish_extra_files(&paths, tx.record())?;
            clean_stage(&paths, tx.record())?;
            if decision == RecoveryDecision::RollForward && tx.record().delete_package == Some(true) && held {
                // Deleting the encrypted copy needs a restored folder that still matches it.
                verify_restored(ctx, &paths, tx.record(), progress, cancel)?;
                let password = password
                    .ok_or_else(|| maintenance::recovery("enter the vault password to confirm package deletion"))?;
                delete_package(ctx, &paths, &item, &mut tx, password, progress)?
            } else {
                // The package stays, so nothing depends on the restored folder any more, and
                // the user may already be working in it (a sync client may have added a link
                // or an extended attribute). Report a change instead of refusing to finish.
                changed_since = !restored_still_verifies(ctx, &paths, tx.record(), progress, cancel)?;
                if held {
                    tx.phase("complete")?;
                }
                maintenance::finish(ctx, &item, tx.record())?;
                PackageDisposition::Retained { launcher: item.launcher.path, package_dir: paths.layout.package_dir }
            }
        } else if !restored && after_publish {
            // The journal says the plaintext was published, and the folder was moved or
            // deleted since. Without a tombstone the package was never touched, and the
            // launcher still resolves to it (checked above). Finishing keeps it and changes
            // nothing else. It's never deleted here: nothing is left to check it against.
            if decision == RecoveryDecision::RollBack {
                return Err(maintenance::recovery("the restored folder was already published"));
            }
            clean_stage(&paths, tx.record())?;
            if held {
                tx.phase("complete")?;
            }
            maintenance::finish(ctx, &item, tx.record())?;
            moved_away = true;
            PackageDisposition::Retained { launcher: item.launcher.path, package_dir: paths.layout.package_dir }
        } else {
            if after_publish || decision == RecoveryDecision::RollForward {
                return Err(maintenance::recovery(
                    "the restore paths and journal do not support an automatic rollback",
                ));
            }
            if exists(&paths.stage)? {
                if !held {
                    return Err(maintenance::recovery("cannot verify ownership of restore staging"));
                }
                let password = password.ok_or_else(|| {
                    maintenance::recovery("enter the vault password to verify the encrypted original")
                })?;
                // A restore that left out what's damaged has a package that never reads whole.
                let skip = tx.record().skip_damaged == Some(true);
                let mut engine = ctx.engines.spawn()?;
                list_source_again(
                    engine.as_mut(),
                    &item.layout.vault_dir,
                    password,
                    item.descriptor.engine_vault_id,
                    skip,
                    progress,
                    cancel,
                )?;
                engine.shutdown()?;
                clean_stage(&paths, tx.record())?;
            }
            if held {
                tx.phase("aborted")?;
            }
            maintenance::finish(ctx, &item, tx.record())?;
            return Ok(RecoveryOutcome {
                operation_id: op,
                state: ItemState::Locked,
                message: "Restore rolled back. The encrypted package remains available.".into(),
            });
        }
    };
    let restored_noun = restored_noun(paths.kind);
    let mut message = match disposition {
        PackageDisposition::Deleted if moved_away => format!(
            "The encrypted package was removed. The {restored_noun} is no longer at {} (it was moved or deleted \
             after the restore)",
            paths.destination.display()
        ),
        PackageDisposition::Deleted if changed_since => format!(
            "The encrypted package was removed. The {restored_noun} at {} changed after the restore",
            paths.destination.display()
        ),
        PackageDisposition::Deleted => {
            format!("Plaintext restored at {} and encrypted package removed", paths.destination.display())
        }
        PackageDisposition::Retained { launcher, .. } if moved_away => format!(
            "Plaintext was restored at {}, but the restored folder is no longer at that place (it was moved or \
             deleted after the restore). The encrypted package was kept at {}",
            paths.destination.display(),
            launcher.display()
        ),
        PackageDisposition::Retained { launcher, .. } => format!(
            "Plaintext restored at {}{}. Encrypted package remains at {}",
            paths.destination.display(),
            if changed_since {
                ", and it changed after the restore"
            } else {
                ""
            },
            launcher.display()
        ),
    };
    // A file restore with other files next to the file: say where they are now, as the
    // restore itself does.
    if let Some(extras) = paths.extras.as_ref().filter(|path| path.is_dir()) {
        message.push_str(&format!(". Extra files from the unlocked folder are at {}", extras.display()));
    }
    Ok(RecoveryOutcome { operation_id: op, state: ItemState::Unprotected, message })
}

/// Where a remove protection stopped, for the pending list: which item, in words a user
/// knows. The phase is reported on its own.
pub(crate) fn describe(record: &JournalRecord) -> (String, bool) {
    (
        crate::recovery::interrupted(record),
        matches!(record.phase.as_str(), "staging" | "publishing" | "quarantining" | "deleting"),
    )
}

/// What a restore made of the item, for messages.
fn restored_noun(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Directory => "restored folder",
        ItemKind::File => "restored file",
    }
}

struct RestorePaths {
    kind: ItemKind,
    /// The restored folder or file.
    destination: PathBuf,
    /// `<target>.lockwell-restoring-<op>`: holds this restore's marker and its plaintext
    /// copy until the copy is verified and published.
    stage: PathBuf,
    /// The restored folder (or file) inside `stage`, before it's published.
    stage_content: PathBuf,
    launcher: PathBuf,
    layout: PackageLayout,
    tombstone: PathBuf,
    /// A file restore with other files next to the file: the new folder they're published
    /// as (`<target>.lockwell-extra-files`).
    extras: Option<PathBuf>,
    /// Those files inside `stage`, before they're published.
    stage_extras: PathBuf,
}

impl RestorePaths {
    fn new(record: &JournalRecord) -> LwResult<Self> {
        let missing = || maintenance::recovery("restore journal has missing paths or package ID");
        let kind = record.item_kind.ok_or_else(missing)?;
        let target = record.source_name.as_deref().ok_or_else(missing)?;
        validate_name(target)?;
        let stage = restoring_name(target, record.operation_id);
        if record.staging_name.as_deref() != Some(&stage) {
            return Err(missing());
        }
        let extras = match (kind, record.extra_files_name.as_deref()) {
            (_, None) => None,
            (ItemKind::File, Some(name)) if name == extra_files_name(target) => Some(record.in_parent(name)?),
            _ => return Err(missing()),
        };
        let launcher = record.in_parent(record.launcher_name.as_deref().ok_or_else(missing)?)?;
        if lockwell_descriptor::classify(&launcher)?.kind != kind {
            return Err(missing());
        }
        let stage = record.in_parent(&stage)?;
        let layout = PackageLayout::new(&record.parent, record.package_id.ok_or_else(missing)?);
        let tombstone = layout.data_root.join(format!("{DELETING_PREFIX}{}", record.operation_id));
        Ok(Self {
            kind,
            destination: record.in_parent(target)?,
            stage_content: stage.join("content"),
            stage_extras: stage.join("extra"),
            stage,
            launcher,
            layout,
            tombstone,
            extras,
        })
    }
}

fn validate_name(name: &str) -> LwResult<()> {
    if check_portable_name(name).is_err()
        || is_reserved_name(name)
        || Path::new(name).extension().and_then(|e| e.to_str()).and_then(ItemKind::from_extension).is_some()
    {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "choose a portable name for the restore that isn't a launcher or a name Lockwell reserves",
        ));
    }
    Ok(())
}

fn clean_stage(paths: &RestorePaths, record: &JournalRecord) -> LwResult<()> {
    if !exists(&paths.stage)? {
        return Ok(());
    }
    check_directory_chain(&paths.stage)?;
    if coordination::read_txn_marker(&paths.stage)?.is_some() {
        check_marker(&paths.stage, record)?;
        // The plaintext first and the marker last, so an interrupted removal leaves a
        // staging folder that still has its marker or holds no data.
        if exists(&paths.stage_extras)? {
            remove_app_owned_tree(&paths.stage_extras)?;
        }
        if exists(&paths.stage_content)? {
            match fsx::lstat(&paths.stage_content) {
                // A restored file's copy.
                Ok(info) if info.entry_type == fsx::EntryType::File => fsx::remove_file_nofollow(&paths.stage_content)
                    .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "removing restore staging", &error))?,
                _ => {
                    remove_app_owned_tree(&paths.stage_content)?;
                }
            }
        }
    } else {
        // Created, then stopped before the marker was written (or an earlier removal got
        // as far as the marker). Removed only when it holds no data.
        let temp = paths.stage.join(temp_name(TXN_MARKER_FILE, record.operation_id));
        if !holds_no_data(&paths.stage, &[temp])? {
            return Err(maintenance::recovery(
                "the restore staging folder holds data but not this restoration's marker",
            ));
        }
    }
    remove_app_owned_tree(&paths.stage)?;
    Ok(())
}

fn check_marker(dir: &Path, record: &JournalRecord) -> LwResult<()> {
    let marker = coordination::read_txn_marker(dir)?;
    if !marker.is_some_and(|m| {
        m.operation_id == record.operation_id && m.package_id == record.package_id && m.kind == record.kind
    }) {
        return Err(maintenance::recovery("the directory cannot be matched to this restoration"));
    }
    Ok(())
}

fn verify_restored(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: &JournalRecord,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<()> {
    let digest = match paths.kind {
        ItemKind::Directory => {
            check_directory_chain(&paths.destination)?;
            let inventory = inventory_for_compare(scan_tree(&paths.destination, &ctx.scan_policy, cancel)?)?;
            tree_digest(&snapshot(&inventory, progress, cancel)?)
        }
        ItemKind::File => {
            tree_digest(&file::restored_map(ctx, &paths.destination, paths.extras.as_deref(), progress, cancel)?)
        }
    };
    if record.verified_tree_digest.as_deref() != Some(&digest) {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            "the restored item differs from the verified encrypted copy",
        ));
    }
    Ok(())
}

/// [`verify_restored`] for a decision that deletes nothing: true when the restored item still
/// matches the verified copy. Any refusal from the scan (a link or an extended attribute a
/// sync client added, an entry that can't be read) counts as a change. Only an error that
/// says the storage can't be reached right now is returned.
fn restored_still_verifies(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: &JournalRecord,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<bool> {
    match verify_restored(ctx, paths, record, progress, cancel) {
        Ok(()) => Ok(true),
        Err(error) if matches!(error.code, ErrorCode::NetworkUnavailable | ErrorCode::Cancelled) => Err(error),
        Err(_) => Ok(false),
    }
}

/// Check that the quarantined package `.deleting-<op>` is this restore's: its marker and its
/// maintenance claim carry this operation, and the claim this restore's token.
fn check_quarantined(paths: &RestorePaths, record: &JournalRecord) -> LwResult<()> {
    check_directory_chain(&paths.tombstone)?;
    let coord = paths.tombstone.join(lockwell_core::layout::COORDINATION_DIR);
    check_directory_chain(&coord)?;
    check_marker(&coord, record)?;
    match coordination::inspect(&coord)? {
        ClaimStatus::Held(info) if owns_quarantine(&info, record) => Ok(()),
        _ => Err(maintenance::recovery("the quarantined package's claim does not match")),
    }
}

fn owns_quarantine(info: &coordination::ClaimInfo, record: &JournalRecord) -> bool {
    info.operation_id == Some(record.operation_id)
        && info.purpose == coordination::ClaimPurpose::Maintenance
        && record.claim_token.as_ref().is_some_and(|token| token.ct_eq(&info.token))
}

/// At `deleting`: what the interrupted deletion already took from the quarantined package,
/// as far as that shows without its password. The deletion removes the package's
/// coordination folder (its marker, then its claim) first, then the vault's key and
/// configuration files, then the encrypted files. `None` when all of those are still there.
/// A marker or claim of another operation isn't this restore's: `RECOVERY_REQUIRED`.
fn taken_from_quarantine(paths: &RestorePaths, record: &JournalRecord) -> LwResult<Option<&'static str>> {
    check_directory_chain(&paths.tombstone)?;
    let coord = paths.tombstone.join(lockwell_core::layout::COORDINATION_DIR);
    if !exists(&coord)? {
        return Ok(Some("its coordination folder"));
    }
    check_directory_chain(&coord)?;
    if coordination::read_txn_marker(&coord)?.is_none() {
        return Ok(Some("its operation marker"));
    }
    check_marker(&coord, record)?;
    match coordination::inspect(&coord)? {
        ClaimStatus::Free | ClaimStatus::Incomplete => return Ok(Some("its claim")),
        ClaimStatus::Held(info) if owns_quarantine(&info, record) => {}
        _ => return Err(maintenance::recovery("the quarantined package's claim does not match")),
    }
    let vault = paths.tombstone.join(lockwell_core::layout::VAULT_DIR);
    for (file, what) in [(MASTERKEY_FILE, "its key file"), (VAULT_CONFIG_FILE, "its vault configuration")] {
        if !exists(&vault.join(file))? {
            return Ok(Some(what));
        }
    }
    Ok(None)
}

/// Read the whole vault of the quarantined package with `password`: the digest of what it
/// holds, to compare with the verified one.
fn quarantined_digest(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: &JournalRecord,
    password: &Secret,
    progress: &mut dyn ProgressSink,
) -> LwResult<String> {
    let id = record.engine_vault_id.ok_or_else(|| maintenance::recovery("missing vault ID"))?;
    let vault = paths.tombstone.join(lockwell_core::layout::VAULT_DIR);
    let cancel = CancelToken::new();
    let mut engine = ctx.engines.spawn()?;
    let digest = match paths.kind {
        ItemKind::Directory => {
            tree_digest(&expected_from_entries(&read_vault(engine.as_mut(), &vault, password, id, progress, &cancel)?)?)
        }
        ItemKind::File => {
            let (item, tree) = file::read_file_vault(engine.as_mut(), &vault, password, id, true, progress, &cancel)?;
            tree_digest(&file::FilePlan::new(&item, &tree)?.expected)
        }
    };
    engine.shutdown()?;
    Ok(digest)
}

/// [`quarantined_digest`] compared with the verified digest. `Ok(false)` when the vault isn't
/// whole any more: files are missing, can't be read or differ, as after a deletion that
/// stopped part-way. A wrong password, storage that can't be reached and anything else that
/// says nothing about the vault are errors.
fn read_quarantined(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: &JournalRecord,
    password: &Secret,
    progress: &mut dyn ProgressSink,
) -> LwResult<bool> {
    match quarantined_digest(ctx, paths, record, password, progress) {
        Ok(digest) => Ok(record.verified_tree_digest.as_deref() == Some(digest.as_str())),
        Err(error) if matches!(error.code, ErrorCode::PayloadMissing | ErrorCode::VerificationFailed) => Ok(false),
        Err(error) => Err(error),
    }
}

/// How putting a quarantined package back went.
enum PutBack {
    /// It's back at its own name, and the item opens again.
    Done,
    /// The deletion already took part of it (what's named), so it can't come back. Nothing
    /// was changed.
    Partial(&'static str),
}

/// Undo moving the package aside for deletion: rename `.deleting-<op>` back to the package
/// folder, without replacing anything, once it's proven to be this restore's
/// ([`check_quarantined`]). At `quarantining` nothing was deleted yet, so its marker and claim
/// are enough. At `deleting` part of it may already be gone. What the deletion took first
/// shows without the password ([`taken_from_quarantine`]). Otherwise it's only put back when
/// its whole vault reads with `password` and matches the verified digest, and the launcher the
/// deletion may have removed is published again. Otherwise nothing changes.
fn put_back_quarantined(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: &JournalRecord,
    password: Option<&Secret>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<PutBack> {
    require_absent(&paths.layout.package_dir)?;
    let deleting = record.phase == "deleting";
    if deleting {
        if let Some(what) = taken_from_quarantine(paths, record)? {
            return Ok(PutBack::Partial(what));
        }
        let password = password.ok_or_else(|| {
            maintenance::recovery(
                "the package deletion had started, so enter the vault password: Lockwell reads the encrypted package \
                 moved aside for deletion to check that it's still whole before it puts it back. Nothing was changed",
            )
        })?;
        check_quarantined(paths, record)?;
        let whole = read_quarantined(ctx, paths, record, password, progress).map_err(|mut error| {
            if error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid {
                error.message = format!(
                    "the password doesn't open the encrypted package moved aside for deletion ({}). Nothing was \
                     changed. Run recover again with the item's password",
                    error.message
                );
            }
            error
        })?;
        if !whole {
            return Ok(PutBack::Partial("part of its vault"));
        }
    } else {
        check_quarantined(paths, record)?;
    }
    cancel.check()?;
    // The launcher first: a stop in between leaves the package still aside, and recovery puts
    // it back again.
    if deleting && !exists(&paths.launcher)? {
        let (Some(package), Some(id)) = (record.package_id, record.engine_vault_id) else {
            return Err(maintenance::recovery("restore journal has no package ID"));
        };
        let stem = lockwell_descriptor::classify(&paths.launcher)?.display_name;
        let descriptor = Descriptor::new(paths.kind, package, id);
        lockwell_descriptor::publish(&record.parent, &stem, &descriptor, record.operation_id)?;
    }
    rename(&paths.tombstone, &paths.layout.package_dir)?;
    tracing::warn!(
        package = %lockwell_core::layout::path_tag(&paths.layout.package_dir),
        "a package moved aside for deletion was put back by recovery"
    );
    Ok(PutBack::Done)
}

/// A package deletion that had started, took part of the package moved aside for it (`what`
/// is gone from it), and a restored item that changed since, or is gone. Neither direction can
/// finish: the package can't be put back, and the rest of it is never deleted on the strength
/// of a restored item that no longer matches. So recovery finishes the operation's record and
/// leaves what's left of the package as it is, for the user to check. Only a launcher that
/// still names the package goes, as the deletion removes it before anything of the package.
/// The restored item was verified against the whole package when the deletion began.
fn finish_around_partial_package(
    ctx: &OpContext,
    paths: &RestorePaths,
    record: JournalRecord,
    restored: bool,
    decision: RecoveryDecision,
    what: &str,
) -> LwResult<RecoveryOutcome> {
    if decision == RecoveryDecision::RollBack {
        return Err(maintenance::recovery(format!(
            "the package deletion had started and already removed part of the encrypted package ({what}), so the \
             restore can't be rolled back"
        )));
    }
    let op = record.operation_id;
    // The package it names is gone from its place for good, as the deletion would have left
    // it. Nothing else is touched.
    remove_launcher_of_deleted_package(paths, &record)?;
    ctx.journal.complete(op)?;
    tracing::warn!(
        package = %lockwell_core::layout::path_tag(&paths.tombstone),
        "a package deletion that had started was finished by recovery, and what's left of the package was left in place"
    );
    let noun = restored_noun(paths.kind);
    let destination = paths.destination.display();
    let now = if restored {
        format!("The {noun} at {destination} changed since")
    } else {
        format!("The {noun} is no longer at {destination} (it was moved or deleted after the restore)")
    };
    Ok(RecoveryOutcome {
        operation_id: op,
        state: ItemState::Unprotected,
        message: format!(
            "The {noun} was checked against the encrypted package when its deletion began. {now}. The deletion had \
             already removed part of the encrypted package ({what}), so Lockwell couldn't put it back, and it deleted \
             nothing more. What's left of the package is at {}, as the deletion left it, and may not open any more. \
             Check the {noun}. Once you're sure it holds everything, you can delete that folder yourself",
            paths.tombstone.display()
        ),
    })
}

/// Refuse to delete a package whose storage holds items no listing shows. Restoring with the
/// package kept still gets every readable file back and loses nothing, so the message says so.
fn require_whole_package(engine: &mut dyn VaultEngine, handle: &VaultHandle, cancel: &CancelToken) -> LwResult<()> {
    require_no_hidden_items(engine, handle, cancel).map_err(|mut error| {
        if error.code == ErrorCode::VerificationFailed {
            error.message.push_str(". Remove protection again and keep the package to get the readable files back");
        }
        error
    })
}

/// Open the vault in `dir` and [`require_whole_package`]. Run right before the package is
/// moved aside for deletion, so the check covers the vault as it is then.
fn audit_package(ctx: &OpContext, dir: &Path, password: &Secret, id: EngineVaultId) -> LwResult<()> {
    let mut engine = ctx.engines.spawn()?;
    let handle = authenticate(engine.as_mut(), dir, password, id)?;
    let audited = require_whole_package(engine.as_mut(), &handle, &CancelToken::new());
    let closed = engine.close(handle);
    audited?;
    closed?;
    engine.shutdown()
}

/// The restored files were flushed one by one as they were written. Their folders' names
/// go to storage too, before the only other copy is deleted. A no-op on Windows, where
/// renames are written through.
fn flush_restored(paths: &RestorePaths) -> LwResult<()> {
    let flush = |path: &Path| {
        fsx::sync_tree(path, fsx::SyncScope::FoldersOnly)
            .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "flushing the restored item", &error))
    };
    flush(&paths.destination)?;
    if let Some(extras) = &paths.extras {
        flush(extras)?;
    }
    let parent = paths.destination.parent().ok_or_else(|| LwError::internal("a restored item without a folder"))?;
    fsx::sync_dir(parent)
        .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "flushing the restored item", &error))
}

/// The package may only be deleted when this launcher is the only one naming it. A folder
/// with too many entries to look at them all (more than
/// [`lockwell_descriptor::MAX_ALIAS_SCAN_ENTRIES`]) could hide another launcher, which would
/// be left pointing at nothing, so it's refused too. The launcher is matched the way the
/// file system matches names: by its file ID, so a path typed in another letter case on
/// macOS or Windows is the same launcher.
fn require_single_launcher(item: &ResolvedPackage) -> LwResult<()> {
    let scan = lockwell_descriptor::scan_aliases(&item.launcher.parent, item.descriptor.package_id)?;
    if !scan.complete {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            format!(
                "the folder holds more than {} items, too many to check that no other launcher uses the encrypted \
                 package, so it can't be deleted. Remove protection and keep the package instead",
                lockwell_descriptor::MAX_ALIAS_SCAN_ENTRIES
            ),
        ));
    }
    let aliases = scan.aliases;
    let launcher = &item.launcher.path;
    let same_entry = |alias: &Path| {
        alias == launcher
            || match (fsx::lstat(alias), fsx::lstat(launcher)) {
                (Ok(a), Ok(b)) => a.file_id.is_some() && a.file_id == b.file_id,
                _ => false,
            }
    };
    match aliases.as_slice() {
        [only] if same_entry(only) => Ok(()),
        [] | [_] => Err(LwError::new(
            ErrorCode::ItemBusy,
            "the launcher changed while the package was being checked, so it wasn't deleted. Try again",
        )),
        _ => {
            let names: Vec<String> = aliases
                .iter()
                .filter(|alias| !same_entry(alias))
                .filter_map(|alias| alias.file_name().map(|name| name.to_string_lossy().into_owned()))
                .collect();
            Err(LwError::new(
                ErrorCode::InvalidSelection,
                format!(
                    "another launcher in the folder uses the same encrypted package ({}), and it would be left \
                     pointing at nothing, so the package can't be deleted. Remove protection and keep the package, \
                     or delete the other launcher first",
                    names.join(", ")
                ),
            ))
        }
    }
}

fn delete_package(
    ctx: &OpContext,
    paths: &RestorePaths,
    item: &ResolvedPackage,
    tx: &mut Tx<'_>,
    password: &Secret,
    progress: &mut dyn ProgressSink,
) -> LwResult<PackageDisposition> {
    require_single_launcher(item)?;
    if !maintenance::check_claim(item, tx.record())? {
        return Err(maintenance::recovery("package deletion requires the restore claim"));
    }
    flush_restored(paths)?;
    audit_package(ctx, &item.layout.vault_dir, password, item.descriptor.engine_vault_id)?;
    tx.phase("quarantining")?;
    rename(&item.layout.package_dir, &paths.tombstone)?;
    finish_quarantine(ctx, paths, tx, password, progress)?;
    Ok(PackageDisposition::Deleted)
}

fn finish_quarantine(
    ctx: &OpContext,
    paths: &RestorePaths,
    tx: &mut Tx<'_>,
    password: &Secret,
    progress: &mut dyn ProgressSink,
) -> LwResult<()> {
    if tx.record().delete_package != Some(true) {
        return Err(maintenance::recovery("the journal does not authorise package deletion"));
    }
    require_absent(&paths.layout.package_dir)?;
    check_directory_chain(&paths.tombstone)?;
    let id = tx.record().engine_vault_id.ok_or_else(|| maintenance::recovery("missing vault ID"))?;
    let pkg = tx.record().package_id.ok_or_else(|| maintenance::recovery("missing package ID"))?;
    let cancel = CancelToken::new();
    if tx.record().phase == "deleting" {
        // Every check in the other branch passed before `deleting` was journaled, and an
        // interrupted removal may already have taken part of the quarantined package (its
        // marker, claim or vault). The restored folder is what the deletion relies on.
        verify_restored(ctx, paths, tx.record(), progress, &cancel)?;
    } else {
        check_quarantined(paths, tx.record())?;
        let digest = quarantined_digest(ctx, paths, tx.record(), password, progress)?;
        if tx.record().verified_tree_digest.as_deref() != Some(digest.as_str()) {
            return Err(maintenance::recovery("the quarantined encrypted tree changed"));
        }
        verify_restored(ctx, paths, tx.record(), progress, &cancel)?;
        tx.set_marker_dir(Some(&paths.tombstone.join(lockwell_core::layout::COORDINATION_DIR)));
        tx.phase("deleting")?;
    }
    if exists(&paths.launcher)? {
        let (_, descriptor) = lockwell_descriptor::read_launcher(&paths.launcher)?;
        if descriptor != Descriptor::new(paths.kind, pkg, id) {
            return Err(maintenance::recovery("the launcher changed before deletion"));
        }
        fsx::remove_file_nofollow(&paths.launcher).map_err(|error| {
            write_error(ErrorCode::WriteOutcomeUnknown, "removing the restored package launcher", &error)
        })?;
        fsx::sync_dir(&tx.record().parent)
            .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "syncing the launcher removal", &error))?;
    }
    verify_restored(ctx, paths, tx.record(), progress, &cancel)?;
    remove_app_owned_tree(&paths.tombstone)?;
    tx.set_marker_dir(None);
    tx.phase("deleted")?;
    ctx.journal.complete(tx.record().operation_id)?;
    tidy_data_root(&paths.layout);
    Ok(())
}

/// The package of this restore is gone: remove its launcher, as the deletion would have, if
/// it's still there and still names that package. Anything else at that name isn't this
/// restore's and is left alone.
fn remove_launcher_of_deleted_package(paths: &RestorePaths, record: &JournalRecord) -> LwResult<()> {
    if !exists(&paths.launcher)? {
        return Ok(());
    }
    let (Some(package), Some(id)) = (record.package_id, record.engine_vault_id) else {
        return Ok(());
    };
    match lockwell_descriptor::read_launcher(&paths.launcher) {
        Ok((_, descriptor)) if descriptor == Descriptor::new(paths.kind, package, id) => {}
        Err(error) if error.code == ErrorCode::NetworkUnavailable => return Err(error),
        _ => return Ok(()),
    }
    fsx::remove_file_nofollow(&paths.launcher).map_err(|error| {
        write_error(ErrorCode::WriteOutcomeUnknown, "removing the restored package launcher", &error)
    })?;
    fsx::sync_dir(&record.parent)
        .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "syncing the launcher removal", &error))
}

/// After a package was deleted, remove the conversion folder and then the data root when
/// each is empty and no conversion claim is held, so the parent looks as it did before
/// the folder was protected. Best effort: a failure changes nothing and isn't reported.
/// Only real folders are touched, never a link, and only empty ones: the system refuses
/// to remove a folder that holds anything.
fn tidy_data_root(layout: &PackageLayout) {
    let real_dir = |path: &Path| fsx::lstat(path).is_ok_and(|info| info.entry_type == fsx::EntryType::Dir);
    if !real_dir(&layout.data_root) {
        return;
    }
    let conversion = layout.data_root.join(crate::protect::CONVERSION_COORDINATION);
    match exists(&conversion) {
        Ok(false) => {}
        Ok(true) if real_dir(&conversion) => {
            if !coordination::inspect(&conversion).is_ok_and(|status| status.is_free())
                || std::fs::remove_dir(&conversion).is_err()
            {
                return;
            }
        }
        _ => return,
    }
    if std::fs::remove_dir(&layout.data_root).is_ok()
        && let Some(parent) = layout.data_root.parent()
    {
        let _ = fsx::sync_dir(parent);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use lockwell_coordinator::{ClaimIds, ClaimPurpose};
    use lockwell_core::NoProgress;
    use lockwell_core::layout::RESERVED_DATA_DIR;
    use lockwell_engine_api::{MockController, MockEngine, VaultEngine};

    use super::*;
    use crate::context::{EngineFactory, FakePlatform, Fault, ScriptedFaults};
    use crate::journal::Journal;
    use crate::protect::{OriginalPolicy, ProtectRequest, protect_folder};

    struct MockFactory;

    impl EngineFactory for MockFactory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::new()))
        }
    }

    struct SharedMock(MockController);

    impl EngineFactory for SharedMock {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::with_controller(self.0.clone())))
        }
    }

    fn password() -> Secret {
        Secret::from_string("test-only folder password".into())
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        share: PathBuf,
        ctx: OpContext,
        faults: Arc<ScriptedFaults>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            #[cfg(unix)]
            let root = fs::canonicalize(tmp.path()).unwrap();
            #[cfg(not(unix))]
            let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
            let share = root.join("share");
            fs::create_dir_all(&share).unwrap();
            let faults = Arc::new(ScriptedFaults::new());
            let ctx = OpContext {
                engines: Arc::new(MockFactory),
                journal: Journal::open(&root.join("app").join("journal")).unwrap(),
                platform: Arc::new(FakePlatform::new(&root.join("app").join("mounts"))),
                faults: faults.clone(),
                scan_policy: Default::default(),
                device_label: None,
            };
            Fixture { _tmp: tmp, share, ctx, faults }
        }

        /// Protect a new folder `name` in the share and return its launcher.
        fn protect(&self, name: &str) -> PathBuf {
            let source = self.share.join(name);
            fs::create_dir_all(source.join("nested")).unwrap();
            fs::write(source.join("nested").join("content.txt"), b"synthetic sample bytes").unwrap();
            protect_folder(
                &self.ctx,
                ProtectRequest {
                    source,
                    password: password(),
                    confirmation: password(),
                    original: OriginalPolicy::Delete,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: None,
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .unwrap()
            .launcher
        }

        fn restore(
            &self,
            launcher: &Path,
            destination: &str,
            delete_package: bool,
        ) -> LwResult<RemoveProtectionOutcome> {
            remove_protection(
                &self.ctx,
                RemoveProtectionRequest {
                    launcher: launcher.to_path_buf(),
                    password: password(),
                    destination_name: Some(destination.into()),
                    delete_package,
                    acknowledged_plaintext: true,
                    skip_damaged: false,
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
        }

        fn recover(&self, decision: RecoveryDecision) -> LwResult<RecoveryOutcome> {
            let pending = crate::list_pending(&self.ctx).unwrap().operations;
            assert_eq!(pending.len(), 1, "{pending:?}");
            crate::recover(
                &self.ctx,
                pending[0].operation_id,
                Some(&password()),
                decision,
                &mut NoProgress,
                &CancelToken::new(),
            )
        }

        fn data_root(&self) -> PathBuf {
            self.share.join(RESERVED_DATA_DIR)
        }

        fn pending_id(&self) -> OperationId {
            crate::list_pending(&self.ctx).unwrap().operations[0].operation_id
        }
    }

    #[test]
    fn a_restored_folder_moved_away_after_publish_lets_recovery_finish_and_keeps_the_package() {
        for (point, delete_package, decision) in [
            ("removeProtection:after-published", true, RecoveryDecision::Automatic),
            ("removeProtection:after-published", true, RecoveryDecision::RollForward),
            ("removeProtection:after-quarantining", true, RecoveryDecision::RollForward),
            ("removeProtection:after-complete", false, RecoveryDecision::Automatic),
        ] {
            let label = format!("{point} {decision:?}");
            let fx = Fixture::new();
            let launcher = fx.protect("Fixture data");
            let package = lockwell_descriptor::load(&launcher).unwrap().layout;
            fx.faults.inject(point, Fault::Crash);
            let crashed = fx.restore(&launcher, "Restored folder", delete_package).unwrap_err();
            assert!(crate::context::is_injected_crash(&crashed), "{label}: {crashed}");
            // The user moves the restored folder somewhere else before recovery runs.
            let moved = fx.share.join("Moved by the user");
            fs::rename(fx.share.join("Restored folder"), &moved).unwrap();

            let outcome = fx.recover(decision).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(outcome.message.contains("no longer at"), "{label}: {}", outcome.message);
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}: the operation finished");
            let item = lockwell_descriptor::load(&launcher).unwrap();
            assert_eq!(item.layout.package_dir, package.package_dir, "{label}");
            assert_eq!(
                MockEngine::stored_file(&item.layout.vault_dir, "nested/content.txt").unwrap(),
                b"synthetic sample bytes",
                "{label}: the package is kept whole"
            );
            assert!(coordination::read_txn_marker(&item.layout.coordination_dir).unwrap().is_none(), "{label}");
            assert!(coordination::inspect(&item.layout.coordination_dir).unwrap().is_free(), "{label}");
            assert_eq!(fs::read(moved.join("nested").join("content.txt")).unwrap(), b"synthetic sample bytes");
            assert!(!fx.share.join("Restored folder").exists(), "{label}");
        }
    }

    /// Audit 2026-12-15, finding 7: 1 damaged file used to stop the whole restore without
    /// saying which one it was.
    #[test]
    fn a_damaged_file_is_named_and_the_rest_can_be_restored() {
        let fx = Fixture::new();
        let source = fx.share.join("Papers");
        fs::create_dir_all(source.join("broken")).unwrap();
        fs::write(source.join("broken").join("inside.txt"), b"in a damaged folder").unwrap();
        fs::write(source.join("bad.txt"), b"will be damaged").unwrap();
        let launcher = fx.protect("Papers");
        let vault = lockwell_descriptor::load(&launcher).unwrap().layout.vault_dir;
        MockEngine::damage_item(&vault, "bad.txt");
        MockEngine::damage_item(&vault, "broken");

        let error = fx.restore(&launcher, "Restored", false).unwrap_err();
        assert_eq!(error.code, ErrorCode::VerificationFailed, "{error}");
        assert_eq!(error.entry().unwrap().as_str(), "bad.txt");
        assert!(!error.message.contains("bad.txt"), "inner names never go into a message: {error}");
        assert!(error.user_action().contains("--skip-damaged"), "{}", error.user_action());
        assert!(crate::list_pending(&fx.ctx).unwrap().operations.is_empty(), "undone");

        let request = |destination: &str, delete_package| RemoveProtectionRequest {
            launcher: launcher.clone(),
            password: password(),
            destination_name: Some(destination.into()),
            delete_package,
            acknowledged_plaintext: true,
            skip_damaged: true,
        };
        let run = |request| remove_protection(&fx.ctx, request, &mut NoProgress, &CancelToken::new());
        // Never together with deleting the only copy of what's damaged.
        assert_eq!(run(request("Restored", true)).unwrap_err().code, ErrorCode::InvalidSelection);

        // Cut off while it's still staging: recovery doesn't ask for a whole package either.
        fx.faults.inject("removeProtection:before-publishing", Fault::Crash);
        assert!(crate::context::is_injected_crash(&run(request("Restored", false)).unwrap_err()));
        let outcome = fx.recover(RecoveryDecision::Automatic).unwrap();
        assert!(outcome.message.contains("rolled back"), "{}", outcome.message);

        let outcome = run(request("Restored", false)).unwrap();
        assert_eq!(outcome.damaged, ["bad.txt", "broken"]);
        assert!(matches!(outcome.package, PackageDisposition::Retained { .. }));
        let restored = fx.share.join("Restored");
        assert_eq!(fs::read(restored.join("nested").join("content.txt")).unwrap(), b"synthetic sample bytes");
        assert!(!restored.join("bad.txt").exists() && !restored.join("broken").exists());
        assert!(launcher.exists() && vault.exists());
    }

    #[test]
    fn a_moved_restored_folder_still_refuses_a_roll_back() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        fx.faults.inject("removeProtection:after-published", Fault::Crash);
        assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", true).unwrap_err()));
        fs::rename(fx.share.join("Restored folder"), fx.share.join("Moved by the user")).unwrap();
        assert_eq!(fx.recover(RecoveryDecision::RollBack).unwrap_err().code, ErrorCode::RecoveryRequired);
        assert_eq!(crate::list_pending(&fx.ctx).unwrap().operations.len(), 1, "still pending");
        assert!(launcher.exists());
    }

    #[test]
    fn a_disconnected_share_keeps_the_restore_journal_until_it_returns() {
        for (point, decision) in [
            ("removeProtection:after-quarantining", RecoveryDecision::Automatic),
            ("removeProtection:after-deleting", RecoveryDecision::RollForward),
        ] {
            let fx = Fixture::new();
            let launcher = fx.protect("Fixture data");
            fx.faults.inject(point, Fault::Crash);
            assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", true).unwrap_err()));
            let op = fx.pending_id();
            // Emulate an unmounted share by exposing an ordinary local directory at its path.
            let disconnected = fx.share.with_extension("disconnected");
            fs::rename(&fx.share, &disconnected).unwrap();
            fs::create_dir(&fx.share).unwrap();
            assert_eq!(fx.recover(decision).unwrap_err().code, ErrorCode::NetworkUnavailable, "{point}");
            assert_eq!(fx.pending_id(), op);

            fs::remove_dir(&fx.share).unwrap();
            fs::rename(disconnected, &fx.share).unwrap();
            fx.recover(decision).unwrap();
            assert!(fx.ctx.journal.list().unwrap().is_empty());
            assert_eq!(launcher.exists(), decision == RecoveryDecision::Automatic);
            assert_eq!(
                fs::read(fx.share.join("Restored folder/nested/content.txt")).unwrap(),
                b"synthetic sample bytes"
            );
        }
    }

    #[test]
    fn deleting_the_last_package_removes_the_empty_data_root() {
        let fx = Fixture::new();
        let first = fx.protect("First");
        let second = fx.protect("Second");
        assert!(fx.data_root().join(".conversion").is_dir(), "protect leaves an empty conversion folder");
        fx.restore(&first, "First restored", true).unwrap();
        assert!(fx.data_root().is_dir(), "another package still lives in the data root");
        fx.restore(&second, "Second restored", true).unwrap();
        assert!(!fx.data_root().exists(), "an empty data root is removed after the last package");
        let mut names: Vec<String> =
            fs::read_dir(&fx.share).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["First restored", "Second restored"]);
    }

    #[test]
    fn a_data_root_with_a_claim_or_other_content_is_kept() {
        // A conversion claim held by someone else.
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        let conversion = fx.data_root().join(".conversion");
        let claim = coordination::acquire(
            &conversion,
            ClaimPurpose::Conversion,
            ClaimIds { operation_id: Some(OperationId::new_random()), session_id: None },
            None,
        )
        .unwrap();
        fx.restore(&launcher, "Restored folder", true).unwrap();
        assert!(!coordination::inspect(&conversion).unwrap().is_free(), "the claim is untouched");
        coordination::release(claim).unwrap();

        // Something else in the data root, and in the conversion folder.
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        fs::write(fx.data_root().join("unrelated.txt"), b"synthetic").unwrap();
        fs::write(fx.data_root().join(".conversion").join("unrelated.txt"), b"synthetic").unwrap();
        fx.restore(&launcher, "Restored folder", true).unwrap();
        assert_eq!(fs::read(fx.data_root().join("unrelated.txt")).unwrap(), b"synthetic");
        assert_eq!(fs::read(fx.data_root().join(".conversion").join("unrelated.txt")).unwrap(), b"synthetic");
    }

    #[test]
    fn a_package_with_hidden_items_is_never_deleted() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        let package = lockwell_descriptor::load(&launcher).unwrap().layout;
        MockEngine::hide_items(&package.vault_dir, 2);

        let error = fx.restore(&launcher, "Restored folder", true).unwrap_err();
        assert_eq!(error.code, ErrorCode::VerificationFailed, "{error}");
        assert!(error.message.contains("2 items that can't be read"), "{error}");
        assert!(error.message.contains("keep the package"), "{error}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "rolled back before anything was exported");
        assert!(!fx.share.join("Restored folder").exists());
        let item = lockwell_descriptor::load(&launcher).unwrap();
        assert_eq!(item.layout.package_dir, package.package_dir);
        assert!(coordination::inspect(&item.layout.coordination_dir).unwrap().is_free());

        // Keeping the package restores what can be read and deletes nothing.
        let outcome = fx.restore(&launcher, "Restored folder", false).unwrap();
        assert!(matches!(outcome.package, PackageDisposition::Retained { .. }));
        assert_eq!(
            fs::read(fx.share.join("Restored folder").join("nested").join("content.txt")).unwrap(),
            b"synthetic sample bytes"
        );
        assert!(package.vault_dir.is_dir());
    }

    #[test]
    fn hidden_items_found_at_recovery_keep_the_package() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        let package = lockwell_descriptor::load(&launcher).unwrap().layout;
        fx.faults.inject("removeProtection:after-published", Fault::Crash);
        assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", true).unwrap_err()));
        // Items became unreadable after the restore checked the vault, before the deletion.
        MockEngine::hide_items(&package.vault_dir, 1);

        let error = fx.recover(RecoveryDecision::RollForward).unwrap_err();
        assert!(error.message.contains("1 item that can't be read"), "{error}");
        assert!(package.vault_dir.is_dir(), "the package wasn't moved aside");
        assert!(!fx.data_root().join(format!(".deleting-{}", fx.pending_id())).exists());

        let outcome = fx.recover(RecoveryDecision::Automatic).unwrap();
        assert!(outcome.message.contains("Encrypted package remains"), "{}", outcome.message);
        assert!(lockwell_descriptor::load(&launcher).is_ok());
        assert!(fx.share.join("Restored folder").join("nested").join("content.txt").is_file());
    }

    /// Another launcher of the package could hide among more entries than the alias scan
    /// looks at, and would be left pointing at nothing. The package is never deleted then.
    #[test]
    fn a_folder_too_big_to_check_for_other_launchers_keeps_the_package() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        for n in 0..lockwell_descriptor::MAX_ALIAS_SCAN_ENTRIES {
            fs::write(fx.share.join(format!("filler {n}.txt")), b"").unwrap();
        }
        let error = fx.restore(&launcher, "Restored folder", true).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
        assert!(error.message.contains("keep the package"), "{error}");
        assert!(fx.ctx.journal.list().unwrap().is_empty());
        assert!(!fx.share.join("Restored folder").exists(), "refused before anything was restored");
        assert!(lockwell_descriptor::load(&launcher).is_ok());
        let kept = fx.restore(&launcher, "Restored folder", false).unwrap();
        assert!(matches!(kept.package, PackageDisposition::Retained { .. }));
    }

    #[test]
    fn keeping_the_package_keeps_the_data_root() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        fx.restore(&launcher, "Restored folder", false).unwrap();
        assert!(fx.data_root().join(".conversion").is_dir());
        assert!(lockwell_descriptor::load(&launcher).is_ok());
    }

    fn assert_package_back(fx: &Fixture, launcher: &Path, op: OperationId, label: &str) {
        let item = lockwell_descriptor::load(launcher).unwrap_or_else(|e| panic!("{label}: the item opens: {e}"));
        assert_eq!(
            MockEngine::stored_file(&item.layout.vault_dir, "nested/content.txt").unwrap(),
            b"synthetic sample bytes",
            "{label}: the package is whole"
        );
        assert!(!fx.data_root().join(format!(".deleting-{op}")).exists(), "{label}");
    }

    /// A remove protection with package deletion that stopped after the package was moved
    /// aside (`.deleting-<op>`): the launcher found no package, and once the restored folder
    /// was edited, `--finish` refused too. Recovery puts the package back (no-replace, after
    /// checking its marker and claim), so the item opens again and keeps its package.
    #[test]
    fn a_package_moved_aside_for_deletion_is_put_back() {
        // Before the deletion started: no password needed, whatever the decision.
        for decision in [RecoveryDecision::Automatic, RecoveryDecision::RollForward] {
            let label = format!("quarantining, {decision:?}");
            let fx = Fixture::new();
            let launcher = fx.protect("Fixture data");
            fx.faults.inject("removeProtection:before-deleting", Fault::Crash);
            assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", true).unwrap_err()));
            let op = fx.pending_id();
            assert!(fx.data_root().join(format!(".deleting-{op}")).is_dir(), "{label}: moved aside");
            assert_eq!(lockwell_descriptor::load(&launcher).unwrap_err().code, ErrorCode::PayloadMissing, "{label}");
            fs::write(fx.share.join("Restored folder").join("notes.txt"), b"written after the restore").unwrap();

            let result = crate::recover(&fx.ctx, op, None, decision, &mut NoProgress, &CancelToken::new());
            assert_package_back(&fx, &launcher, op, &label);
            if decision == RecoveryDecision::RollForward {
                // The deletion relies on the restored folder, which changed: refused, and the
                // package is back meanwhile.
                assert!(result.is_err(), "{label}");
                fx.recover(RecoveryDecision::Automatic).unwrap();
            } else {
                let outcome = result.unwrap_or_else(|e| panic!("{label}: {e}"));
                assert!(outcome.message.contains("changed after the restore"), "{label}: {}", outcome.message);
                assert!(outcome.message.contains("Encrypted package remains"), "{label}: {}", outcome.message);
            }
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
            let item = lockwell_descriptor::load(&launcher).unwrap();
            assert!(coordination::inspect(&item.layout.coordination_dir).unwrap().is_free(), "{label}");
            assert!(coordination::read_txn_marker(&item.layout.coordination_dir).unwrap().is_none(), "{label}");
        }

        // After the deletion started, and got as far as the launcher: put back only with the
        // password, once the whole quarantined vault reads, and the launcher is published again.
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        fx.faults.inject("removeProtection:after-deleting", Fault::Crash);
        assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", true).unwrap_err()));
        let op = fx.pending_id();
        fs::remove_file(&launcher).unwrap();
        fs::write(fx.share.join("Restored folder").join("notes.txt"), b"written after the restore").unwrap();
        let without =
            crate::recover(&fx.ctx, op, None, RecoveryDecision::RollForward, &mut NoProgress, &CancelToken::new());
        assert_eq!(without.unwrap_err().code, ErrorCode::RecoveryRequired);
        assert!(fx.data_root().join(format!(".deleting-{op}")).is_dir(), "nothing was deleted");
        let outcome = fx.recover(RecoveryDecision::RollForward).unwrap_err();
        assert_eq!(outcome.code, ErrorCode::VerificationFailed, "{outcome}");
        assert_package_back(&fx, &launcher, op, "deleting");
        let done = fx.recover(RecoveryDecision::Automatic).unwrap();
        assert!(done.message.contains("Encrypted package remains"), "{}", done.message);
        assert!(fx.ctx.journal.list().unwrap().is_empty());
    }

    /// A restored folder that gained a link or an extended attribute (a sync client's
    /// `com.dropbox.attrs`) since the restore: the scan refuses it, which counts as a change
    /// when the package is kept, so recovery finishes instead of getting stuck.
    #[cfg(unix)]
    #[test]
    fn restore_recovery_counts_anything_the_scan_refuses_as_a_change() {
        let mut changes = vec!["link"];
        if cfg!(target_os = "macos") && Path::new("/usr/bin/xattr").exists() {
            changes.push("xattr");
        }
        for change in changes {
            let fx = Fixture::new();
            let launcher = fx.protect("Fixture data");
            fx.faults.inject("removeProtection:after-published", Fault::Crash);
            assert!(crate::context::is_injected_crash(&fx.restore(&launcher, "Restored folder", false).unwrap_err()));
            let restored = fx.share.join("Restored folder");
            if change == "link" {
                std::os::unix::fs::symlink("nested", restored.join("a link")).unwrap();
            } else {
                let status = std::process::Command::new("/usr/bin/xattr")
                    .args(["-w", "com.dropbox.attrs", "synthetic"])
                    .arg(restored.join("nested").join("content.txt"))
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            let outcome = fx.recover(RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{change}: {e}"));
            assert!(outcome.message.contains("changed after the restore"), "{change}: {}", outcome.message);
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{change}");
            assert!(lockwell_descriptor::load(&launcher).is_ok(), "{change}: the package is kept");
            assert!(restored.join("nested").join("content.txt").is_file(), "{change}");
        }
    }

    /// A remove protection that failed or was cancelled after it started decrypting rolls back
    /// in the same run: the decrypted copy in the restoring folder is removed, the claim is
    /// released, and nothing is left for recovery, so the item opens on every device again.
    #[test]
    fn a_failed_or_cancelled_restore_removes_its_decrypted_copy_at_once() {
        struct CancelAt(&'static str, CancelToken);
        impl crate::context::FaultInjector for CancelAt {
            fn at(&self, point: &str) -> Option<Fault> {
                if point == self.0 {
                    self.1.cancel();
                }
                None
            }
        }
        for (point, how) in [
            ("removeProtection:after-create-stage", "cancelled"),
            ("removeProtection:after-create-stage", "failed"),
            ("removeProtection:after-publishing", "failed"),
        ] {
            let label = format!("{how} at {point}");
            let mut fx = Fixture::new();
            let launcher = fx.protect("Fixture data");
            let cancel = CancelToken::new();
            if how == "cancelled" {
                fx.ctx.faults = Arc::new(CancelAt(point, cancel.clone()));
            } else {
                fx.faults.inject(point, Fault::Fail(ErrorCode::InsufficientSpace));
            }
            let error = remove_protection(
                &fx.ctx,
                RemoveProtectionRequest {
                    launcher: launcher.clone(),
                    password: password(),
                    destination_name: Some("Restored folder".into()),
                    delete_package: true,
                    acknowledged_plaintext: true,
                    skip_damaged: false,
                },
                &mut NoProgress,
                &cancel,
            )
            .unwrap_err();
            let expected = if how == "cancelled" {
                ErrorCode::Cancelled
            } else {
                ErrorCode::InsufficientSpace
            };
            assert_eq!(error.code, expected, "{label}: {error}");
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}: nothing left for recovery");
            let names: Vec<String> =
                fs::read_dir(&fx.share).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            assert!(!names.iter().any(|name| name.contains(".lockwell-restoring-")), "{label}: {names:?}");
            assert!(!fx.share.join("Restored folder").exists(), "{label}");
            let item = lockwell_descriptor::load(&launcher).unwrap();
            assert!(coordination::inspect(&item.layout.coordination_dir).unwrap().is_free(), "{label}");
            assert!(coordination::read_txn_marker(&item.layout.coordination_dir).unwrap().is_none(), "{label}");
            fx.ctx.faults = fx.faults.clone();
            fx.restore(&launcher, "Restored folder", true).unwrap_or_else(|e| panic!("{label}: again: {e}"));
        }
    }

    /// A name in the item that can't be restored: the engine names the entry, the restore
    /// rolls back, and the error still names it for the user (never in its message).
    #[test]
    fn a_name_that_cant_be_restored_is_named_in_the_error() {
        let mut fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        let engines = MockController::new();
        engines.fail_next_about("exportTree", ErrorCode::PathUnsafe, "nested/Meeting 12:08.txt");
        fx.ctx.engines = Arc::new(SharedMock(engines));
        let error = fx.restore(&launcher, "Restored folder", false).unwrap_err();
        assert_eq!(error.code, ErrorCode::PathUnsafe, "{error}");
        assert_eq!(error.entry().map(lockwell_core::InnerPath::as_str), Some("nested/Meeting 12:08.txt"));
        assert!(!error.message.contains("Meeting"), "{error}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "rolled back, nothing left for recovery");
        assert!(!fx.share.join("Restored folder").exists());
    }

    /// Remove protection with package deletion, with the launcher's path typed in another
    /// letter case, on a file system that ignores case (macOS and Windows by default): it's the
    /// same launcher, so the package is deleted. A real second launcher is named in the error.
    #[test]
    fn a_launcher_typed_in_another_case_is_the_same_launcher() {
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        let typed = fx.share.join("FIXTURE DATA.lwfolder");
        if fs::symlink_metadata(&typed).is_ok() {
            let outcome = fx.restore(&typed, "Restored folder", true).unwrap();
            assert_eq!(outcome.package, PackageDisposition::Deleted);
            assert!(!launcher.exists());
            assert_eq!(
                fs::read(fx.share.join("Restored folder/nested/content.txt")).unwrap(),
                b"synthetic sample bytes"
            );
        } else {
            println!("the file system is case-sensitive here, so only the second launcher is checked");
        }
        let fx = Fixture::new();
        let launcher = fx.protect("Fixture data");
        fs::copy(&launcher, fx.share.join("Copy.lwfolder")).unwrap();
        let error = fx.restore(&launcher, "Restored folder", true).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
        assert!(error.message.contains("Copy.lwfolder"), "{error}");
        assert!(lockwell_descriptor::load(&launcher).is_ok());
    }
}
