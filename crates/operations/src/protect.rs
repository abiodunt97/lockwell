//! First conversion of a folder or a file into a protected package (plan sections 6.2 and
//! 10).
//!
//! Folders and files share one transaction: the same phases, fault points, journal, shared
//! marker, conversion claim, verification and recovery rules. Only what is copied and how
//! the original is scanned, compared and removed differ ([`Original`]).
//!
//! A protected file's vault holds `content/<original name>` and the encrypted
//! `.lockwell/item.json` ([`crate::item_meta`]). The original name goes into the vault and
//! the local journal, never into the descriptor or the shared marker.
mod cleanup;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use lockwell_coordinator::{self as coordination, ClaimIds, ClaimPurpose, ClaimStatus, TxnMarker};
use lockwell_core::layout::{
    REMINDER_FILE, TXN_MARKER_FILE, launcher_file_name, retired_name, staging_dir_name, temp_name,
};
use lockwell_core::secret::validate_new_password;
use lockwell_core::{
    CancelToken, EngineVaultId, ErrorCode, ItemKind, ItemState, LwError, LwResult, OperationId, OperationKind,
    PackageId, PackageLayout, Progress, ProgressPhase, ProgressSink, Secret, StagingLayout,
};
use lockwell_descriptor::Descriptor;
use lockwell_engine_api::{FILE_CONTENT_DIR, ITEM_METADATA_PATH, METADATA_DIR, TreeEntry, VaultEngine, VaultHandle};
use lockwell_storage::{
    FileDigest, Inventory, InventoryKind, ScanIssue, fsx,
    hash::{hash_inventory_files, hash_unused_inventory_files},
    names::nfc,
    remove::{remove_app_owned_tree, remove_file_verified, remove_tree_verified},
    scan::{ScanReport, diff_inventories, first_folder_in_use, scan_file, scan_tree},
};
use sha2::{Digest, Sha256};

use crate::context::{OpContext, is_injected_crash};
use crate::item_meta::{FileItem, content_path};
use crate::journal::{JournalRecord, now_unix};
use crate::recovery::{RecoveryDecision, RecoveryOutcome};
use crate::reminder::{check_reminder, write_reminder};
use crate::selection::{
    check_directory_chain, exists, holds_no_data, preflight, preflight_file_with, require_absent, write_error,
};
use crate::tx::Tx;
use crate::verify::{
    Expected, compare, expected_from_entries, expected_from_inventory, inventory_for_compare, require_no_hidden_items,
};
use cleanup::Cleanup;

/// The files of a new package that nothing flushed while they were written: the records
/// cryptofs keeps next to the encrypted files (`dir.c9r` folder IDs, `dirid.c9r` backups,
/// `name.c9s` long names, `symlink.c9r` links), plus the vault's key and config files and
/// the marker, which are flushed already and cost nothing to flush again.
const VAULT_RECORDS: &[&str] = &[
    "dir.c9r",
    "dirid.c9r",
    "name.c9s",
    "symlink.c9r",
    "masterkey.cryptomator",
    "vault.cryptomator",
    lockwell_core::layout::TXN_MARKER_FILE,
];

/// Folder in the data root that holds the claim of a conversion running in this parent.
pub(crate) const CONVERSION_COORDINATION: &str = ".conversion";

/// What happens to the original plaintext after the encrypted package is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginalPolicy {
    /// Delete the retired original through a verified, no-follow removal (the default).
    Delete,
    /// Keep the retired original and report "Encrypted copy created. Original still exists."
    Keep,
}

pub struct ProtectRequest {
    /// The folder to protect.
    pub source: PathBuf,
    pub password: Secret,
    pub confirmation: Secret,
    pub original: OriginalPolicy,
    /// Neutral launcher stem instead of the folder name (plan 4.1). Must be a portable name.
    pub display_stem: Option<String>,
    /// The user confirmed that programs writing to the folder are closed and that backups
    /// and snapshots may still hold plaintext (plan 6.2 step 2). Required.
    pub acknowledged_quiescence: bool,
    /// A password reminder to keep with the item ([`crate::reminder`]). Not encrypted.
    pub reminder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalDisposition {
    Deleted,
    /// Kept at this path. Not full protection.
    Retained {
        path: PathBuf,
        /// Set when it was to be deleted and wasn't, or only in part, because it changed after
        /// it was copied or couldn't be read: what was kept and why, for the user. It may be
        /// the only copy of the newest changes.
        changed: Option<String>,
    },
}

/// Protect one file (plan section 10). The same fields and rules as [`ProtectRequest`].
pub struct ProtectFileRequest {
    /// The file to protect. Its launcher is `<file name>.lwfile` next to it, or
    /// `<display_stem>.lwfile`.
    pub source: PathBuf,
    pub password: Secret,
    pub confirmation: Secret,
    pub original: OriginalPolicy,
    /// Neutral launcher stem instead of the file name, so the launcher doesn't show it. Must
    /// be a portable name. The original name is kept inside the vault either way.
    pub display_stem: Option<String>,
    /// The user confirmed that programs writing to the file are closed and that backups and
    /// snapshots may still hold plaintext. Required.
    pub acknowledged_quiescence: bool,
    /// A password reminder to keep with the item ([`crate::reminder`]). Not encrypted.
    pub reminder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProtectOutcome {
    pub operation_id: OperationId,
    pub launcher: PathBuf,
    pub package_id: PackageId,
    pub engine_vault_id: EngineVaultId,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub original: OriginalDisposition,
    /// Accepted metadata losses, for the success message.
    pub warnings: Vec<String>,
}

/// Protect a folder: preflight, journal, staged vault (staging layout, shared marker),
/// copy through the engine, verify (scan before and after, source hashes, copy-time hashes
/// and a fresh re-authenticated vault listing must all agree), retire the original by a
/// no-replace rename, recheck the retired tree, promote staging to the final package dir,
/// publish the launcher, reopen through the launcher and compare the vault ID, then clean
/// up the original per policy, clear the marker and finish the journal.
///
/// Never deletes the only verified copy. Cancellation is honoured before the retire step.
/// After that, an error leaves a journal record for [`recover`]. Fault points around
/// every step (see `tx`).
pub fn protect_folder(
    ctx: &OpContext,
    request: ProtectRequest,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<ProtectOutcome> {
    convert(ctx, ItemKind::Directory, request, progress, cancel)
}

/// Protect one file (plan section 10, AC-21): the same transaction as [`protect_folder`],
/// with the same phases, fault points, claim, marker, journal and recovery.
///
/// The vault gets its own new key and password and holds exactly `content/<file name>` and
/// the encrypted `.lockwell/item.json` (`{"schemaVersion":1,"kind":"file","primaryName":...}`).
/// Steps: preflight ([`crate::selection::preflight_file`]), journal, staging, initialize,
/// write the metadata, copy the file to `content/<name>`, verify (the hash read while
/// copying, a fresh listing that must hold exactly `content/`, `content/<name>` with the
/// source's size and hash, `.lockwell/` and `.lockwell/item.json` with the bytes written, the
/// modification time, and the source scanned and hashed again), retire the file by renaming
/// it to `<name>.lockwell-retired-<op>`, check the retired file again, promote, publish
/// `<stem>.lwfile`, reopen through the launcher and compare the vault ID and the listing, then
/// remove the retired file (verified, no-follow) or keep it per policy, and finish.
pub fn protect_file(
    ctx: &OpContext,
    request: ProtectFileRequest,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<ProtectOutcome> {
    let ProtectFileRequest {
        source,
        password,
        confirmation,
        original,
        display_stem,
        acknowledged_quiescence,
        reminder,
    } = request;
    let request =
        ProtectRequest { source, password, confirmation, original, display_stem, acknowledged_quiescence, reminder };
    convert(ctx, ItemKind::File, request, progress, cancel)
}

fn convert(
    ctx: &OpContext,
    kind: ItemKind,
    request: ProtectRequest,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<ProtectOutcome> {
    if !request.acknowledged_quiescence {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "confirm that all source writers are closed and backups can contain plaintext",
        ));
    }
    validate_new_password(&request.password, &request.confirmation)
        .map_err(|e| LwError::new(ErrorCode::InvalidSelection, e.to_string()))?;
    let reminder = check_reminder(request.reminder.as_deref(), &request.password)?;
    let _local_lock = ctx.journal.lock_conversion()?;
    report_phase(progress, ProgressPhase::Enumerating, 0, 0);
    let selection = match kind {
        ItemKind::Directory => {
            preflight(ctx, &request.source, request.display_stem.as_deref(), Some(request.original), cancel)
        }
        ItemKind::File => preflight_file_with(ctx, &request.source, request.display_stem.as_deref(), cancel),
    }?;
    let op = OperationId::new_random();
    let package = PackageId::new_random();
    let stem = request.display_stem.as_deref().unwrap_or(&selection.name);
    let staging = StagingLayout::new(&selection.parent, op);
    let final_layout = PackageLayout::new(&selection.parent, package);
    let mut record = JournalRecord::new(op, OperationKind::Protect, "validated", &selection.parent)?;
    record.source_name = Some(selection.name.clone());
    record.launcher_name = Some(launcher_file_name(stem, kind));
    record.retired_name = Some(retired_name(&selection.name, op));
    record.staging_name = Some(staging_dir_name(op));
    record.package_id = Some(package);
    record.item_kind = Some(kind);
    record.delete_original = Some(request.original == OriginalPolicy::Delete);
    let paths = ConversionPaths::new(&record)?;
    // A file's metadata, made once so the verification knows the exact bytes.
    let item = match kind {
        ItemKind::Directory => None,
        ItemKind::File => {
            let item = FileItem::new(&selection.name, now_unix())?;
            let json = item.to_json()?;
            Some((item, json))
        }
    };
    let mut tx = Tx::begin(ctx, record)?;

    let result = (|| {
        ensure_data_root(&staging.data_root)?;
        let claim = coordination::acquire(
            &paths.conversion_dir,
            ClaimPurpose::Conversion,
            ClaimIds { operation_id: Some(op), session_id: None },
            ctx.device_label.as_deref(),
        )
        .map_err(|error| conversion_busy(&paths.conversion_dir, error))?;
        tx.record_mut().claim_token = Some(claim.token().clone());
        tx.phase("claimed")?;
        require_absent(&paths.launcher)?;
        require_absent(&paths.retired)?;
        require_absent(&final_layout.package_dir)?;
        cancel.check()?;
        ctx.fault("protect:before-create-stage")?;
        create_dir(&staging.staging_dir)?;
        coordination::ensure_coordination_dir(&staging.coordination_dir)?;
        tx.set_marker_dir(Some(&staging.coordination_dir));
        tx.phase("staged")?;
        ctx.fault("protect:after-create-stage")?;
        // Kept in the package next to the vault, so it moves with it when it's promoted.
        write_reminder(&staging.staging_dir, reminder.as_deref(), op)?;

        let baseline = snapshot_unused_original(kind, &selection.inventory, progress, cancel)?;
        let expected = expected_vault(&baseline, item.as_ref())?;
        let mut engine = ctx.engines.spawn()?;
        let id = engine.initialize(&staging.vault_dir, &request.password)?;
        tx.record_mut().engine_vault_id = Some(id);
        tx.phase("copying")?;
        let handle = authenticate(engine.as_mut(), &staging.vault_dir, &request.password, id)?;
        let mut copied = Vec::new();
        match &item {
            None => {
                engine.import_tree(&handle, &paths.source, &mut |entry| copied.push(entry), progress, cancel)?;
            }
            Some((item, json)) => {
                engine.write_metadata(&handle, ITEM_METADATA_PATH, json)?;
                copied.push(engine.import_file(&handle, &paths.source, &item.content_path(), progress, cancel)?);
            }
        }
        engine.close(handle)?;
        // What the copy step itself reported: every entry of a folder, the file's own entry
        // for a file (the fresh listing below checks the metadata).
        let reported: BTreeMap<String, Expected> = match &item {
            None => expected.clone(),
            Some((item, _)) => expected
                .iter()
                .filter(|(path, _)| **path == item.content_path())
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
        };
        compare(&reported, &expected_from_entries(&copied)?)?;
        let verified = read_vault(engine.as_mut(), &staging.vault_dir, &request.password, id, progress, cancel)?;
        compare(&expected, &expected_from_entries(&verified)?)?;
        verify_timestamps(&copied, &verified)?;
        // The engine flushes every file it copies, but the vault's own small records
        // (folder IDs and their backups, long names, links) are written without a flush. A
        // power cut after the original is gone could leave one of them empty and cut off
        // everything in that folder. So they, the vault's key and config files, the marker
        // and every folder go to storage before the original is touched.
        fsx::sync_tree(&staging.staging_dir, fsx::SyncScope::Named(VAULT_RECORDS))
            .map_err(|error| write_error(ErrorCode::WriteOutcomeUnknown, "flushing the encrypted copy", &error))?;
        ctx.fault("protect:after-flush")?;

        let mut report = scan_report(ctx, kind, &paths.source, cancel)?;
        if kind == ItemKind::Directory && request.original == OriginalPolicy::Keep {
            report.blocking.retain(|issue| !crate::selection::only_blocks_cleanup(issue));
        }
        let current = report.into_inventory()?;
        if !diff_inventories(&selection.inventory, &current).is_empty() {
            return Err(LwError::new(ErrorCode::SourceChanged, "source changed during conversion"));
        }
        check_original(&baseline, &current, false, progress, cancel)?;
        cancel.check()?;
        coordination::verify_held(&claim)?;
        tx.record_mut().verified_tree_digest = Some(tree_digest(&expected));
        if let Original::File(digest) = &baseline {
            tx.record_mut().original_file_digest = Some(hex::encode(digest.sha256));
        }
        tx.record_mut().original_file_id = source_file_id(kind, &paths.source)?;
        tx.phase("retiring")?;
        cancel.check()?;
        report_phase(progress, ProgressPhase::Finalising, selection.inventory.files, selection.inventory.bytes);
        retire(kind, &paths)?;
        tx.phase("retired")?;
        // After the retire rename, cancellation is a recovery action.
        let commit = CancelToken::new();
        let mut finalising = PhaseProgress(progress, ProgressPhase::Finalising);
        let progress = &mut finalising;
        // The contents were read again right before the rename. What's under the retired name
        // now must be that same original, by its sizes, times and file IDs. The cleanup reads
        // all of it once more before it deletes anything.
        let retired = scan_original_for_compare(ctx, kind, &paths.retired, &commit)?;
        require_same_original(kind, &current, &retired)?;
        tx.phase("promoting")?;
        rename(&staging.staging_dir, &final_layout.package_dir)?;
        tx.set_marker_dir(Some(&final_layout.coordination_dir));
        tx.phase("promoted")?;
        let descriptor = Descriptor::new(kind, package, id);
        lockwell_descriptor::publish(&selection.parent, stem, &descriptor, op)?;
        tx.phase("published")?;
        let resolved = load_expected(&paths.launcher, &descriptor)?;
        let final_tree =
            read_vault(engine.as_mut(), &resolved.layout.vault_dir, &request.password, id, progress, &commit)?;
        compare(&expected, &expected_from_entries(&final_tree)?)?;
        engine.shutdown()?;

        require_absent(&paths.source)?;
        let original = if request.original == OriginalPolicy::Delete {
            progress.1 = ProgressPhase::CleaningUp;
            report_phase(progress, ProgressPhase::CleaningUp, selection.inventory.files, selection.inventory.bytes);
            // What still matches the verified copy goes. What changed after it was checked
            // (Finder's .DS_Store, a program with a file still open), what's new and what can't
            // be read is kept, never deleted, as with the keep-original setting. `cleaning` is
            // journaled before anything is deleted: from then on recovery accepts entries
            // missing, which cleanup took. The removal checks each entry's size, time and
            // identity again as it deletes it.
            let blocked = |error| cleanup_blocked(ctx, kind, &paths.retired, op, error);
            let plan = cleanup::plan(ctx, kind, &paths.retired, &baseline, progress, &commit).map_err(blocked)?;
            match clean_up(ctx, kind, &paths.retired, &baseline, plan, &mut tx, progress, &commit).map_err(blocked)? {
                None => OriginalDisposition::Deleted,
                Some((kept, removed)) => {
                    // Journaled with `complete`, so recovery from there accepts what's kept.
                    tx.record_mut().original_kept = Some(true);
                    let changed = kept.describe(kind, &paths.retired, removed > 0, false);
                    OriginalDisposition::Retained { path: paths.retired.clone(), changed: Some(changed) }
                }
            }
        } else {
            OriginalDisposition::Retained { path: paths.retired.clone(), changed: None }
        };
        require_absent(&paths.source)?;
        tx.phase("complete")?;
        coordination::release(claim)?;
        Ok(original)
    })();

    let original = match result {
        Ok(original) => original,
        Err(error) => {
            tx.note_error(&error);
            if is_injected_crash(&error) {
                return Err(error);
            }
            let record = tx.into_record();
            // Finish safe rollback even when cancellation stopped the conversion.
            match rollback(ctx, &record, &paths, None, progress, &CancelToken::new()) {
                Ok(None) => return Err(error),
                Ok(Some(kept)) => {
                    return Err(LwError::new(
                        error.code,
                        format!(
                            "{}. The original {} is back at {}. It changed during the protect, so Lockwell also kept \
                             the encrypted copy it had made of it, at {}",
                            error.message,
                            noun(kind),
                            paths.source.display(),
                            kept.display()
                        ),
                    ));
                }
                Err(_) => {}
            }
            let code = if error.code == ErrorCode::PlaintextCleanupIncomplete {
                error.code
            } else {
                ErrorCode::RecoveryRequired
            };
            return Err(LwError::new(
                code,
                format!(
                    "conversion {op} stopped ({}): {}. Original candidate: {}. Encrypted candidate: {}",
                    error.code,
                    error.message,
                    paths.retired.display(),
                    final_layout.package_dir.display()
                ),
            ));
        }
    };
    let id = tx.record().engine_vault_id.ok_or_else(|| LwError::internal("missing verified vault ID"))?;
    if let Err(error) = tx.finish() {
        if is_injected_crash(&error) {
            return Err(error);
        }
        // The package is committed, but its marker or journal record is still there and
        // blocks normal use until recovery clears it.
        return Err(LwError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "conversion {op} completed but its records couldn't be cleared ({}): {}. Run recovery to finish",
                error.code, error.message
            ),
        ));
    }
    Ok(ProtectOutcome {
        operation_id: op,
        launcher: paths.launcher,
        package_id: package,
        engine_vault_id: id,
        files: selection.inventory.files,
        dirs: selection.inventory.dirs,
        bytes: selection.inventory.bytes,
        original,
        warnings: lockwell_storage::describe_warnings(&selection.warnings),
    })
}

struct PhaseProgress<'a>(&'a mut dyn ProgressSink, ProgressPhase);

impl ProgressSink for PhaseProgress<'_> {
    fn report(&mut self, progress: Progress) {
        self.0.report(Progress { phase: self.1, ..progress });
    }
}

fn report_phase(sink: &mut dyn ProgressSink, phase: ProgressPhase, files_total: u64, bytes_total: u64) {
    sink.report(Progress { phase, files_done: 0, files_total, bytes_done: 0, bytes_total });
}

/// Reconcile an interrupted protect operation from its journal record (plan 6.1, 6.2
/// "Cancellation"). Before the original is retired: roll back (remove only verified
/// app-owned staging). Retired but not promoted: roll back by renaming the original back
/// (no-replace) and removing staging. Promoted or published: roll forward (publish the
/// launcher if missing, which isn't destructive), then cleanup of the original requires
/// `password` and a full re-verification of the retired tree against the vault. Rolling
/// forward always reads the whole vault with `password` first. Once that matches the
/// verified conversion, a retired original that's gone (the user deleted or moved it after
/// checking the encrypted copy) doesn't stop the conversion from finishing: nothing is
/// deleted, and the message says so. With the keep-original policy it's never required.
/// What of the retired original changed since it was copied, is new or can't be read is
/// kept, never deleted, and the conversion finishes ([`cleanup`]). At `complete`, what such a
/// cleanup kept is accepted and reported. If the renamed-back original before cleanup is proven by its file ID
/// and its contents, keep both copies ([`keep_original_back`]). Otherwise finish around
/// anything at the old name once the vault is verified. Neither direction needs the
/// conversion's claim on the parent. Ambiguous evidence: `RECOVERY_REQUIRED`, preserve
/// everything.
pub(crate) fn recover(
    ctx: &OpContext,
    record: JournalRecord,
    password: Option<&Secret>,
    decision: RecoveryDecision,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    let _local_lock = ctx.journal.lock_conversion()?;
    // Reload after acquiring the lock. A simultaneous recovery may have finished first.
    let record = ctx.journal.load(record.operation_id)?;
    let paths = ConversionPaths::new(&record)?;
    let op = record.operation_id;
    if !exists(&record.parent)? {
        return Err(LwError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "the folder this protect ran in, {}, isn't there any more. If it's on a share, reconnect it. If it \
                 was renamed or moved, rename it back, or run lockwell recover-claim with its new path and confirm: \
                 when it's on the same disk, that points this operation at it. Then run lockwell recover {op} again",
                record.parent.display()
            ),
        ));
    }
    check_directory_chain(&record.parent)?;
    let package = paths.package;
    let final_layout = PackageLayout::new(&record.parent, package);
    let staging = StagingLayout::new(&record.parent, op);
    cancel.check()?;
    if !exists(&final_layout.package_dir)? {
        if decision == RecoveryDecision::RollForward {
            return Err(needs_recovery("conversion has not promoted the package, so recover the original first"));
        }
        let kept = rollback(ctx, &record, &paths, password, progress, cancel)?;
        let mut message = format!("Original {} is at {}", noun(paths.kind), paths.source.display());
        if let Some(kept) = kept {
            message.push_str(&format!(
                ". It changed during the protect, so Lockwell also kept the encrypted copy it had made of it, at {}. \
                 It opens with the password you chose",
                kept.display()
            ));
        }
        return Ok(RecoveryOutcome { operation_id: op, state: ItemState::Unprotected, message });
    }
    let source_occupied = exists(&paths.source)?;
    let retired_present = exists(&paths.retired)?;
    // The original's file ID alone proves nothing: ext4 and XFS give a freed inode number to
    // the next new file or folder at once. So the contents at the source name must be the
    // verified original too before they're called the original.
    let same_id = source_occupied
        && !retired_present
        && record.original_file_id.is_some()
        && source_file_id(paths.kind, &paths.source)? == record.original_file_id;
    if same_id
        && matches!(record.phase.as_str(), "promoting" | "promoted" | "published")
        && !exists(&staging.staging_dir)?
        && holds_verified_original(ctx, &record, paths.kind, &paths.source, progress, cancel)? == SourceCheck::Matches
    {
        return keep_original_back(ctx, record, &paths, &final_layout, decision);
    }
    if decision == RecoveryDecision::RollBack || exists(&staging.staging_dir)? {
        return Err(needs_recovery("the package was promoted or both package candidates exist. All data was kept"));
    }
    // Finish around the occupied source name only when there's no retired tree left to clean.
    let was_cleaning = record.phase == "cleaning";
    let leave_source = source_occupied && !retired_present;
    if !leave_source {
        require_absent(&paths.source)?;
    }
    check_directory_chain(&final_layout.coordination_dir)?;
    let marker = coordination::read_txn_marker(&final_layout.coordination_dir)?;
    if marker.is_none() && record.phase != "complete" {
        // The journal and the marker always go together from here on, so someone cleared it: the
        // guided recovery on another computer, which thought this one was gone. The item may have
        // been used and changed there since, so nothing here may be deleted or verified against it.
        clear_conversion_claim(&paths.conversion_dir, &record)?;
        ctx.journal.complete(op)?;
        let original = if retired_present {
            format!(
                ". The original {} is still at {}, unencrypted. Compare it with the protected item before you delete it",
                noun(paths.kind),
                paths.retired.display()
            )
        } else {
            String::new()
        };
        return Ok(RecoveryOutcome {
            operation_id: op,
            state: ItemState::Locked,
            message: format!("{}{original}", crate::maintenance::CLEARED_ELSEWHERE),
        });
    }
    let id = record.engine_vault_id.ok_or_else(|| needs_recovery("journal has no verified vault ID"))?;
    let descriptor = Descriptor::new(paths.kind, package, id);
    let delete = record.delete_original.ok_or_else(|| needs_recovery("journal has no cleanup policy"))?;
    let mut tx = Tx::resume(ctx, record, Some(final_layout.coordination_dir.clone()));
    // The retired original wasn't where the conversion left it, and Lockwell didn't remove it.
    let mut original_gone = false;
    // What the cleanup kept of the retired original, and why, for the message.
    let mut kept_note = None;
    // What's at the source name is proven to be part of the verified original.
    let mut source_is_original = false;
    if tx.record().phase != "complete" {
        require_marker(marker.as_ref(), tx.record())?;
        let password = password.ok_or_else(|| needs_recovery("enter the vault password to resume conversion"))?;
        let mut engine = ctx.engines.spawn()?;
        let tree = read_vault(engine.as_mut(), &final_layout.vault_dir, password, id, progress, cancel)?;
        engine.shutdown()?;
        let expected = original_from_vault(paths.kind, tx.record(), &check_recovery_tree(tx.record(), &tree)?)?;
        if leave_source && same_id && was_cleaning {
            // Only for the message: it's left in place either way.
            source_is_original =
                unchanged_original_for_compare(ctx, paths.kind, &paths.source, &expected, progress, cancel)?;
        }
        // From here the vault is proven to hold the whole verified original, so nothing
        // depends on the retired original any more.
        let blocked = |error| cleanup_blocked(ctx, paths.kind, &paths.retired, op, error);
        let remaining = if exists(&paths.retired)? {
            if delete {
                // What changed since it was copied, is new or can't be read is kept, never
                // deleted. After a cleanup that stopped, entries it took are missing.
                Some(cleanup::plan(ctx, paths.kind, &paths.retired, &expected, progress, cancel).map_err(blocked)?)
            } else {
                // Kept for the user, never deleted: it may already have changed.
                check_original_path(paths.kind, &paths.retired)?;
                None
            }
        } else {
            // Gone before Lockwell's own cleanup removed it: the user checked the encrypted
            // copy and deleted it, as the recovery runbook allows, or moved it. There's
            // nothing left to delete, so the conversion can finish.
            original_gone = !(delete && tx.record().phase == "cleaning");
            None
        };
        if !exists(&paths.launcher)? {
            lockwell_descriptor::publish(&tx.record().parent, &paths.stem, &descriptor, op)?;
        }
        load_expected(&paths.launcher, &descriptor)?;
        if let Some(plan) = remaining {
            cancel.check()?;
            let commit = CancelToken::new();
            let kept = clean_up(ctx, paths.kind, &paths.retired, &expected, plan, &mut tx, progress, &commit)
                .map_err(blocked)?;
            if let Some((kept, removed)) = kept {
                // Journaled with `complete`, so a recovery that stops after it accepts it.
                tx.record_mut().original_kept = Some(true);
                kept_note = Some(kept.describe(paths.kind, &paths.retired, removed > 0, was_cleaning));
            }
        }
        if !leave_source {
            require_absent(&paths.source)?;
        }
        tx.phase("complete")?;
    } else {
        if marker.is_some() {
            require_marker(marker.as_ref(), tx.record())?;
        }
        load_expected(&paths.launcher, &descriptor)?;
        let retired_left = exists(&paths.retired)?;
        if !delete {
            original_gone = !retired_left;
        } else if retired_left {
            // The cleanup kept it, or part of it, on purpose: it changed after it was copied or
            // couldn't be read. Or it was put there since, by a build that didn't journal why.
            // Either way it's never deleted here, and the conversion is finished.
            let retired = paths.retired.display();
            kept_note = Some(if tx.record().original_kept == Some(true) {
                format!(
                    "Lockwell kept what of the original changed after it copied it, or couldn't be read, at \
                     {retired}. It isn't encrypted, and it may be the only copy of your newest changes. Compare it \
                     with the protected item before you delete anything"
                )
            } else {
                format!(
                    "Something is at {retired}, where the original was kept during the protect, and Lockwell \
                     left it alone. It may be unencrypted. Check it, then delete it yourself"
                )
            });
        }
    }
    clear_conversion_claim(&paths.conversion_dir, tx.record())?;
    tx.finish()?;
    let protected = format!("Protected {} is at {}", noun(paths.kind), paths.launcher.display());
    let (state, message) = if leave_source {
        let source = paths.source.display();
        let what = if source_is_original {
            format!(
                "Lockwell left the unencrypted {} at {source} in place. It may be incomplete because cleanup had started",
                noun(paths.kind)
            )
        } else {
            format!("Lockwell left the contents at {source} in place. They may contain separate unencrypted data")
        };
        (ItemState::Locked, format!("{protected}. {what}"))
    } else if let Some(note) = kept_note {
        (ItemState::Locked, format!("{protected}. {note}"))
    } else if original_gone {
        let note = format!(
            "The original was no longer at {}, so Lockwell deleted nothing. If you moved it, that copy isn't encrypted",
            paths.retired.display()
        );
        (ItemState::Locked, format!("{protected}. {note}"))
    } else if delete {
        (ItemState::Locked, protected)
    } else {
        (
            ItemState::Unprotected,
            format!("Encrypted copy created. Original still exists at {}", paths.retired.display()),
        )
    };
    Ok(RecoveryOutcome { operation_id: op, state, message })
}

/// The package was promoted, then the original came back under its own name and nothing
/// is at the retired name: the user renamed the retired original back, as recovery runbook
/// section 4.2 says for a conversion that didn't publish its launcher or doesn't open.
/// Cleanup never started (the phase is before `cleaning`), and the caller found the
/// original's file ID and the verified contents at the source name, so it's the original,
/// whole, and the package holds an encrypted copy of it.
///
/// Lockwell keeps both and deletes nothing: not the user's original, and not the package,
/// which may still be the only complete copy if the user changed the original since. It
/// clears this conversion's marker in the package, its claim on the parent and its journal
/// record, and says what's left. `--finish` (RollForward) is refused: the
/// conversion can't be completed with the original back in place.
fn keep_original_back(
    ctx: &OpContext,
    record: JournalRecord,
    paths: &ConversionPaths,
    layout: &PackageLayout,
    decision: RecoveryDecision,
) -> LwResult<RecoveryOutcome> {
    if decision == RecoveryDecision::RollForward {
        return Err(needs_recovery(
            "the original is back at its own name, so the conversion can't be finished. Run recover without \
             --finish to keep the original and stop the conversion",
        ));
    }
    check_original_path(paths.kind, &paths.source)?;
    check_directory_chain(&layout.package_dir)?;
    let marker_dir = if exists(&layout.coordination_dir)? {
        check_directory_chain(&layout.coordination_dir)?;
        if let Some(marker) = coordination::read_txn_marker(&layout.coordination_dir)? {
            require_marker(Some(&marker), &record)?;
        }
        Some(layout.coordination_dir.clone())
    } else {
        None
    };
    let launcher = exists(&paths.launcher)?.then(|| paths.launcher.clone());
    let op = record.operation_id;
    clear_conversion_claim(&paths.conversion_dir, &record)?;
    Tx::resume(ctx, record, marker_dir).finish()?;
    tracing::warn!(
        package = %lockwell_core::layout::path_tag(&layout.package_dir),
        "a conversion was stopped because its original was renamed back. Its encrypted copy was kept"
    );
    let kept = match &launcher {
        None => format!(
            "The conversion stopped before its launcher was published, so the encrypted copy at {} isn't used by \
             anything",
            layout.package_dir.display()
        ),
        Some(launcher) => format!(
            "The encrypted copy at {} and its launcher {} were kept",
            layout.package_dir.display(),
            launcher.display()
        ),
    };
    Ok(RecoveryOutcome {
        operation_id: op,
        state: ItemState::Unprotected,
        message: format!(
            "Original {noun} is at {source}. {kept}. Nothing was deleted",
            noun = noun(paths.kind),
            source = paths.source.display(),
        ),
    })
}

/// Where a protect stopped, for the pending list: which item, in words a user knows, and
/// whether recovery may need the password. The phase is reported on its own.
pub(crate) fn describe(record: &JournalRecord) -> (String, bool) {
    // Rolling back a retired original needs no password: the journaled digest proves it. Only
    // a file journaled by a build that recorded no digest of its own needs the vault.
    let old_file_journal = record.item_kind == Some(ItemKind::File) && record.original_file_digest.is_none();
    let needs_password = matches!(record.phase.as_str(), "promoting" | "promoted" | "published" | "cleaning")
        || old_file_journal && matches!(record.phase.as_str(), "retiring" | "retired");
    (crate::recovery::interrupted(record), needs_password)
}

fn noun(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Directory => "folder",
        ItemKind::File => "file",
    }
}

struct ConversionPaths {
    kind: ItemKind,
    source: PathBuf,
    retired: PathBuf,
    launcher: PathBuf,
    conversion_dir: PathBuf,
    package: PackageId,
    stem: String,
}

impl ConversionPaths {
    fn new(record: &JournalRecord) -> LwResult<Self> {
        let missing = || needs_recovery("conversion journal has invalid or missing paths");
        let kind = record.item_kind.ok_or_else(missing)?;
        let source = record.source_name.as_deref().ok_or_else(missing)?;
        let launcher = record.launcher_name.as_deref().ok_or_else(missing)?;
        let retired = retired_name(source, record.operation_id);
        let package = record.package_id.ok_or_else(missing)?;
        let stage = staging_dir_name(record.operation_id);
        let classified = lockwell_descriptor::classify(&record.in_parent(launcher)?)?;
        if record.retired_name.as_deref() != Some(&retired)
            || record.staging_name.as_deref() != Some(&stage)
            || classified.kind != kind
            || lockwell_storage::names::check_portable_name(source).is_err()
            || lockwell_core::layout::is_reserved_name(source)
        {
            return Err(missing());
        }
        Ok(Self {
            kind,
            source: record.in_parent(source)?,
            retired: record.in_parent(&retired)?,
            launcher: classified.path,
            conversion_dir: PackageLayout::new(&record.parent, package).data_root.join(CONVERSION_COORDINATION),
            package,
            stem: classified.display_name,
        })
    }
}

/// Undo a conversion that hadn't promoted its package: put the retired original back
/// (no-replace, whatever it holds now), then remove the staging folder once the original is
/// proven to be the verified one by the digest journaled before it was retired. Only a
/// staging folder this journal record proves is its own is removed: it carries the operation
/// ID in its name, and either this conversion's marker or no data at all. The conversion's
/// claim on the parent isn't needed for that, so a claim that's gone or damaged doesn't stop
/// it ([`clear_conversion_claim`]).
///
/// An original that changed during the protect, or something else at its name, doesn't stop
/// the rollback: the verified staging copy is kept and its path returned, and the rest
/// finishes as usual.
fn rollback(
    ctx: &OpContext,
    record: &JournalRecord,
    paths: &ConversionPaths,
    password: Option<&Secret>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Option<PathBuf>> {
    if !matches!(
        record.phase.as_str(),
        "validated" | "claimed" | "staged" | "copying" | "retiring" | "retired" | "promoting"
    ) {
        return Err(needs_recovery("the conversion passed the rollback boundary"));
    }
    let final_layout = PackageLayout::new(&record.parent, paths.package);
    let staging = StagingLayout::new(&record.parent, record.operation_id);
    check_directory_chain(&record.parent)?;
    if exists(&staging.data_root)? {
        check_directory_chain(&staging.data_root)?;
    }
    if exists(&final_layout.package_dir)? {
        return Err(needs_recovery("a final package exists"));
    }
    let has_stage = exists(&staging.staging_dir)?;
    let has_retired = exists(&paths.retired)?;
    let source_exists = exists(&paths.source)?;
    if has_retired == source_exists {
        return Err(needs_recovery("expected exactly one original folder candidate"));
    }
    // A staging folder without this conversion's marker is removed only when it holds no
    // data: it was created and the process stopped before the marker was written, or an
    // earlier rollback was interrupted after removing everything but empty folders.
    let mut unmarked_stage = false;
    if has_stage {
        check_directory_chain(&staging.staging_dir)?;
        let marker = if exists(&staging.coordination_dir)? {
            check_directory_chain(&staging.coordination_dir)?;
            coordination::read_txn_marker(&staging.coordination_dir)?
        } else {
            None
        };
        if marker.is_some() {
            require_marker(marker.as_ref(), record)?;
        } else {
            // The reminder isn't data the user could lose: it's a copy of what they typed.
            let allowed = [
                staging.coordination_dir.join(temp_name(TXN_MARKER_FILE, record.operation_id)),
                staging.staging_dir.join(REMINDER_FILE),
                staging.staging_dir.join(temp_name(REMINDER_FILE, record.operation_id)),
            ];
            if !holds_no_data(&staging.staging_dir, &allowed)? {
                return Err(needs_recovery("the staging folder holds data but not this conversion's marker"));
            }
            unmarked_stage = true;
        }
    }
    if has_retired {
        if !has_stage || unmarked_stage || !matches!(record.phase.as_str(), "retiring" | "retired" | "promoting") {
            return Err(needs_recovery("only a retired original remains and its provenance is uncertain"));
        }
        // Renaming it back deletes nothing and replaces nothing, so it doesn't wait for a
        // check: changed or not (Finder's .DS_Store, a program that still had a file open),
        // it's the user's original. Whether the staging copy may go is decided below.
        check_original_path(paths.kind, &paths.retired)?;
        rename(&paths.retired, &paths.source)?;
    }
    check_original_path(paths.kind, &paths.source)?;
    // Once the original was verified (the digest is journaled before it's retired), the
    // verified staging copy is only discarded when the plaintext at the source name still
    // matches it. A name might have reappeared after retirement, even with the original file
    // ID, and the original might have changed. Otherwise the staging copy is kept, and the
    // rollback still finishes, so nothing is left blocking the folder.
    let mut keep_stage = false;
    if has_stage && !unmarked_stage && record.verified_tree_digest.is_some() && exists(&staging.vault_dir)? {
        keep_stage = match holds_verified_original(ctx, record, paths.kind, &paths.source, progress, cancel)? {
            SourceCheck::Matches => false,
            SourceCheck::Differs => true,
            SourceCheck::NeedsVault(digest) => {
                // Older file journals only recorded the digest of the encrypted tree.
                let password =
                    password.ok_or_else(|| needs_recovery("enter the vault password to verify the original file"))?;
                let id = record.engine_vault_id.ok_or_else(|| needs_recovery("journal has no verified vault ID"))?;
                let mut engine = ctx.engines.spawn()?;
                let tree = read_vault(engine.as_mut(), &staging.vault_dir, password, id, progress, cancel)?;
                engine.shutdown()?;
                original_from_vault(paths.kind, record, &check_recovery_tree(record, &tree)?)? != Original::File(digest)
            }
        };
    }
    if keep_stage {
        tracing::warn!(
            stage = %lockwell_core::layout::path_tag(&staging.staging_dir),
            "a protect was rolled back, but its original changed, so its verified encrypted copy was kept"
        );
    } else if has_stage {
        // The vault first and the marker last, so an interrupted removal leaves a staging
        // folder that still has its marker or holds no data, and rollback can run again.
        if !unmarked_stage && exists(&staging.vault_dir)? {
            remove_app_owned_tree(&staging.vault_dir)?;
        }
        for reminder in [
            staging.staging_dir.join(REMINDER_FILE),
            staging.staging_dir.join(temp_name(REMINDER_FILE, record.operation_id)),
        ] {
            match fsx::remove_file_nofollow(&reminder) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(write_error(ErrorCode::WriteOutcomeUnknown, "removing staging", &error)),
            }
        }
        remove_app_owned_tree(&staging.staging_dir)?;
    }
    clear_conversion_claim(&paths.conversion_dir, record)?;
    ctx.journal.complete(record.operation_id)?;
    Ok(keep_stage.then(|| staging.staging_dir.clone()))
}

fn require_marker(marker: Option<&TxnMarker>, record: &JournalRecord) -> LwResult<()> {
    if marker.is_some_and(|marker| {
        marker.operation_id == record.operation_id
            && marker.package_id == record.package_id
            && marker.kind == record.kind
    }) {
        Ok(())
    } else {
        Err(needs_recovery("the package does not have this conversion's marker"))
    }
}

/// True when `status` is this conversion's claim on the parent. The token proves it. A record
/// without a token stopped between taking the claim and journaling its token (phase
/// `claimed` journals it): then the claim's operation ID, which only this conversion uses, is
/// the proof.
fn is_own_conversion_claim(status: &ClaimStatus, record: &JournalRecord) -> bool {
    matches!(status, ClaimStatus::Held(info)
        if info.purpose == ClaimPurpose::Conversion
        && info.operation_id == Some(record.operation_id)
        && record.claim_token.as_ref().is_none_or(|token| token.ct_eq(&info.token)))
}

/// The conversion claim of this parent couldn't be taken. When another protect holds it
/// (`ITEM_BUSY`), say so instead of calling the item busy, and when its record is missing or
/// damaged, so that no conversion can ever match it, how to clear it.
fn conversion_busy(dir: &Path, error: LwError) -> LwError {
    if error.code != ErrorCode::ItemBusy {
        return error;
    }
    match coordination::inspect(dir) {
        Ok(ClaimStatus::Held(info)) => LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "another protect is running in this folder ({}). If it stopped, finish it with lockwell pending and \
                 lockwell recover on that computer. If no computer lists it, clear the claim with lockwell \
                 recover-claim and this folder",
                ClaimStatus::Held(info).describe()
            ),
        ),
        Ok(ClaimStatus::Incomplete | ClaimStatus::Unreadable(_)) => LwError::new(
            ErrorCode::ItemBusy,
            "another protect is running in this folder, or one stopped while it was starting and left a claim \
             without a readable record. If no Lockwell device is protecting anything in this folder, clear it with \
             lockwell recover-claim and this folder",
        ),
        _ => error,
    }
}

/// Release this conversion's claim on the parent, if it still holds it. Recovery doesn't
/// need the claim to be its own: every folder it removes or renames carries this
/// conversion's operation ID and is checked against the journal and the verified vault
/// first, and nothing it does replaces anything. So a claim that's free, another
/// conversion's, or a folder without a readable record (a protect that stopped while
/// taking it, or a record damaged since) is left alone. The last kind is cleared with
/// `lockwell recover-claim <folder>` ([`crate::stale_claim::clear_stale_conversion_claim`]).
fn clear_conversion_claim(dir: &Path, record: &JournalRecord) -> LwResult<()> {
    if exists(dir)? {
        check_directory_chain(dir)?;
    }
    let observed = coordination::inspect(dir)?;
    if is_own_conversion_claim(&observed, record) {
        coordination::clear_stale(dir, &observed)?;
    } else if !observed.is_free() {
        tracing::info!(
            dir = %lockwell_core::layout::path_tag(dir),
            "a conversion claim that isn't this operation's was left in place"
        );
    }
    Ok(())
}

fn create_dir(path: &Path) -> LwResult<()> {
    fsx::create_dir_exclusive(path)
        .map_err(|e| write_error(ErrorCode::Internal, "creating conversion directory", &e))?;
    sync_parent(path)
}

fn ensure_data_root(path: &Path) -> LwResult<()> {
    coordination::ensure_coordination_dir(path)
}

pub(crate) fn rename(from: &Path, to: &Path) -> LwResult<()> {
    fsx::rename_no_replace(from, to)
        .map_err(|e| write_error(ErrorCode::WriteOutcomeUnknown, "renaming a conversion directory", &e))?;
    sync_parent(to)
}

fn sync_parent(path: &Path) -> LwResult<()> {
    let parent = path.parent().ok_or_else(|| LwError::internal("missing conversion directory parent"))?;
    fsx::sync_dir(parent).map_err(|e| write_error(ErrorCode::WriteOutcomeUnknown, "syncing conversion directory", &e))
}

pub(crate) fn authenticate(
    engine: &mut dyn VaultEngine,
    dir: &Path,
    password: &Secret,
    expected: EngineVaultId,
) -> LwResult<VaultHandle> {
    check_directory_chain(dir)?;
    let handle = engine.authenticate(dir, password)?;
    if handle.engine_vault_id() != expected {
        engine.close(handle)?;
        return Err(LwError::new(
            ErrorCode::VaultIdMismatch,
            "authenticated vault ID differs from the expected vault ID",
        ));
    }
    Ok(handle)
}

/// Authenticate, list the vault with hashes and close it. Also refuses a vault whose storage
/// holds items the listing doesn't show ([`require_no_hidden_items`]), so a tree read here is
/// the whole vault: every check that decides whether to delete an original or a package
/// reads the vault this way.
pub(crate) fn read_vault(
    engine: &mut dyn VaultEngine,
    dir: &Path,
    password: &Secret,
    id: EngineVaultId,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Vec<TreeEntry>> {
    let handle = authenticate(engine, dir, password, id)?;
    let mut entries = Vec::new();
    let mut read = engine.list_tree(&handle, true, &mut |entry| entries.push(entry), progress, cancel).map(drop);
    if read.is_ok() {
        read = require_no_hidden_items(engine, &handle, cancel);
    }
    let closed = engine.close(handle);
    read?;
    closed?;
    Ok(entries)
}

fn load_expected(path: &Path, expected: &Descriptor) -> LwResult<lockwell_descriptor::ResolvedPackage> {
    let resolved = lockwell_descriptor::load(path)?;
    if &resolved.descriptor != expected || !resolved.coordination_present {
        return Err(needs_recovery("launcher or package differs from the verified conversion"));
    }
    Ok(resolved)
}

pub(crate) fn snapshot(
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, Expected>> {
    expected_from_inventory(inventory, &hash_inventory_files(inventory, progress, cancel)?)
}

fn check_recovery_tree(record: &JournalRecord, tree: &[TreeEntry]) -> LwResult<BTreeMap<String, Expected>> {
    let expected = expected_from_entries(tree)?;
    if record.verified_tree_digest.as_deref() != Some(tree_digest(&expected).as_str()) {
        return Err(needs_recovery("the encrypted tree does not match the verified conversion"));
    }
    Ok(expected)
}

pub(crate) fn tree_digest(tree: &BTreeMap<String, Expected>) -> String {
    let mut hash = Sha256::new();
    hash.update(b"Lockwell verified tree v1\0");
    for (path, entry) in tree {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        match entry {
            Expected::Dir => hash.update([0]),
            Expected::File(file) => {
                hash.update([1]);
                hash.update(file.size.to_be_bytes());
                hash.update(file.sha256);
            }
        }
    }
    hex::encode(hash.finalize())
}

fn source_file_id(kind: ItemKind, path: &Path) -> LwResult<Option<(u64, u128)>> {
    let expected = match kind {
        ItemKind::Directory => fsx::EntryType::Dir,
        ItemKind::File => fsx::EntryType::File,
    };
    match fsx::lstat(path) {
        Ok(info) if info.entry_type == expected => Ok(info.file_id),
        Ok(_) => Ok(None),
        Err(error) => Err(fsx::map_io_error(ErrorCode::SourceChanged, "checking the original's identity", &error)),
    }
}

/// The verified content of an original, as it must be found again before it's retired,
/// put back or deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Original {
    /// A folder's tree, keyed like the vault.
    Tree(BTreeMap<String, Expected>),
    /// A file's size and SHA-256.
    File(FileDigest),
}

/// Scan the original folder or file at `path` (no links followed, blocking issues refused)
/// for a check that deletes nothing: an entry this account can't delete doesn't block
/// ([`inventory_for_compare`]). Before a deletion, [`cleanup::plan`] scans it.
fn scan_original_for_compare(
    ctx: &OpContext,
    kind: ItemKind,
    path: &Path,
    cancel: &CancelToken,
) -> LwResult<Inventory> {
    inventory_for_compare(scan_report(ctx, kind, path, cancel)?)
}

fn scan_report(ctx: &OpContext, kind: ItemKind, path: &Path, cancel: &CancelToken) -> LwResult<ScanReport> {
    match kind {
        ItemKind::Directory => scan_tree(path, &ctx.scan_policy, cancel),
        ItemKind::File => scan_file(path, &ctx.scan_policy, cancel),
    }
}

/// Cleanup of the retired original at `retired` can't go on because this account isn't
/// allowed to delete something in it (EPERM or EACCES): a file locked in Finder, an
/// immutable or append-only file, a folder this account can't change. `error` is what the
/// scan before the deletion, or the deletion itself, reported.
///
/// The new error names each entry in the way by its path relative to the retired original
/// (the user's own plaintext, on their own storage), says how to fix it, and to run
/// recovery again. Recovery then picks up where the cleanup stopped: it checks what's left
/// against the encrypted copy and deletes it. A fresh scan names the entries. When it finds
/// none (Windows permissions, for example) and the deletion was refused, the storage's own
/// detail names the entry and the fix is for the platform. `PLAINTEXT_CLEANUP_INCOMPLETE`:
/// the encrypted copy is complete, and some or all of the original is still there. Any
/// other error is returned unchanged.
fn cleanup_blocked(ctx: &OpContext, kind: ItemKind, retired: &Path, op: OperationId, error: LwError) -> LwError {
    if !matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::PlaintextCleanupIncomplete) {
        return error;
    }
    let blockers: Vec<String> = match scan_report(ctx, kind, retired, &CancelToken::new()) {
        Ok(report) => report
            .blocking
            .iter()
            .filter(|issue| matches!(issue, ScanIssue::CantDelete { .. }))
            .map(ToString::to_string)
            .collect(),
        Err(_) => Vec::new(),
    };
    // The storage crate describes a refused deletion with the error's kind.
    let refused = error.message.contains("PermissionDenied");
    let what = if !blockers.is_empty() {
        let shown: Vec<&str> = blockers.iter().take(5).map(String::as_str).collect();
        let more = blockers.len().saturating_sub(shown.len());
        let more = if more > 0 {
            format!(", and {more} more")
        } else {
            String::new()
        };
        format!("Lockwell isn't allowed to delete everything in it: {}{more}", shown.join(", "))
    } else if refused {
        format!("Lockwell wasn't allowed to delete something in it ({}). {}", error.message, PLATFORM_DELETE_FIX)
    } else {
        return error;
    };
    LwError::new(
        ErrorCode::PlaintextCleanupIncomplete,
        format!(
            "the encrypted copy is complete, but the unencrypted original at {} is still there. {what}. Fix that, \
             then run lockwell recover {op} --with-password again: it carries on where the cleanup stopped",
            retired.display()
        ),
    )
}

/// How to let this account delete an entry, for a refused deletion the scan can't explain.
#[cfg(target_os = "macos")]
const PLATFORM_DELETE_FIX: &str = "If it's locked, untick Locked in its Get Info window or run chflags nouchg on it. \
     Also check that your account may change the folder it's in";
#[cfg(all(unix, not(target_os = "macos")))]
const PLATFORM_DELETE_FIX: &str = "If it's immutable or append-only, an administrator can clear that with chattr -i \
     or chattr -a. Also check that your account may change the folder it's in";
#[cfg(windows)]
const PLATFORM_DELETE_FIX: &str = "Check in its Properties that it isn't read-only, and on its Security tab that your \
     account may delete it";

/// Hash what `inventory` holds. A file inventory must hold exactly 1 file.
fn snapshot_original(
    kind: ItemKind,
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Original> {
    match kind {
        ItemKind::Directory => Ok(Original::Tree(snapshot(inventory, progress, cancel)?)),
        ItemKind::File => {
            if inventory.entries.len() != 1 || inventory.entries[0].kind != InventoryKind::File {
                return Err(LwError::new(ErrorCode::SourceChanged, "the original is no longer a single file"));
            }
            let digests = hash_inventory_files(inventory, progress, cancel)?;
            match digests.into_values().collect::<Vec<_>>().as_slice() {
                [digest] => Ok(Original::File(*digest)),
                _ => Err(LwError::new(ErrorCode::SourceChanged, "the original is no longer a single file")),
            }
        }
    }
}

/// [`snapshot_original`] before anything is copied. A folder is only protected when no program
/// has a file or a folder in it open (`ITEM_BUSY`, Windows): its rename would fail after the
/// whole copy.
fn snapshot_unused_original(
    kind: ItemKind,
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Original> {
    match kind {
        ItemKind::Directory => {
            if let Some(rel) = first_folder_in_use(inventory, cancel)? {
                // File Explorer showing the folder itself isn't in the way, so it isn't named.
                let (which, such_as) = match rel.as_str() {
                    "." => ("the folder".to_string(), "a command prompt"),
                    rel => (format!("the folder '{rel}' in it"), "a File Explorer window or a command prompt"),
                };
                return Err(LwError::new(
                    ErrorCode::ItemBusy,
                    format!(
                        "{which} is {}, such as {such_as}. Nothing was copied",
                        lockwell_core::error::OPEN_IN_A_PROGRAM
                    ),
                ));
            }
            expected_from_inventory(inventory, &hash_unused_inventory_files(inventory, progress, cancel)?)
                .map(Original::Tree)
        }
        ItemKind::File => snapshot_original(kind, inventory, progress, cancel),
    }
}

/// `SOURCE_CHANGED` unless `inventory` still holds exactly the verified original. With
/// `partial_cleanup`, a folder may have lost entries to an interrupted cleanup (each one left
/// must still match). A file is either all there or gone.
fn check_original(
    expected: &Original,
    inventory: &Inventory,
    partial_cleanup: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<()> {
    match expected {
        Original::Tree(tree) => check_plaintext(tree, inventory, partial_cleanup, progress, cancel),
        Original::File(_) => {
            if &snapshot_original(ItemKind::File, inventory, progress, cancel)? != expected {
                return Err(LwError::new(
                    ErrorCode::SourceChanged,
                    "the original file differs from the verified encrypted copy",
                ));
            }
            Ok(())
        }
    }
}

/// An error that says nothing about the data, only that it can't be looked at right now.
/// Anything else a scan or a comparison refuses is the data differing from what was verified.
fn is_retryable(error: &LwError) -> bool {
    matches!(
        error.code,
        ErrorCode::NetworkUnavailable | ErrorCode::Cancelled | ErrorCode::ItemBusy | ErrorCode::WriteOutcomeUnknown
    )
}

/// Whether the plaintext at a path is the original a conversion verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceCheck {
    Matches,
    /// Different content, or something the scan refuses that the verified original didn't
    /// have (a link, an extended attribute, an entry that can't be read).
    Differs,
    /// A file journaled by a build that only recorded the digest of its encrypted tree: only
    /// the vault can tell. The file's digest.
    NeedsVault(FileDigest),
}

/// Compare the plaintext at `path` with the digest `record` journaled for the verified
/// original before it was retired. Reads no vault and needs no password. Only an error that
/// says the storage can't be read right now is returned as an error.
fn holds_verified_original(
    ctx: &OpContext,
    record: &JournalRecord,
    kind: ItemKind,
    path: &Path,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<SourceCheck> {
    let snapshot = scan_original_for_compare(ctx, kind, path, cancel)
        .and_then(|inventory| snapshot_original(kind, &inventory, progress, cancel));
    let snapshot = match snapshot {
        Ok(snapshot) => snapshot,
        Err(error) if is_retryable(&error) => return Err(error),
        Err(_) => return Ok(SourceCheck::Differs),
    };
    let matches = match snapshot {
        Original::Tree(tree) => record.verified_tree_digest.as_deref() == Some(tree_digest(&tree).as_str()),
        Original::File(digest) => match &record.original_file_digest {
            Some(expected) => *expected == hex::encode(digest.sha256),
            None => return Ok(SourceCheck::NeedsVault(digest)),
        },
    };
    Ok(if matches {
        SourceCheck::Matches
    } else {
        SourceCheck::Differs
    })
}

/// True when the plaintext at `path` is the verified original, or what's left of it after a
/// cleanup that stopped. For a message only: nothing is deleted on the strength of it.
fn unchanged_original_for_compare(
    ctx: &OpContext,
    kind: ItemKind,
    path: &Path,
    expected: &Original,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<bool> {
    let checked = scan_original_for_compare(ctx, kind, path, cancel)
        .and_then(|inventory| check_original(expected, &inventory, true, progress, cancel));
    match checked {
        Ok(()) => Ok(true),
        Err(error) if is_retryable(&error) => Err(error),
        Err(_) => Ok(false),
    }
}

/// How often a cleanup looks at the original again after something in it changed between the
/// look and the deletion.
const CLEANUP_LOOKS: usize = 3;

/// Carry out `plan` for the retired original at `retired`, whose verified content is
/// `expected`. `None` when all of it went, else what was kept and how many files and folders
/// went. The phase `cleaning` is journaled before anything is deleted.
///
/// A whole removal stops before its first deletion when anything was touched since the plan
/// was made, even when only an indexer changed an attribute. Then the original is read again
/// and a new plan is made: an unchanged one still goes, and what really changed is kept.
#[allow(clippy::too_many_arguments)]
fn clean_up(
    ctx: &OpContext,
    kind: ItemKind,
    retired: &Path,
    expected: &Original,
    mut plan: Cleanup,
    tx: &mut Tx<'_>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Option<(cleanup::Kept, u64)>> {
    let mut looks = 1;
    loop {
        let inventory = match plan {
            Cleanup::Nothing(kept) => return Ok(Some((kept, 0))),
            Cleanup::Part(part) => {
                tx.phase("cleaning")?;
                return part.remove(ctx, retired, cancel).map(Some);
            }
            Cleanup::All(inventory) => inventory,
        };
        tx.phase("cleaning")?;
        match remove_original(ctx, kind, retired, &inventory, cancel) {
            Ok(()) => {
                require_absent(retired)?;
                return Ok(None);
            }
            // Nothing was deleted: this code is only for a change found before that.
            Err(error) if error.code == ErrorCode::SourceChanged && looks < CLEANUP_LOOKS => {
                tracing::info!("a retired original was touched before its cleanup, so it's checked again");
                looks += 1;
                plan = cleanup::plan(ctx, kind, retired, expected, progress, cancel)?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Rename the original to its retired name. Windows refuses to rename a folder while any
/// program has a file or a folder in it open, and calls that access denied. The scan already
/// checked that this account may rename it, so the error says what's really in the way.
fn retire(kind: ItemKind, paths: &ConversionPaths) -> LwResult<()> {
    match fsx::rename_no_replace(&paths.source, &paths.retired) {
        Err(error) if cfg!(windows) && error.kind() == std::io::ErrorKind::PermissionDenied => Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "something in the {} is {}, so Windows doesn't let Lockwell move it aside: a file, a File Explorer \
                 window or a command prompt in it",
                noun(kind),
                lockwell_core::error::OPEN_IN_A_PROGRAM
            ),
        )),
        Err(error) => Err(write_error(ErrorCode::WriteOutcomeUnknown, "renaming a conversion directory", &error)),
        Ok(()) => sync_parent(&paths.retired),
    }
}

/// `SOURCE_CHANGED` unless `after`, scanned under the retired name, is what `before` was under
/// its own name: the same entries with the same sizes, times and file IDs. Reads no content.
fn require_same_original(kind: ItemKind, before: &Inventory, after: &Inventory) -> LwResult<()> {
    let same = match (kind, before.entries.as_slice(), after.entries.as_slice()) {
        (ItemKind::Directory, _, _) => diff_inventories(before, after).is_empty(),
        // A single file's entry has the file's name, which the rename changed.
        (ItemKind::File, [a], [b]) => {
            (a.kind, a.size, a.modified) == (b.kind, b.size, b.modified)
                && (a.file_id.is_none() || b.file_id.is_none() || a.file_id == b.file_id)
        }
        (ItemKind::File, _, _) => false,
    };
    if same {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::SourceChanged, "the original changed while it was being moved aside"))
    }
}

/// Remove the verified original at `path` (no links followed, nothing that changed).
fn remove_original(
    ctx: &OpContext,
    kind: ItemKind,
    path: &Path,
    inventory: &Inventory,
    cancel: &CancelToken,
) -> LwResult<()> {
    match kind {
        ItemKind::Directory => remove_tree_verified(path, inventory, &ctx.scan_policy, cancel).map(|_| ()),
        ItemKind::File => remove_file_verified(path, inventory, &ctx.scan_policy, cancel).map(|_| ()),
    }
}

/// `PATH_UNSAFE` unless `path` is a real folder (or a regular file, for a file) below real
/// folders, checked without following links.
fn check_original_path(kind: ItemKind, path: &Path) -> LwResult<()> {
    match kind {
        ItemKind::Directory => check_directory_chain(path),
        ItemKind::File => {
            let parent = path.parent().ok_or_else(|| LwError::internal("missing original file parent"))?;
            check_directory_chain(parent)?;
            fsx::ensure_regular_file(path).map(|_| ())
        }
    }
}

/// The vault a conversion must produce: the folder's tree, or for a file `content/`,
/// `content/<name>` with the file's size and hash, `.lockwell/` and `.lockwell/item.json`
/// with the exact metadata bytes.
fn expected_vault(baseline: &Original, item: Option<&(FileItem, String)>) -> LwResult<BTreeMap<String, Expected>> {
    match (baseline, item) {
        (Original::Tree(tree), None) => Ok(tree.clone()),
        (Original::File(digest), Some((item, json))) => {
            let metadata = FileDigest { size: json.len() as u64, sha256: Sha256::digest(json.as_bytes()).into() };
            Ok(BTreeMap::from([
                (FILE_CONTENT_DIR.to_string(), Expected::Dir),
                (item.content_path(), Expected::File(*digest)),
                (METADATA_DIR.to_string(), Expected::Dir),
                (ITEM_METADATA_PATH.to_string(), Expected::File(metadata)),
            ]))
        }
        _ => Err(LwError::internal("conversion kind and metadata disagree")),
    }
}

/// The original as the verified vault holds it. For a file: the entry
/// `content/<original name>`, which the journal names.
fn original_from_vault(
    kind: ItemKind,
    record: &JournalRecord,
    vault: &BTreeMap<String, Expected>,
) -> LwResult<Original> {
    match kind {
        ItemKind::Directory => Ok(Original::Tree(vault.clone())),
        ItemKind::File => {
            let name = record.source_name.as_deref().ok_or_else(|| needs_recovery("journal has no file name"))?;
            match vault.get(&content_path(&nfc(name))) {
                Some(Expected::File(digest)) => Ok(Original::File(*digest)),
                _ => Err(needs_recovery("the encrypted package doesn't hold the verified file")),
            }
        }
    }
}

fn check_plaintext(
    expected: &BTreeMap<String, Expected>,
    inventory: &Inventory,
    partial_cleanup: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<()> {
    let actual = snapshot(inventory, progress, cancel)?;
    let matches = if partial_cleanup {
        actual.iter().all(|(path, entry)| expected.get(path) == Some(entry))
    } else {
        &actual == expected
    };
    if !matches {
        return Err(LwError::new(ErrorCode::SourceChanged, "plaintext files differ from the verified encrypted copy"));
    }
    Ok(())
}

fn verify_timestamps(copied: &[TreeEntry], verified: &[TreeEntry]) -> LwResult<()> {
    let dates: BTreeMap<_, _> = verified.iter().map(|entry| (entry.path.as_str(), entry.mtime_ms)).collect();
    if copied.iter().any(|entry| dates.get(entry.path.as_str()) != Some(&entry.mtime_ms)) {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            "modification times differed after reopening the vault",
        ));
    }
    Ok(())
}

fn needs_recovery(message: &str) -> LwError {
    LwError::new(ErrorCode::RecoveryRequired, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    use lockwell_core::NoProgress;
    use lockwell_engine_api::{MockEngine, WorkerConfig};

    use crate::context::{EngineFactory, FakePlatform, Fault, ScriptedFaults, WorkerEngineFactory};
    use crate::journal::Journal;

    struct MockFactory;

    impl EngineFactory for MockFactory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::new()))
        }
    }

    const CRASH_FIXTURE_ROOT: &str = "LOCKWELL_TEST_CRASH_FIXTURE_ROOT";

    #[test]
    fn cancellation_before_retirement_rolls_back_verified_staging() {
        struct CancelBeforeRetire(CancelToken);
        impl crate::context::FaultInjector for CancelBeforeRetire {
            fn at(&self, point: &str) -> Option<Fault> {
                if point == "protect:after-retiring" {
                    self.0.cancel();
                }
                None
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let (mut ctx, _, request) = fixture(tmp.path(), Arc::new(MockFactory));
        let source = request.source.clone();
        let cancel = CancelToken::new();
        ctx.faults = Arc::new(CancelBeforeRetire(cancel.clone()));
        assert_eq!(protect_folder(&ctx, request, &mut NoProgress, &cancel).unwrap_err().code, ErrorCode::Cancelled);
        assert!(ctx.journal.list().unwrap().is_empty());
        assert_eq!(fs::read(source.join("nested/content.txt")).unwrap(), b"synthetic sample bytes");
    }

    /// Audit 2026-12-15, finding 6: what was touched between the last look and the deletion is
    /// looked at again. The same content still goes, and changed content is kept, also when its
    /// size and time are the old ones.
    #[test]
    fn a_cleanup_looks_again_at_what_was_touched_meanwhile() {
        for rewritten in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let (ctx, _, request) = fixture(tmp.path(), Arc::new(MockFactory));
            let retired = request.source.clone();
            fs::write(retired.join("same.txt"), b"unchanged").unwrap();
            let (cancel, kind) = (CancelToken::new(), ItemKind::Directory);
            let inventory = scan_original_for_compare(&ctx, kind, &retired, &cancel).unwrap();
            let expected = snapshot_original(kind, &inventory, &mut NoProgress, &cancel).unwrap();
            let plan = cleanup::plan(&ctx, kind, &retired, &expected, &mut NoProgress, &cancel).unwrap();
            assert!(matches!(plan, Cleanup::All(_)));

            std::thread::sleep(std::time::Duration::from_millis(30));
            let file = retired.join("nested/content.txt");
            let time = fs::metadata(&file).unwrap().modified().unwrap();
            if rewritten {
                fs::write(&file, b"SYNTHETIC SAMPLE BYTES").unwrap();
            }
            // Setting the time back changes the change time either way.
            fs::OpenOptions::new().write(true).open(&file).unwrap().set_modified(time).unwrap();

            let record = JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "published", tmp.path());
            let mut tx = Tx::begin(&ctx, record.unwrap()).unwrap();
            let kept = clean_up(&ctx, kind, &retired, &expected, plan, &mut tx, &mut NoProgress, &cancel).unwrap();
            if rewritten {
                let (kept, removed) = kept.expect("the rewritten file is kept");
                assert_eq!(kept.changed, ["nested/content.txt"]);
                assert!(removed > 0);
                assert_eq!(fs::read(&file).unwrap(), b"SYNTHETIC SAMPLE BYTES");
                assert!(!retired.join("same.txt").exists());
            } else {
                assert_eq!(kept, None);
                assert!(!retired.exists());
            }
        }
    }

    /// Windows doesn't rename a folder while a file in it is open. That's found before the
    /// copy, and the message says what's in the way.
    #[cfg(windows)]
    #[test]
    fn an_open_file_stops_a_protect_before_anything_is_copied() {
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _, request) = fixture(tmp.path(), Arc::new(MockFactory));
        let source = request.source.clone();
        let reading = fs::File::open(source.join("nested/content.txt")).unwrap();
        let error = protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("content.txt") && error.message.contains("open in another program"), "{error}");
        assert!(ctx.journal.list().unwrap().is_empty(), "nothing is left to recover");
        assert_eq!(fs::read(source.join("nested/content.txt")).unwrap(), b"synthetic sample bytes");
        drop(reading);
    }

    /// So is a command prompt in the folder, or in one inside it. File Explorer showing the
    /// folder itself doesn't stop Windows from renaming it, so it doesn't stop a protect.
    #[cfg(windows)]
    #[test]
    fn an_open_folder_stops_a_protect_before_anything_is_copied() {
        use std::os::windows::fs::OpenOptionsExt;

        struct Shared(lockwell_engine_api::MockController);
        impl EngineFactory for Shared {
            fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
                Ok(Box::new(MockEngine::with_controller(self.0.clone())))
            }
        }

        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        // File Explorer shares everything, a command prompt doesn't share deletion.
        const EXPLORER: u32 = 7;
        const PROMPT: u32 = 3;
        for (folder, share, named) in [
            ("", PROMPT, Some("the folder is")),
            ("nested", PROMPT, Some("'nested'")),
            ("nested", EXPLORER, Some("'nested'")),
            ("", EXPLORER, None),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let engine = lockwell_engine_api::MockController::new();
            let (ctx, _, request) = fixture(tmp.path(), Arc::new(Shared(engine.clone())));
            let source = request.source.clone();
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(share)
                .custom_flags(BACKUP_SEMANTICS)
                .open(source.join(folder))
                .unwrap();
            let result = protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new());
            match named {
                Some(named) => {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
                    assert!(error.message.contains(named), "{error}");
                    assert_eq!(error.user_action(), "Close the programs that use it, then try again.");
                    assert_eq!(engine.calls("importTree"), 0, "nothing was copied");
                    assert!(ctx.journal.list().unwrap().is_empty() && source.join("nested/content.txt").exists());
                }
                None => assert!(result.is_ok(), "{result:?}"),
            }
            drop(held);
        }
    }

    struct WaitAfterPublish(PathBuf);

    impl crate::context::FaultInjector for WaitAfterPublish {
        fn at(&self, point: &str) -> Option<Fault> {
            if point == "protect:before-cleaning" {
                fs::write(&self.0, b"ready").unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
                return Some(Fault::Crash);
            }
            None
        }
    }

    #[test]
    fn conversion_crash_child() {
        let Some(root) = std::env::var_os(CRASH_FIXTURE_ROOT).map(PathBuf::from) else {
            return;
        };
        let engines = worker_factory(&root).unwrap();
        let (mut ctx, _, request) = fixture(&root, engines);
        ctx.faults = Arc::new(WaitAfterPublish(root.join("published.signal")));
        let error = protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err();
        assert!(is_injected_crash(&error));
    }

    #[test]
    fn killed_conversion_process_can_be_recovered_from_its_journal() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let tmp = tempfile::tempdir().unwrap();
        let root = fixture_path(&tmp);
        let Some(engines) = worker_factory(&root) else {
            return;
        };
        let (ctx, _, _) = fixture(&root, engines);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "protect::tests::conversion_crash_child"])
            .env(CRASH_FIXTURE_ROOT, &root)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let signal = root.join("published.signal");
        while !signal.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(25));
        }
        let killed = child.kill();
        let status = child.wait().unwrap();
        assert!(signal.exists(), "conversion child never reached the publish boundary ({status})");
        killed.unwrap();
        assert!(!status.success());
        let record = ctx.journal.list().unwrap().pop().unwrap().unwrap();
        let outcome = crate::recover(
            &ctx,
            record.operation_id,
            Some(&password()),
            RecoveryDecision::Automatic,
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(outcome.state, ItemState::Locked);
        assert!(ctx.journal.list().unwrap().is_empty());
        let item = lockwell_descriptor::load(&root.join("Fixture data.lwfolder")).unwrap();
        let mut engine = ctx.engines.spawn().unwrap();
        let entries = read_vault(
            engine.as_mut(),
            &item.layout.vault_dir,
            &password(),
            item.descriptor.engine_vault_id,
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        engine.shutdown().unwrap();
        assert!(entries.iter().any(|entry| entry.path == "nested/content.txt"
            && entry.sha256 == Some(Sha256::digest(b"synthetic sample bytes").into())));
    }

    fn fixture_path(tmp: &tempfile::TempDir) -> PathBuf {
        #[cfg(unix)]
        return fs::canonicalize(tmp.path()).unwrap();
        #[cfg(windows)]
        return lockwell_platform::long_selection_path(tmp.path()).unwrap();
    }

    fn password() -> Secret {
        Secret::from_string("test-only folder password".into())
    }

    fn fixture(root: &Path, engines: Arc<dyn EngineFactory>) -> (OpContext, Arc<ScriptedFaults>, ProtectRequest) {
        #[cfg(unix)]
        let absolute_root = fs::canonicalize(root).unwrap();
        #[cfg(unix)]
        let root = absolute_root.as_path();
        let source = root.join("Fixture data");
        fs::create_dir_all(source.join("nested/empty")).unwrap();
        fs::write(source.join("nested/content.txt"), b"synthetic sample bytes").unwrap();
        fs::write(source.join("zero.txt"), []).unwrap();
        let faults = Arc::new(ScriptedFaults::new());
        let ctx = OpContext {
            engines,
            journal: Journal::open(&root.join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&root.join("mounts"))),
            faults: faults.clone(),
            scan_policy: Default::default(),
            device_label: None,
        };
        let request = ProtectRequest {
            source,
            password: password(),
            confirmation: password(),
            original: OriginalPolicy::Delete,
            display_stem: None,
            acknowledged_quiescence: true,
            reminder: None,
        };
        (ctx, faults, request)
    }

    #[test]
    fn recovery_at_conversion_boundaries_preserves_a_verified_copy() {
        for (point, state) in [
            ("protect:after-begin", ItemState::Unprotected),
            ("protect:after-create-stage", ItemState::Unprotected),
            ("protect:after-retiring", ItemState::Unprotected),
            ("protect:before-retired", ItemState::Unprotected),
            ("protect:before-promoted", ItemState::Locked),
            ("protect:after-published", ItemState::Locked),
            ("protect:after-cleaning", ItemState::Locked),
            ("protect:before-complete", ItemState::Locked),
            ("protect:before-finish", ItemState::Locked),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (ctx, faults, request) = fixture(tmp.path(), Arc::new(MockFactory));
            let source = request.source.clone();
            faults.inject(point, Fault::Crash);
            let error = protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err();
            assert!(is_injected_crash(&error), "{point}: {error}");
            let record = ctx.journal.list().unwrap().pop().unwrap().unwrap();
            let result = crate::recover(
                &ctx,
                record.operation_id,
                Some(&password()),
                RecoveryDecision::Automatic,
                &mut NoProgress,
                &CancelToken::new(),
            )
            .unwrap_or_else(|error| panic!("{point}: {error}"));
            assert_eq!(result.state, state, "{point}");
            assert!(ctx.journal.list().unwrap().is_empty(), "{point}");
            if state == ItemState::Locked {
                assert!(!source.exists(), "{point}");
                let resolved = lockwell_descriptor::load(&tmp.path().join("Fixture data.lwfolder")).unwrap();
                let vault = &resolved.layout.vault_dir;
                assert_eq!(
                    MockEngine::stored_file(vault, "nested/content.txt").unwrap(),
                    b"synthetic sample bytes",
                    "{point}"
                );
                assert!(coordination::read_txn_marker(&resolved.layout.coordination_dir).unwrap().is_none(), "{point}");
            } else {
                assert_eq!(fs::read(source.join("nested/content.txt")).unwrap(), b"synthetic sample bytes", "{point}");
                assert!(!tmp.path().join("Fixture data.lwfolder").exists(), "{point}");
            }
        }
    }

    /// A deletion refused for a reason the scan can't name (Windows permissions, for
    /// example): the storage's detail names the entry, the platform's fix and the way back
    /// follow. A cleanup that stopped for another reason (a lost network) is left as it was.
    #[test]
    fn a_refused_deletion_the_scan_cant_explain_still_names_the_entry_and_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _, request) = fixture(tmp.path(), Arc::new(MockFactory));
        let retired = request.source;
        let op = OperationId::new_random();
        let refused = LwError::new(
            ErrorCode::PlaintextCleanupIncomplete,
            "removed 1 files and 0 folders, then stopped at 'nested/content.txt': PermissionDenied (os error 13)",
        );
        let error = cleanup_blocked(&ctx, ItemKind::Directory, &retired, op, refused);
        assert_eq!(error.code, ErrorCode::PlaintextCleanupIncomplete);
        for text in ["'nested/content.txt'", PLATFORM_DELETE_FIX, &format!("lockwell recover {op} --with-password")] {
            assert!(error.message.contains(text), "no '{text}' in {error}");
        }
        assert!(!error.message.contains(';'), "{error}");
        let lost = LwError::new(
            ErrorCode::PlaintextCleanupIncomplete,
            "removed 1 files and 0 folders, then stopped at 'zero.txt': ConnectionReset",
        );
        assert_eq!(cleanup_blocked(&ctx, ItemKind::Directory, &retired, op, lost.clone()).message, lost.message);
        let other = LwError::new(ErrorCode::SourceChanged, "changed");
        assert_eq!(cleanup_blocked(&ctx, ItemKind::Directory, &retired, op, other).code, ErrorCode::SourceChanged);
    }

    #[test]
    fn recovery_preserves_changed_plaintext_during_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, faults, request) = fixture(tmp.path(), Arc::new(MockFactory));
        faults.inject("protect:after-cleaning", Fault::Crash);
        assert!(is_injected_crash(&protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err()));
        let record = ctx.journal.list().unwrap().pop().unwrap().unwrap();
        let paths = ConversionPaths::new(&record).unwrap();
        fs::remove_file(paths.retired.join("zero.txt")).unwrap();
        let file = paths.retired.join("nested/content.txt");
        fs::write(&file, b"changed since verification").unwrap();
        // What's left of the original changed, so the change is kept, never deleted, what
        // still matches goes, and the conversion finishes.
        let outcome = crate::recover(
            &ctx,
            record.operation_id,
            Some(&password()),
            RecoveryDecision::Automatic,
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(outcome.state, ItemState::Locked);
        for text in ["Cleanup had started", "changed after Lockwell copied it", "'nested/content.txt'"] {
            assert!(outcome.message.contains(text), "no '{text}' in {}", outcome.message);
        }
        assert_eq!(fs::read(&file).unwrap(), b"changed since verification");
        assert!(!paths.retired.join("nested/empty").exists(), "what still matched was deleted");
        assert!(ctx.journal.list().unwrap().is_empty());
    }

    fn worker_factory(root: &Path) -> Option<Arc<dyn EngineFactory>> {
        if [WorkerConfig::ENV_JAVA, WorkerConfig::ENV_WORKER_JAR].iter().any(|key| std::env::var_os(key).is_none()) {
            assert_ne!(std::env::var("LOCKWELL_REQUIRE_WORKER").as_deref(), Ok("1"), "real worker is required");
            eprintln!("real worker test skipped because the Java and worker paths were not supplied");
            return None;
        }
        let config = WorkerConfig::discover(root.join("crash")).unwrap();
        Some(Arc::new(WorkerEngineFactory { config }))
    }

    #[test]
    fn real_worker_converts_changes_password_and_restores() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fixture_path(&tmp);
        let Some(engines) = worker_factory(&root) else {
            return;
        };
        let (ctx, _, request) = fixture(&root, engines);
        let source = request.source.clone();
        let outcome = protect_folder(&ctx, request, &mut NoProgress, &CancelToken::new()).unwrap();
        assert_eq!(outcome.original, OriginalDisposition::Deleted);
        assert!(!source.exists());
        let resolved = lockwell_descriptor::load(&outcome.launcher).unwrap();
        let mut engine = ctx.engines.spawn().unwrap();
        let entries = read_vault(
            engine.as_mut(),
            &resolved.layout.vault_dir,
            &password(),
            outcome.engine_vault_id,
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        engine.shutdown().unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().any(|entry| entry.path == "nested/content.txt"
            && entry.sha256 == Some(Sha256::digest(b"synthetic sample bytes").into())));

        let new_password = || Secret::from_string("test-only replacement password".into());
        let mut progress = NoProgress;
        let cancel = CancelToken::new();
        let rewrap = crate::rewrap::change_password(
            &ctx,
            crate::rewrap::ChangePasswordRequest {
                launcher: outcome.launcher.clone(),
                old: password(),
                new: new_password(),
                confirmation: new_password(),
                reminder: None,
            },
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert!(rewrap.old_password_rejected);
        let mut engine = ctx.engines.spawn().unwrap();
        assert_eq!(
            engine.authenticate(&resolved.layout.vault_dir, &password()).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        engine.shutdown().unwrap();

        for (destination, delete_package) in [("Kept ciphertext", false), ("Restored folder", true)] {
            let restored = crate::restore::remove_protection(
                &ctx,
                crate::restore::RemoveProtectionRequest {
                    launcher: outcome.launcher.clone(),
                    password: new_password(),
                    destination_name: Some(destination.into()),
                    delete_package,
                    acknowledged_plaintext: true,
                    skip_damaged: false,
                },
                &mut progress,
                &cancel,
            )
            .unwrap();
            assert_eq!(fs::read(restored.restored.join("nested/content.txt")).unwrap(), b"synthetic sample bytes");
            assert!(restored.restored.join("nested/empty").is_dir());
            assert_eq!(fs::metadata(restored.restored.join("zero.txt")).unwrap().len(), 0);
            assert_eq!(outcome.launcher.exists(), !delete_package);
            assert_eq!(resolved.layout.package_dir.exists(), !delete_package);
            assert!(ctx.journal.list().unwrap().is_empty());
        }
    }

    /// Plan section 10 with the real worker, without a mount: a protected file's vault holds
    /// exactly `content/<name>` and `.lockwell/item.json`, encrypted names never show the
    /// original name on disk, the password change works, and remove protection restores the
    /// bytes, kept or with the package deleted.
    #[test]
    fn real_worker_protects_a_file_changes_its_password_and_restores_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fixture_path(&tmp);
        let Some(engines) = worker_factory(&root) else {
            return;
        };
        let (ctx, _, _) = fixture(&root, engines);
        let source = root.join("Passport scan.pdf");
        fs::write(&source, b"synthetic passport scan").unwrap();
        let outcome = protect_file(
            &ctx,
            ProtectFileRequest {
                source: source.clone(),
                password: password(),
                confirmation: password(),
                original: OriginalPolicy::Delete,
                display_stem: Some("Document".into()),
                acknowledged_quiescence: true,
                reminder: None,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        assert!(!source.exists());
        assert_eq!(outcome.launcher, root.join("Document.lwfile"));
        let resolved = lockwell_descriptor::load(&outcome.launcher).unwrap();
        assert_eq!(resolved.descriptor.kind, ItemKind::File);
        // The vault's names are encrypted: the original name is nowhere on disk.
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                assert!(!entry.file_name().to_string_lossy().contains("Passport"), "{}", entry.path().display());
                if entry.file_type().unwrap().is_dir() {
                    pending.push(entry.path());
                } else if entry.path().extension().is_some_and(|e| e == "json" || e == "lwfile") {
                    assert!(!fs::read_to_string(entry.path()).unwrap().contains("Passport"));
                }
            }
        }
        let mut engine = ctx.engines.spawn().unwrap();
        let entries = read_vault(
            engine.as_mut(),
            &resolved.layout.vault_dir,
            &password(),
            outcome.engine_vault_id,
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        engine.shutdown().unwrap();
        let mut paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, [".lockwell", ".lockwell/item.json", "content", "content/Passport scan.pdf"]);

        let new_password = || Secret::from_string("test-only replacement password".into());
        let changed = crate::rewrap::change_password(
            &ctx,
            crate::rewrap::ChangePasswordRequest {
                launcher: outcome.launcher.clone(),
                old: password(),
                new: new_password(),
                confirmation: new_password(),
                reminder: None,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        assert!(changed.old_password_rejected);
        for (destination, delete_package) in [(Some("Kept copy.pdf"), false), (None, true)] {
            let restored = crate::restore::remove_protection(
                &ctx,
                crate::restore::RemoveProtectionRequest {
                    launcher: outcome.launcher.clone(),
                    password: new_password(),
                    destination_name: destination.map(str::to_string),
                    delete_package,
                    acknowledged_plaintext: true,
                    skip_damaged: false,
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .unwrap();
            assert_eq!(fs::read(&restored.restored).unwrap(), b"synthetic passport scan");
            assert_eq!(restored.extra_files, None);
            assert_eq!(outcome.launcher.exists(), !delete_package);
            assert!(ctx.journal.list().unwrap().is_empty());
        }
        assert_eq!(fs::read(root.join("Passport scan.pdf")).unwrap(), b"synthetic passport scan");
        assert_eq!(fs::read(root.join("Kept copy.pdf")).unwrap(), b"synthetic passport scan");
    }

    #[test]
    fn interrupted_password_commit_can_finish_with_both_passwords() {
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, faults, request) = fixture(tmp.path(), Arc::new(MockFactory));
        let mut progress = NoProgress;
        let cancel = CancelToken::new();
        let protected = protect_folder(&ctx, request, &mut progress, &cancel).unwrap();
        let new_password = || Secret::from_string("test-only replacement password".into());
        faults.inject("changePassword:before-committed", Fault::Crash);
        let changed = crate::rewrap::change_password(
            &ctx,
            crate::rewrap::ChangePasswordRequest {
                launcher: protected.launcher,
                old: password(),
                new: new_password(),
                confirmation: new_password(),
                reminder: None,
            },
            &mut progress,
            &cancel,
        );
        assert!(is_injected_crash(&changed.unwrap_err()));
        let record = ctx.journal.list().unwrap().pop().unwrap().unwrap();
        let outcome = crate::rewrap::recover_password_change(
            &ctx,
            record.operation_id,
            &password(),
            &new_password(),
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(outcome.state, ItemState::Locked);
        assert!(ctx.journal.list().unwrap().is_empty());
    }

    /// A package deletion interrupted after the package was moved aside goes on only with
    /// confirmation (`--finish`). Without it, recovery puts the package back and keeps it.
    #[test]
    fn interrupted_package_removal_preserves_restore_and_requires_confirmation() {
        for decision in [RecoveryDecision::Automatic, RecoveryDecision::RollForward] {
            let tmp = tempfile::tempdir().unwrap();
            let (ctx, faults, request) = fixture(tmp.path(), Arc::new(MockFactory));
            let mut progress = NoProgress;
            let cancel = CancelToken::new();
            let protected = protect_folder(&ctx, request, &mut progress, &cancel).unwrap();
            faults.inject("removeProtection:before-deleting", Fault::Crash);
            let aborted = crate::restore::remove_protection(
                &ctx,
                crate::restore::RemoveProtectionRequest {
                    launcher: protected.launcher.clone(),
                    password: password(),
                    destination_name: Some("Restored folder".into()),
                    delete_package: true,
                    acknowledged_plaintext: true,
                    skip_damaged: false,
                },
                &mut progress,
                &cancel,
            );
            assert!(is_injected_crash(&aborted.unwrap_err()));
            let record = ctx.journal.list().unwrap().pop().unwrap().unwrap();
            let restored =
                crate::recover(&ctx, record.operation_id, Some(&password()), decision, &mut progress, &cancel).unwrap();
            assert_eq!(restored.state, ItemState::Unprotected);
            assert_eq!(
                fs::read(tmp.path().join("Restored folder/nested/content.txt")).unwrap(),
                b"synthetic sample bytes"
            );
            assert!(ctx.journal.list().unwrap().is_empty());
            assert_eq!(
                lockwell_descriptor::load(&protected.launcher).is_ok(),
                decision == RecoveryDecision::Automatic,
                "{decision:?}: the package is only deleted with confirmation"
            );
        }
    }
}
