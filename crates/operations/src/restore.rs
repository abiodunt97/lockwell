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
use lockwell_engine_api::{VaultEngine, VaultHandle};
use lockwell_storage::{
    fsx, names::check_portable_name, remove::remove_app_owned_tree, scan::scan_tree, space::available_bytes,
};

use crate::context::OpContext;
use crate::journal::JournalRecord;
use crate::maintenance;
use crate::protect::{authenticate, list_vault, read_vault, rename, snapshot, tree_digest};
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
    let paths = RestorePaths::new(&record)?;
    require_absent(&paths.destination)?;
    require_absent(&paths.stage)?;
    require_absent(&paths.tombstone)?;
    let record = maintenance::begin(ctx, &item, record)?;
    let op = record.operation_id;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    let result = (|| {
        let mut engine = ctx.engines.spawn()?;
        let id = item.descriptor.engine_vault_id;
        let dir = &item.layout.vault_dir;
        let handle = authenticate(engine.as_mut(), dir, &request.password, id)?;
        let mut source = Vec::new();
        let summary = engine.list_tree(&handle, true, &mut |entry| source.push(entry), progress, cancel)?;
        if request.delete_package {
            require_whole_package(engine.as_mut(), &handle, cancel)?;
        }
        let required = lockwell_storage::space::required_bytes_for_protect(summary.bytes, summary.files);
        let available = available_bytes(&item.launcher.parent)
            .map_err(|error| fsx::map_io_error(ErrorCode::UnsupportedFs, "checking restore space", &error))?;
        if available < required {
            return Err(LwError::new(
                ErrorCode::InsufficientSpace,
                format!("restore needs {required} bytes, {available} available"),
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
        engine.export_tree(&handle, &paths.stage_content, &mut |entry| exported.push(entry), progress, cancel)?;
        engine.close(handle)?;
        compare(&expected, &expected_from_entries(&exported)?)?;
        let fresh = list_vault(engine.as_mut(), dir, &request.password, id, progress, cancel)?;
        engine.shutdown()?;
        compare(&expected, &expected_from_entries(&fresh)?)?;
        let staged = scan_tree(&paths.stage_content, &ctx.scan_policy, cancel)?.into_inventory()?;
        compare(&expected, &snapshot(&staged, progress, cancel)?)?;
        cancel.check()?;
        tx.record_mut().verified_tree_digest = Some(tree_digest(&expected));
        tx.phase("publishing")?;
        rename(&paths.stage_content, &paths.destination)?;
        tx.phase("published")?;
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
        Err(error) => return Err(maintenance::failure(&mut tx, error)),
    };
    Ok(RemoveProtectionOutcome { operation_id: op, restored: paths.destination, package, extra_files: None })
}

/// The checks that need no storage and no engine: the plaintext acknowledgement and, when
/// one is given, the destination name. `INVALID_SELECTION`. [`remove_protection`] runs
/// them first. Callers can run them before anything else, for example before locking an
/// unlocked item.
pub fn check_request(request: &RemoveProtectionRequest) -> LwResult<()> {
    if !request.acknowledged_plaintext {
        return Err(LwError::new(ErrorCode::InvalidSelection, "confirm that restoring the folder creates plaintext"));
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
/// while keeping the package. Once the deletion started and neither the package nor its
/// quarantined copy is left, nothing remains to delete or check: recovery finishes (no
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
    let tombstone = exists(&paths.tombstone)?;
    // The package deletion had started, and neither the package nor its quarantined copy is
    // left: it finished, or someone removed them. Nothing is left to delete or to check the
    // restored item for, so whatever happened to that item since doesn't stop recovery.
    let deleted_already = !tombstone
        && matches!(record.phase.as_str(), "quarantining" | "deleting" | "deleted")
        && !exists(&paths.layout.package_dir)?;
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
            changed_since = match verify_restored(ctx, &paths, &record, progress, cancel) {
                Ok(()) => false,
                Err(error) if error.code == ErrorCode::NetworkUnavailable => return Err(error),
                Err(_) => true,
            };
        } else {
            moved_away = true;
        }
        ctx.journal.complete(op)?;
        tidy_data_root(&paths.layout);
        PackageDisposition::Deleted
    } else if tombstone || matches!(record.phase.as_str(), "deleting" | "deleted") {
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
        let held = maintenance::check_claim(&item, &record)?;
        let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
        // The destination is this restore's only if the publish rename happened: the phase
        // is past `publishing`, or it's `publishing` and the content left the staging folder.
        // A folder that appeared there while the staging folder still holds the content
        // belongs to someone else and is left alone.
        let published = restored
            && match tx.record().phase.as_str() {
                "publishing" => !exists(&paths.stage_content)?,
                "published" | "quarantining" | "complete" => true,
                _ => false,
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
                // the user may already be working in it. Report a change instead of refusing
                // to finish.
                changed_since = match verify_restored(ctx, &paths, tx.record(), progress, cancel) {
                    Ok(()) => false,
                    Err(error) if error.code == ErrorCode::VerificationFailed => true,
                    Err(error) => return Err(error),
                };
                if held {
                    tx.phase("complete")?;
                }
                maintenance::finish(ctx, &item, tx.record())?;
                PackageDisposition::Retained { launcher: item.launcher.path, package_dir: paths.layout.package_dir }
            }
        } else if !restored && matches!(tx.record().phase.as_str(), "published" | "complete" | "quarantining") {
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
            if matches!(tx.record().phase.as_str(), "published" | "complete" | "quarantining")
                || decision == RecoveryDecision::RollForward
            {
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
                let mut engine = ctx.engines.spawn()?;
                list_vault(
                    engine.as_mut(),
                    &item.layout.vault_dir,
                    password,
                    item.descriptor.engine_vault_id,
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
    let restored_noun = match paths.kind {
        ItemKind::Directory => "restored folder",
        ItemKind::File => "restored file",
    };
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

pub(crate) fn describe(record: &JournalRecord) -> (String, bool) {
    (
        format!("Restore stopped at phase {}", record.phase),
        matches!(record.phase.as_str(), "staging" | "publishing" | "quarantining" | "deleting"),
    )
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
        let tombstone = layout.data_root.join(format!(".deleting-{}", record.operation_id));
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
/// be left pointing at nothing, so it's refused too.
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
    if aliases.as_slice() != [item.launcher.path.as_path()] {
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            "the encrypted package has another launcher or the launcher changed",
        ));
    }
    Ok(())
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
        let coord = paths.tombstone.join(lockwell_core::layout::COORDINATION_DIR);
        check_directory_chain(&coord)?;
        check_marker(&coord, tx.record())?;
        match coordination::inspect(&coord)? {
            ClaimStatus::Held(info)
                if info.operation_id == Some(tx.record().operation_id)
                    && info.purpose == coordination::ClaimPurpose::Maintenance
                    && tx.record().claim_token.as_ref().is_some_and(|token| token.ct_eq(&info.token)) => {}
            _ => return Err(maintenance::recovery("the quarantined package's claim does not match")),
        }
        let vault = paths.tombstone.join(lockwell_core::layout::VAULT_DIR);
        let mut engine = ctx.engines.spawn()?;
        let digest = match paths.kind {
            ItemKind::Directory => tree_digest(&expected_from_entries(&read_vault(
                engine.as_mut(),
                &vault,
                password,
                id,
                progress,
                &cancel,
            )?)?),
            ItemKind::File => {
                let (item, tree) =
                    file::read_file_vault(engine.as_mut(), &vault, password, id, true, progress, &cancel)?;
                tree_digest(&file::FilePlan::new(&item, &tree)?.expected)
            }
        };
        engine.shutdown()?;
        if tx.record().verified_tree_digest.as_deref() != Some(digest.as_str()) {
            return Err(maintenance::recovery("the quarantined encrypted tree changed"));
        }
        verify_restored(ctx, paths, tx.record(), progress, &cancel)?;
        tx.set_marker_dir(Some(&coord));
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
    use lockwell_engine_api::{MockEngine, VaultEngine};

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
}
