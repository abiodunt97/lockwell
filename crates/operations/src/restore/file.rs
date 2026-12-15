//! Remove protection from a protected file (plan section 10, AC-24).
//!
//! The same transaction as a folder restore (`super`), with these differences:
//!
//! * The restored file's default name is the original name from the vault's encrypted
//!   `.lockwell/item.json`, read under the maintenance claim. So the names are journaled at
//!   phase `staging`, not when the journal record is made.
//! * The file is exported with `exportFile` to `<target>.lockwell-restoring-<op>/content`
//!   (a file next to this restore's marker), verified, then published with a no-replace
//!   rename to `<target>`.
//! * Everything else in the vault's `content/` folder (sidecars and backups that programs
//!   saved next to the file) is exported to `<target>.lockwell-restoring-<op>/extra/`,
//!   verified with the file, and published right after it as the new folder
//!   `<target>.lockwell-extra-files`. Nothing is ever dropped or replaced.
//! * The verified digest covers both: the file under the key `content` and the other files
//!   under `extra/<path>`. Recovery and package deletion check it the same way.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use lockwell_coordinator::{self as coordination, TxnMarker};
use lockwell_core::layout::{extra_files_name, restoring_name};
use lockwell_core::{
    CancelToken, EngineVaultId, ErrorCode, InnerPath, ItemState, LwError, LwResult, OperationKind, ProgressSink, Secret,
};
use lockwell_descriptor::ResolvedPackage;
use lockwell_engine_api::{FILE_CONTENT_DIR, METADATA_DIR, TreeEntry, TreeEntryKind, VaultEngine, VaultHandle};
use lockwell_storage::hash::hash_inventory_files;
use lockwell_storage::names::{check_portable_name, collision_key};
use lockwell_storage::scan::{scan_file, scan_tree};
use lockwell_storage::{FileDigest, fsx, space::available_bytes};

use super::{
    PackageDisposition, RemoveProtectionOutcome, RemoveProtectionRequest, RestorePaths, check_marker, clean_stage,
    delete_package, require_single_launcher, validate_name, verify_restored,
};
use crate::context::OpContext;
use crate::item_meta::{FileItem, read_file_item};
use crate::journal::JournalRecord;
use crate::maintenance;
use crate::protect::{authenticate, rename, snapshot, tree_digest};
use crate::recovery::{RecoveryDecision, RecoveryOutcome};
use crate::selection::{check_directory_chain, exists, require_absent, write_error};
use crate::tx::Tx;
use crate::verify::{Expected, compare, expected_from_entries, inventory_for_compare};

/// Key of the restored file in a file restore's verified map.
const PRIMARY_KEY: &str = "content";
/// Key prefix of the other files in a file restore's verified map.
const EXTRA_KEY: &str = "extra";

/// What a protected file's vault restores to, from a listing with hashes.
pub(super) struct FilePlan {
    /// Vault path of the file (`content/<original name>`).
    primary: String,
    /// Everything else in `content/`, in listing order of the sorted paths (a folder before
    /// what it holds). Vault paths.
    extras: Vec<TreeEntry>,
    /// The verified map: `content` for the file, `extra` and `extra/<path>` for the rest.
    pub(super) expected: BTreeMap<String, Expected>,
}

impl FilePlan {
    /// Check a listing of a protected file's vault and plan its restore.
    ///
    /// * The file named by the metadata must be a regular file in `content/`. Otherwise
    ///   `PAYLOAD_MISSING`: it was renamed or deleted through the mount, so the user should
    ///   unlock the file and copy what's there.
    /// * Links anywhere in `content/` are `PATH_UNSAFE` (programs can't make them through
    ///   Lockwell's mount, other clients could). So are names that aren't portable and names
    ///   in one folder that differ only in case or Unicode form.
    /// * Anything outside `content/` and `.lockwell/` is `UNSUPPORTED_FORMAT`: a package
    ///   Lockwell didn't make, which it never restores partly.
    pub(super) fn new(item: &FileItem, entries: &[TreeEntry]) -> LwResult<Self> {
        let primary = item.content_path();
        let content_prefix = format!("{FILE_CONTENT_DIR}/");
        let metadata_prefix = format!("{METADATA_DIR}/");
        let mut sorted: Vec<&TreeEntry> = entries.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut found_content = false;
        let mut found_primary = None;
        let mut extras = Vec::new();
        let mut names = HashSet::new();
        for entry in sorted {
            if entry.path == FILE_CONTENT_DIR {
                found_content = entry.kind == TreeEntryKind::Dir;
            } else if entry.path == METADATA_DIR || entry.path.starts_with(&metadata_prefix) {
                // Lockwell's own metadata. Never user data, never restored.
            } else if let Some(rel) = entry.path.strip_prefix(&content_prefix) {
                if entry.kind == TreeEntryKind::Symlink {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "the protected file's folder holds a link"));
                }
                if rel.split('/').any(|name| check_portable_name(name).is_err()) {
                    return Err(LwError::new(
                        ErrorCode::PathUnsafe,
                        "a file next to the protected file has a name that can't be restored on every system",
                    ));
                }
                if entry.path == primary {
                    found_primary = Some(entry);
                    continue;
                }
                // The file itself is published on its own, so only the others can collide.
                let (folder, name) = rel.rsplit_once('/').unwrap_or(("", rel));
                if !names.insert((folder.to_string(), collision_key(name))) {
                    return Err(LwError::new(
                        ErrorCode::PathUnsafe,
                        "2 files next to the protected file differ only in case or Unicode form",
                    ));
                }
                extras.push(entry.clone());
            } else {
                return Err(LwError::new(
                    ErrorCode::UnsupportedFormat,
                    "the protected file's package holds items Lockwell didn't put there",
                ));
            }
        }
        if !found_content {
            return Err(LwError::new(ErrorCode::PayloadMissing, "the protected file's content folder is missing"));
        }
        let digest = match found_primary {
            Some(entry) if entry.kind == TreeEntryKind::File => digest_of(entry)?,
            _ => {
                return Err(LwError::new(
                    ErrorCode::PayloadMissing,
                    "the protected file isn't in its package any more. Unlock it to see and copy what's there",
                ));
            }
        };
        let mut expected = BTreeMap::from([(PRIMARY_KEY.to_string(), Expected::File(digest))]);
        if !extras.is_empty() {
            expected.insert(EXTRA_KEY.to_string(), Expected::Dir);
            let relative: Vec<TreeEntry> = extras
                .iter()
                .map(|entry| Ok(TreeEntry { path: extra_key(&entry.path)?, ..entry.clone() }))
                .collect::<LwResult<_>>()?;
            expected.extend(expected_from_entries(&relative)?);
        }
        Ok(Self { primary, extras, expected })
    }
}

/// `extra/<path inside content/>` for a vault path in `content/`.
fn extra_key(vault_path: &str) -> LwResult<String> {
    vault_path
        .strip_prefix(&format!("{FILE_CONTENT_DIR}/"))
        .map(|rel| format!("{EXTRA_KEY}/{rel}"))
        .ok_or_else(|| LwError::internal("an extra file outside the content folder"))
}

fn digest_of(entry: &TreeEntry) -> LwResult<FileDigest> {
    let sha256 = entry
        .sha256
        .ok_or_else(|| LwError::new(ErrorCode::VerificationFailed, "the engine sent no hash for the protected file"))?;
    Ok(FileDigest { size: entry.size, sha256 })
}

/// `path` inside `root`, from a `/` separated relative path.
fn native(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |path, name| path.join(name))
}

/// Authenticate, read the metadata and list the vault with hashes, then close it. With
/// `whole`, a vault whose storage holds items the listing doesn't show is refused
/// ([`super::require_whole_package`]).
pub(super) fn read_file_vault(
    engine: &mut dyn VaultEngine,
    dir: &Path,
    password: &Secret,
    id: EngineVaultId,
    whole: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<(FileItem, Vec<TreeEntry>)> {
    let handle = authenticate(engine, dir, password, id)?;
    let mut read = list_file_vault(engine, &handle, false, progress, cancel).map(|(item, entries, _)| (item, entries));
    if whole && read.is_ok() {
        read = super::require_whole_package(engine, &handle, cancel).and(read);
    }
    let closed = engine.close(handle);
    let read = read?;
    closed?;
    Ok(read)
}

/// The metadata and the listing ([`super::list_source`]). With `skip`, other files next to the
/// protected file may be damaged, and their paths come last. The file itself never: there'd be
/// nothing to restore.
fn list_file_vault(
    engine: &mut dyn VaultEngine,
    handle: &VaultHandle,
    skip: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<(FileItem, Vec<TreeEntry>, Vec<String>)> {
    let item = read_file_item(engine, handle)?;
    let (entries, damaged) = super::list_source(engine, handle, skip, progress, cancel)?;
    let primary = item.content_path();
    if damaged.iter().any(|path| *path == primary || *path == FILE_CONTENT_DIR) {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            "the protected file itself can't be decrypted any more. Only a backup of the item can bring it back",
        )
        .with_entry(InnerPath::new(&item.primary_name)));
    }
    Ok((item, entries, damaged))
}

fn list_file_vault_again(
    engine: &mut dyn VaultEngine,
    dir: &Path,
    password: &Secret,
    id: EngineVaultId,
    skip: bool,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<(FileItem, Vec<TreeEntry>, Vec<String>)> {
    let handle = authenticate(engine, dir, password, id)?;
    let read = list_file_vault(engine, &handle, skip, progress, cancel);
    let closed = engine.close(handle);
    let read = read?;
    closed?;
    Ok(read)
}

/// The verified map of what a file restore put on disk: the file at `file` (key `content`)
/// and, when the restore had other files, the folder `extras` (keys `extra/...`). A file or
/// folder that is gone or was replaced by the other kind is `VERIFICATION_FAILED`.
pub(super) fn restored_map(
    ctx: &OpContext,
    file: &Path,
    extras: Option<&Path>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, Expected>> {
    let changed = |what: &str| LwError::new(ErrorCode::VerificationFailed, format!("the restored {what}"));
    let parent = file.parent().ok_or_else(|| LwError::internal("a restored file without a folder"))?;
    check_directory_chain(parent)?;
    let inventory = match scan_file(file, &ctx.scan_policy, cancel) {
        Ok(report) => inventory_for_compare(report)?,
        Err(error) if error.code == ErrorCode::InvalidSelection => return Err(changed("file is gone or replaced")),
        Err(error) => return Err(error),
    };
    let digests: Vec<FileDigest> = hash_inventory_files(&inventory, progress, cancel)?.into_values().collect();
    let digest = match digests.as_slice() {
        [digest] => *digest,
        _ => return Err(changed("file is gone or replaced")),
    };
    let mut map = BTreeMap::from([(PRIMARY_KEY.to_string(), Expected::File(digest))]);
    if let Some(extras) = extras {
        if !fsx::lstat(extras).is_ok_and(|info| info.entry_type == fsx::EntryType::Dir) {
            if !exists(extras)? {
                return Err(changed("folder of extra files is gone"));
            }
            return Err(changed("folder of extra files was replaced"));
        }
        check_directory_chain(extras)?;
        let inventory = inventory_for_compare(scan_tree(extras, &ctx.scan_policy, cancel)?)?;
        map.insert(EXTRA_KEY.to_string(), Expected::Dir);
        for (key, value) in snapshot(&inventory, progress, cancel)? {
            map.insert(format!("{EXTRA_KEY}/{key}"), value);
        }
    }
    Ok(map)
}

/// Export the file to `stage/content` and the other files to `stage/extra/...`. Returns the
/// entries the engine reported, keyed like [`FilePlan::expected`] (files only: folders are
/// created here).
fn export_plan(
    engine: &mut dyn VaultEngine,
    handle: &VaultHandle,
    plan: &FilePlan,
    paths: &RestorePaths,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, Expected>> {
    let mut exported = BTreeMap::new();
    let primary = engine.export_file(handle, &plan.primary, &paths.stage_content, progress, cancel)?;
    exported.insert(PRIMARY_KEY.to_string(), Expected::File(digest_of(&primary)?));
    if plan.extras.is_empty() {
        return Ok(exported);
    }
    let create = |path: &Path| {
        fsx::create_dir_exclusive(path)
            .map_err(|error| write_error(ErrorCode::Internal, "creating a restored folder", &error))
    };
    create(&paths.stage_extras)?;
    for entry in &plan.extras {
        let key = extra_key(&entry.path)?;
        let rel = key.strip_prefix(&format!("{EXTRA_KEY}/")).unwrap_or_default();
        let target = native(&paths.stage_extras, rel);
        match entry.kind {
            TreeEntryKind::Dir => create(&target)?,
            TreeEntryKind::File => {
                let written = engine.export_file(handle, &entry.path, &target, progress, cancel)?;
                exported.insert(key, Expected::File(digest_of(&written)?));
            }
            TreeEntryKind::Symlink => {
                return Err(LwError::new(ErrorCode::PathUnsafe, "the protected file's folder holds a link"));
            }
        }
    }
    Ok(exported)
}

/// [`super::remove_protection`] for a protected file.
pub(super) fn remove_file_protection(
    ctx: &OpContext,
    request: &RemoveProtectionRequest,
    item: &ResolvedPackage,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RemoveProtectionOutcome> {
    if request.delete_package {
        require_single_launcher(item)?;
    }
    let mut record = maintenance::record_for(item, OperationKind::RemoveProtection)?;
    record.delete_package = Some(request.delete_package);
    record.skip_damaged = request.skip_damaged.then_some(true);
    let record = maintenance::begin(ctx, item, record)?;
    let op = record.operation_id;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    let mut restored = None;
    let mut extra_files = None;
    let skip = request.skip_damaged;
    let mut left_out = Vec::new();
    let result = (|| {
        let mut engine = ctx.engines.spawn()?;
        let id = item.descriptor.engine_vault_id;
        let dir = &item.layout.vault_dir;
        let handle = authenticate(engine.as_mut(), dir, &request.password, id)?;
        let (file, listed, damaged) = list_file_vault(engine.as_mut(), &handle, skip, progress, cancel)?;
        if request.delete_package {
            super::require_whole_package(engine.as_mut(), &handle, cancel)?;
        }
        let plan = FilePlan::new(&file, &listed)?;
        let target = request.destination_name.clone().unwrap_or_else(|| file.primary_name.clone());
        validate_name(&target)?;
        {
            let record = tx.record_mut();
            record.source_name = Some(target.clone());
            record.staging_name = Some(restoring_name(&target, op));
            record.extra_files_name = (!plan.extras.is_empty()).then(|| extra_files_name(&target));
        }
        let paths = RestorePaths::new(tx.record())?;
        require_absent(&paths.destination)?;
        require_absent(&paths.stage)?;
        require_absent(&paths.tombstone)?;
        if let Some(extras) = &paths.extras {
            require_absent(extras)?;
        }
        let bytes = listed.iter().filter(|entry| entry.kind == TreeEntryKind::File).map(|entry| entry.size).sum();
        let required =
            lockwell_storage::space::required_bytes_for_tree(&item.launcher.parent, bytes, listed.len() as u64, 0);
        let available = available_bytes(&item.launcher.parent)
            .map_err(|error| fsx::map_io_error(ErrorCode::UnsupportedFs, "checking restore space", &error))?;
        if available < required {
            return Err(LwError::new(
                ErrorCode::InsufficientSpace,
                lockwell_storage::space::shortfall_message("removing protection", required, available),
            ));
        }
        // Journals the names before anything is created next to the launcher.
        tx.phase("staging")?;
        fsx::create_dir_exclusive(&paths.stage)
            .map_err(|error| write_error(ErrorCode::Internal, "creating restore staging", &error))?;
        // The staging folder exists but doesn't have its marker yet.
        ctx.fault("removeProtection:after-create-stage")?;
        coordination::write_txn_marker(
            &paths.stage,
            &TxnMarker::new(op, tx.record().kind, "staging", tx.record().package_id)?,
        )?;
        let exported = export_plan(engine.as_mut(), &handle, &plan, &paths, progress, cancel)?;
        engine.close(handle)?;
        let files: BTreeMap<String, Expected> = plan
            .expected
            .iter()
            .filter(|(_, value)| matches!(value, Expected::File(_)))
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        compare(&files, &exported)?;
        let (fresh_item, fresh, still) =
            list_file_vault_again(engine.as_mut(), dir, &request.password, id, skip, progress, cancel)?;
        engine.shutdown()?;
        super::same_damage(&damaged, &still)?;
        if fresh_item != file {
            return Err(LwError::new(ErrorCode::VerificationFailed, "the protected file's metadata changed"));
        }
        compare(&plan.expected, &FilePlan::new(&fresh_item, &fresh)?.expected)?;
        let staged_extras = paths.extras.is_some().then_some(paths.stage_extras.as_path());
        compare(&plan.expected, &restored_map(ctx, &paths.stage_content, staged_extras, progress, cancel)?)?;
        cancel.check()?;
        tx.record_mut().verified_tree_digest = Some(tree_digest(&plan.expected));
        tx.phase("publishing")?;
        rename(&paths.stage_content, &paths.destination)?;
        if let Some(extras) = &paths.extras {
            // The file is out, the other files aren't yet. Recovery finishes the publish.
            ctx.fault("removeProtection:after-publish-file")?;
            rename(&paths.stage_extras, extras)?;
        }
        tx.phase("published")?;
        restored = Some(paths.destination.clone());
        extra_files = paths.extras.clone();
        let content = format!("{FILE_CONTENT_DIR}/");
        left_out = damaged.iter().map(|path| path.strip_prefix(&content).unwrap_or(path).to_string()).collect();
        let commit = CancelToken::new();
        verify_restored(ctx, &paths, tx.record(), progress, &commit)?;
        clean_stage(&paths, tx.record())?;
        if request.delete_package {
            return delete_package(ctx, &paths, item, &mut tx, &request.password, progress);
        }
        tx.phase("complete")?;
        maintenance::finish(ctx, item, tx.record())?;
        Ok(PackageDisposition::Retained {
            launcher: item.launcher.path.clone(),
            package_dir: item.layout.package_dir.clone(),
        })
    })();
    let package = match result {
        Ok(package) => package,
        Err(error) if tx.record().phase == "claimed" && !crate::context::is_injected_crash(&error) => {
            return Err(maintenance::abort_claimed(ctx, item, &mut tx, error));
        }
        Err(error) if !crate::context::is_injected_crash(&error) => {
            // The names are journaled from `staging` on.
            return Err(match RestorePaths::new(tx.record()) {
                Ok(paths) if super::unpublished(&paths, tx.record()) => {
                    super::abort_staged(ctx, item, &mut tx, &paths, error)
                }
                _ => maintenance::failure(&mut tx, error),
            });
        }
        Err(error) => return Err(maintenance::failure(&mut tx, error)),
    };
    let restored = restored.ok_or_else(|| LwError::internal("a finished restore without its file"))?;
    Ok(RemoveProtectionOutcome { operation_id: op, restored, package, extra_files, damaged: left_out })
}

/// Recovery of a file restore that stopped before it journaled its names (it reads the
/// original name from the vault first). Nothing was created next to the launcher, so it's
/// rolled back: the marker is cleared and the claim released when they're this restore's.
pub(super) fn recover_unnamed(
    ctx: &OpContext,
    record: JournalRecord,
    decision: RecoveryDecision,
) -> LwResult<RecoveryOutcome> {
    if decision == RecoveryDecision::RollForward
        || !matches!(record.phase.as_str(), "validated" | "claimed" | "aborted")
    {
        return Err(maintenance::recovery("the restore journal has no names to finish the restore with"));
    }
    let op = record.operation_id;
    let item = maintenance::resolve_record(&record)?;
    if maintenance::cleared_elsewhere(&item, &record)? {
        ctx.journal.complete(op)?;
        let message = maintenance::CLEARED_ELSEWHERE.to_string();
        return Ok(RecoveryOutcome { operation_id: op, state: ItemState::Locked, message });
    }
    let held = maintenance::check_claim(&item, &record)?;
    let mut tx = Tx::resume(ctx, record, Some(item.layout.coordination_dir.clone()));
    if held {
        tx.phase("aborted")?;
    }
    maintenance::finish(ctx, &item, tx.record())?;
    Ok(RecoveryOutcome {
        operation_id: op,
        state: ItemState::Locked,
        message: "Restore rolled back. The encrypted package remains available.".into(),
    })
}

/// After the file was published, publish the other files too if a stop came between the
/// 2 renames. Nothing happens for a folder restore or when they're already out. Both the
/// staged copy and the folder existing is `RECOVERY_REQUIRED`: nothing is replaced.
pub(super) fn finish_extra_files(paths: &RestorePaths, record: &JournalRecord) -> LwResult<()> {
    let Some(extras) = &paths.extras else {
        return Ok(());
    };
    if !exists(&paths.stage_extras)? {
        return Ok(());
    }
    check_directory_chain(&paths.stage)?;
    check_marker(&paths.stage, record)?;
    if exists(extras)? {
        return Err(maintenance::recovery(
            "the folder for the extra files already exists and their verified copy is still staged. Both were kept",
        ));
    }
    rename(&paths.stage_extras, extras)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, byte: u8) -> TreeEntry {
        TreeEntry { path: path.into(), kind: TreeEntryKind::File, size: 1, mtime_ms: None, sha256: Some([byte; 32]) }
    }

    fn dir(path: &str) -> TreeEntry {
        TreeEntry { path: path.into(), kind: TreeEntryKind::Dir, size: 0, mtime_ms: None, sha256: None }
    }

    fn item() -> FileItem {
        FileItem::new("Passport.pdf", 1).unwrap()
    }

    fn base() -> Vec<TreeEntry> {
        vec![dir("content"), file("content/Passport.pdf", 1), dir(".lockwell"), file(".lockwell/item.json", 9)]
    }

    #[test]
    fn a_plan_keys_the_file_and_every_other_file_next_to_it() {
        let plan = FilePlan::new(&item(), &base()).unwrap();
        assert!(plan.extras.is_empty());
        assert_eq!(plan.expected.keys().collect::<Vec<_>>(), ["content"]);
        let mut entries = base();
        entries.extend([file("content/~$Passport.pdf", 2), dir("content/Old"), file("content/Old/v1.pdf", 3)]);
        let plan = FilePlan::new(&item(), &entries).unwrap();
        assert_eq!(
            plan.extras.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            ["content/Old", "content/Old/v1.pdf", "content/~$Passport.pdf"]
        );
        assert_eq!(
            plan.expected.keys().collect::<Vec<_>>(),
            ["content", "extra", "extra/Old", "extra/Old/v1.pdf", "extra/~$Passport.pdf"]
        );
    }

    #[test]
    fn a_plan_refuses_what_it_cant_restore_whole() {
        let with = |extra: Vec<TreeEntry>| {
            let mut entries = base();
            entries.extend(extra);
            FilePlan::new(&item(), &entries).err().map(|e| e.code)
        };
        let link = TreeEntry {
            path: "content/link".into(),
            kind: TreeEntryKind::Symlink,
            size: 0,
            mtime_ms: None,
            sha256: None,
        };
        assert_eq!(with(vec![link]), Some(ErrorCode::PathUnsafe));
        assert_eq!(with(vec![file("content/a:b", 1)]), Some(ErrorCode::PathUnsafe));
        assert_eq!(with(vec![file("content/Notes.txt", 1), file("content/notes.TXT", 2)]), Some(ErrorCode::PathUnsafe));
        assert_eq!(with(vec![file("elsewhere.txt", 1)]), Some(ErrorCode::UnsupportedFormat));
        assert_eq!(with(vec![file(".lockwell/other.json", 1)]), None, "Lockwell's own metadata is never restored");
        assert_eq!(with(vec![file("content/passport.PDF", 2)]), None, "the file and the extra files go to 2 places");
        let missing: Vec<TreeEntry> = base().into_iter().filter(|e| e.path != "content/Passport.pdf").collect();
        assert_eq!(FilePlan::new(&item(), &missing).err().map(|e| e.code), Some(ErrorCode::PayloadMissing));
        let folder: Vec<TreeEntry> = base()
            .into_iter()
            .map(|e| {
                if e.path == "content/Passport.pdf" {
                    dir(&e.path)
                } else {
                    e
                }
            })
            .collect();
        assert_eq!(FilePlan::new(&item(), &folder).err().map(|e| e.code), Some(ErrorCode::PayloadMissing));
        let no_content: Vec<TreeEntry> = base().into_iter().filter(|e| e.path != "content").collect();
        assert_eq!(FilePlan::new(&item(), &no_content).err().map(|e| e.code), Some(ErrorCode::PayloadMissing));
    }
}
