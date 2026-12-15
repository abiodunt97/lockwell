//! Cleanup of the retired original once its encrypted copy is verified (plan section 6.2
//! step 8).
//!
//! Only what still matches the verified copy is deleted. What changed since it was copied,
//! what's new (Finder's `.DS_Store`, a file a program saved late) and what can't be read stay
//! where they are, with the folders that hold them, as if the cleanup had stopped part-way.
//! So one new file never keeps the whole unencrypted original. A protected file is either
//! still the verified file, or it's kept whole.
//!
//! What goes is decided entry by entry, from a fresh scan and a hash of each file, and checked
//! again right before it goes. A folder whose whole contents match is removed by the storage
//! crate's verified removal ([`remove_tree_verified`]), which pins each folder and checks each
//! entry as it deletes it. A matching file in a folder that keeps something is deleted on its
//! own, once its size, times and file ID are still the ones that were hashed.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use lockwell_core::error::is_network_error;
use lockwell_core::{CancelToken, ErrorCode, ItemKind, LwError, LwResult, Progress, ProgressPhase, ProgressSink};
use lockwell_storage::scan::RelPath;
use lockwell_storage::{
    FileDigest, Inventory, InventoryEntry, InventoryKind, ScanIssue, fsx,
    hash::hash_files,
    remove::{remove_entry_verified, remove_tree_verified},
};

use super::{Original, is_retryable, scan_report};
use crate::context::OpContext;
use crate::selection::check_directory_chain;
use crate::verify::Expected;

/// How many kept entries a message names.
const NAMED: usize = 5;

/// What the cleanup keeps of the retired original, as paths relative to it (`.` is the
/// folder itself).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Kept {
    /// Entries that differ from the verified copy, or weren't in it.
    pub(super) changed: Vec<String>,
    /// Entries that couldn't be read to compare them.
    pub(super) unreadable: Vec<String>,
}

/// What to do with the retired original.
#[derive(Debug)]
pub(super) enum Cleanup {
    /// It's still the verified original, or what's left of it: delete all of it, as one
    /// verified removal.
    All(Inventory),
    /// Delete what matches, keep the rest ([`Part::remove`]).
    Part(Part),
    /// Keep all of it: nothing in it matches.
    Nothing(Kept),
}

/// A folder that keeps something: what of it matches.
#[derive(Debug)]
pub(super) struct Part {
    scan: Inventory,
    /// Slash paths, in the scan's spelling, of the files and folders that match.
    matched: BTreeSet<String>,
    kept: Kept,
}

/// Whether one entry is still the verified one.
enum Same {
    Yes,
    No,
    Unreadable,
}

/// An error that says the data differs from what was verified, not that it can't be read:
/// it changed, it's something the original didn't have (a link), or it's gone or became the
/// other kind.
fn says_changed(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::SourceChanged | ErrorCode::PathUnsafe | ErrorCode::InvalidSelection)
}

/// The paths a scan issue is about. `None` for one that's about the whole scan.
fn issue_paths(issue: &ScanIssue) -> Option<Vec<&str>> {
    Some(match issue {
        ScanIssue::ReadOnly { rel }
        | ScanIssue::HiddenOrSystem { rel }
        | ScanIssue::OwnPermissions { rel }
        | ScanIssue::Symlink { rel }
        | ScanIssue::ReparsePoint { rel }
        | ScanIssue::CloudPlaceholder { rel }
        | ScanIssue::SpecialFile { rel }
        | ScanIssue::HardLink { rel, .. }
        | ScanIssue::AlternateDataStream { rel, .. }
        | ScanIssue::ExtendedAttribute { rel, .. }
        | ScanIssue::NonPortableName { rel, .. }
        | ScanIssue::ReservedName { rel }
        | ScanIssue::TooDeep { rel }
        | ScanIssue::Unreadable { rel, .. }
        | ScanIssue::PermissionDenied { rel }
        | ScanIssue::ChangedDuringScan { rel }
        | ScanIssue::MountPoint { rel }
        | ScanIssue::CantDelete { rel, .. }
        | ScanIssue::MountUnknown { rel } => vec![rel.as_str()],
        ScanIssue::NonUtf8Name { rel_lossy } => vec![rel_lossy.as_str()],
        ScanIssue::CaseOrNormalizationCollision { first, second } | ScanIssue::SameItem { first, second } => {
            vec![first.as_str(), second.as_str()]
        }
        ScanIssue::TooManyEntries { .. } | ScanIssue::NetworkShare => return None,
    })
}

/// Decide what to delete of the retired original at `path`, a folder or a file per `kind`:
/// compare a fresh scan and the hash of each file with `expected`, the verified original.
/// What the vault holds but the scan doesn't find doesn't matter: it's gone already (an
/// interrupted cleanup took it, or the user deleted it).
///
/// Errors only when it can't decide now: the storage can't be reached or the check was
/// cancelled (retry), or this account isn't allowed to delete something that would go
/// (`PERMISSION_DENIED`, which [`super::cleanup_blocked`] explains). Anything else that can't
/// be read is kept, and said so.
pub(super) fn plan(
    ctx: &OpContext,
    kind: ItemKind,
    path: &Path,
    expected: &Original,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<Cleanup> {
    let report = match scan_report(ctx, kind, path, cancel) {
        Ok(report) => report,
        Err(error) if is_retryable(&error) || error.code == ErrorCode::PermissionDenied => return Err(error),
        Err(error) => return Ok(Cleanup::Nothing(whole(error.code))),
    };
    let expected: BTreeMap<String, Expected> = match expected {
        Original::Tree(tree) => tree.clone(),
        // A file's single entry is the retired file itself, under its own name.
        Original::File(digest) => report
            .inventory
            .entries
            .iter()
            .map(|entry| (entry.rel.nfc_key(), Expected::File(*digest)))
            .take(1)
            .collect(),
    };
    let mut kept = Kept::default();
    let mut keep: HashSet<String> = HashSet::new();
    for issue in &report.blocking {
        if matches!(issue, ScanIssue::CantDelete { .. }) {
            // Decided below, once it's known what goes.
            continue;
        }
        let Some(paths) = issue_paths(issue) else {
            if matches!(issue, ScanIssue::NetworkShare) {
                continue;
            }
            // Too many entries to scan: something was added, and what can't be told.
            return Ok(Cleanup::Nothing(whole(ErrorCode::SourceChanged)));
        };
        for rel in paths {
            if keep.insert(rel.to_string()) {
                match issue {
                    ScanIssue::Unreadable { .. } | ScanIssue::PermissionDenied { .. } => {
                        kept.unreadable.push(rel.to_string());
                    }
                    _ => kept.changed.push(rel.to_string()),
                }
            }
        }
    }

    let to_hash: Vec<&InventoryEntry> = report
        .inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == InventoryKind::File && !keep.contains(&entry.rel.to_slash_string()))
        .collect();
    let mut done = Progress {
        phase: ProgressPhase::Verifying,
        files_done: 0,
        files_total: to_hash.len() as u64,
        bytes_done: 0,
        bytes_total: to_hash.iter().map(|entry| entry.size).sum(),
    };
    progress.report(done);
    // The files still the size they were verified at are hashed first, several at once. The
    // loop below then decides entry by entry, in the same order as before, and stops at the
    // same entry: hashing stops after a file that can't be read right now.
    let entries = &report.inventory.entries;
    let to_compare: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry.kind == InventoryKind::File
                && !keep.contains(&entry.rel.to_slash_string())
                && matches!(expected.get(&entry.rel.nfc_key()), Some(Expected::File(digest)) if digest.size == entry.size)
        })
        .map(|(index, _)| index)
        .collect();
    let results = hash_files(
        to_compare.len(),
        |i| entries[to_compare[i]].rel.to_native(&report.inventory.root),
        |_, result| matches!(result, Err(error) if is_retryable(error)),
        &mut |i, _| {
            done.files_done += 1;
            done.bytes_done = done.bytes_done.saturating_add(entries[to_compare[i]].size);
            progress.report(done);
        },
        cancel,
    );
    let mut hashes: BTreeMap<usize, Option<LwResult<FileDigest>>> = to_compare.into_iter().zip(results).collect();
    let mut matched = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let rel = entry.rel.to_slash_string();
        if keep.contains(&rel) {
            continue;
        }
        let same = match (expected.get(&entry.rel.nfc_key()), entry.kind) {
            (Some(Expected::Dir), InventoryKind::Dir) => Same::Yes,
            (Some(Expected::File(digest)), InventoryKind::File) if digest.size == entry.size => {
                match hashes.remove(&index).flatten() {
                    Some(Ok(found)) if found == *digest => Same::Yes,
                    Some(Ok(_)) => Same::No,
                    Some(Err(error)) if is_retryable(&error) => return Err(error),
                    Some(Err(error)) if says_changed(error.code) => Same::No,
                    Some(Err(error)) => {
                        tracing::warn!(code = %error.code, "a file of a retired original couldn't be read for its cleanup");
                        Same::Unreadable
                    }
                    // Only a file after one that couldn't be read right now is skipped, and the
                    // loop has returned at that one.
                    None => return Err(LwError::new(ErrorCode::Internal, "a file before a failed one wasn't hashed")),
                }
            }
            _ => Same::No,
        };
        match same {
            Same::Yes => {
                matched.insert(rel);
            }
            Same::No => {
                kept.changed.push(rel.clone());
                keep.insert(rel);
            }
            Same::Unreadable => {
                kept.unreadable.push(rel.clone());
                keep.insert(rel);
            }
        }
    }

    // Something this account isn't allowed to delete stops the cleanup before it starts,
    // unless it's a file that's kept anyway. A folder's entry can be about what's in it.
    let kept_files: HashSet<String> = report
        .inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == InventoryKind::File)
        .map(|entry| entry.rel.to_slash_string())
        .filter(|rel| keep.contains(rel))
        .collect();
    let blockers: Vec<String> = report
        .blocking
        .iter()
        .filter(|issue| matches!(issue, ScanIssue::CantDelete { rel, .. } if !kept_files.contains(rel)))
        .map(ToString::to_string)
        .collect();
    if !blockers.is_empty() {
        let shown: Vec<&str> = blockers.iter().take(NAMED).map(String::as_str).collect();
        return Err(LwError::new(
            ErrorCode::PermissionDenied,
            format!("{} blocking issue(s) found: {}", blockers.len(), shown.join(", ")),
        ));
    }
    if keep.is_empty() {
        return Ok(Cleanup::All(report.inventory));
    }
    if matched.is_empty() || kind == ItemKind::File {
        return Ok(Cleanup::Nothing(kept));
    }
    Ok(Cleanup::Part(Part { scan: report.inventory, matched, kept }))
}

/// Everything kept: the scan refused the whole original with `code`.
fn whole(code: ErrorCode) -> Kept {
    if says_changed(code) {
        Kept { changed: vec![".".into()], unreadable: Vec::new() }
    } else {
        tracing::warn!(%code, "a retired original couldn't be scanned for its cleanup");
        Kept { changed: Vec::new(), unreadable: vec![".".into()] }
    }
}

impl Part {
    /// Delete what matched in the folder `root` and return what's kept, with how many files
    /// and folders went. The folder itself always stays: it holds what's kept. Something that changed
    /// since it was hashed is kept too. A deletion this account isn't allowed to make, or that
    /// fails another way, stops it (`PLAINTEXT_CLEANUP_INCOMPLETE` once something went):
    /// recovery picks up where it stopped.
    pub(super) fn remove(self, ctx: &OpContext, root: &Path, cancel: &CancelToken) -> LwResult<(Kept, u64)> {
        let Part { scan, matched, mut kept } = self;
        // Every folder that holds something kept, however deep.
        let mut holds_kept = HashSet::new();
        for rel in kept.changed.iter().chain(&kept.unreadable) {
            let mut folder = rel.as_str();
            while let Some((above, _)) = folder.rsplit_once('/') {
                holds_kept.insert(above.to_string());
                folder = above;
            }
        }
        // A folder is clean when it matched and nothing in it is kept: everything in it goes.
        let clean = |rel: &str| matched.contains(rel) && !holds_kept.contains(rel);
        let parent_clean = |rel: &RelPath| match rel.0.split_last() {
            Some((_, parent)) if !parent.is_empty() => clean(&parent.join("/")),
            _ => false,
        };
        let mut removed = 0u64;
        let mut checked = HashSet::new();
        for entry in &scan.entries {
            let rel = entry.rel.to_slash_string();
            if !matched.contains(&rel) || parent_clean(&entry.rel) {
                // Kept, or it goes with the outermost clean folder that holds it.
                continue;
            }
            let path = entry.rel.to_native(root);
            if entry.kind == InventoryKind::Dir && !clean(&rel) {
                // It keeps something, so it stays. What matches in it goes on its own.
                continue;
            }
            // No link anywhere above what's deleted.
            let folder = path.parent().ok_or_else(|| LwError::internal("a retired entry without a folder"))?;
            if checked.insert(folder.to_path_buf()) {
                check_directory_chain(folder)?;
            }
            match entry.kind {
                InventoryKind::Dir => {
                    check_directory_chain(&path)?;
                    match remove_tree_verified(&path, &subtree(&scan, entry, &path), &ctx.scan_policy, cancel) {
                        Ok(report) => removed += report.files_removed + report.dirs_removed,
                        // Changed since it was hashed, and nothing in it was deleted: kept.
                        Err(error) if error.code == ErrorCode::SourceChanged => kept.changed.push(rel),
                        Err(error) => return Err(stopped(error, removed)),
                    }
                }
                // Checked on the handle that deletes it: still the file that was hashed, and no
                // program can write to it any more.
                InventoryKind::File => match remove_entry_verified(&path, entry) {
                    Ok(()) => removed += 1,
                    // Gone already: macOS deletes `._x` with `x` where it keeps attributes in it.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound && !is_network_error(&error) => {}
                    Err(error) if fsx::is_unsafe_path_error(&error) || fsx::is_changed_error(&error) => {
                        kept.changed.push(rel);
                    }
                    Err(error) => return Err(failed_at(&rel, &error, removed)),
                },
            }
        }
        // So what's kept is named in the order of the folder.
        kept.changed.sort();
        kept.changed.dedup();
        let _ = fsx::sync_dir(root);
        Ok((kept, removed))
    }
}

/// The part of `scan` inside the folder `dir`, as a scan of `path` (that folder) would list it.
fn subtree(scan: &Inventory, dir: &InventoryEntry, path: &Path) -> Inventory {
    let depth = dir.rel.0.len();
    let entries: Vec<InventoryEntry> = scan
        .entries
        .iter()
        .filter(|entry| entry.rel.0.len() > depth && entry.rel.0[..depth] == dir.rel.0[..])
        .map(|entry| InventoryEntry { rel: RelPath(entry.rel.0[depth..].to_vec()), ..entry.clone() })
        .collect();
    let files: Vec<&InventoryEntry> = entries.iter().filter(|entry| entry.kind == InventoryKind::File).collect();
    Inventory {
        root: PathBuf::from(path),
        files: files.len() as u64,
        bytes: files.iter().map(|entry| entry.size).sum(),
        dirs: entries.len().saturating_sub(files.len()) as u64,
        entries,
        warnings: Vec::new(),
    }
}

/// A deletion that failed at `rel`, in the storage crate's words, so
/// [`super::cleanup_blocked`] can tell a refused deletion from a lost connection.
fn failed_at(rel: &str, error: &std::io::Error, removed: u64) -> LwError {
    let what = match error.raw_os_error() {
        Some(code) => format!("{:?} (os error {code})", error.kind()),
        None => format!("{:?}", error.kind()),
    };
    let code = if removed == 0 && error.kind() == std::io::ErrorKind::PermissionDenied {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::PlaintextCleanupIncomplete
    };
    LwError::new(code, format!("removed {removed} files and folders, then stopped at '{rel}': {what}"))
}

/// A verified removal of a clean folder that stopped. Once anything went, the cleanup is
/// incomplete whatever the cause, and recovery picks it up.
fn stopped(mut error: LwError, removed: u64) -> LwError {
    if removed > 0 && error.code != ErrorCode::PlaintextCleanupIncomplete {
        error.message = format!("removed {removed} files and folders, then: {}", error.message);
        error.code = ErrorCode::PlaintextCleanupIncomplete;
    }
    error
}

/// Up to [`NAMED`] paths, quoted, then how many more. The folder itself is left out.
fn named<'a>(paths: impl Iterator<Item = &'a str>) -> String {
    let paths: Vec<&str> = paths.filter(|path| *path != ".").collect();
    let mut shown: Vec<String> = paths.iter().take(NAMED).map(|path| format!("'{path}'")).collect();
    if paths.len() > NAMED {
        shown.push(format!("and {} more", paths.len() - NAMED));
    }
    shown.join(", ")
}

impl Kept {
    /// What the user needs to know about the kept original at `retired`: what's left there,
    /// unencrypted, and why. `deleted` is true when the cleanup deleted part of it, `started`
    /// when an earlier cleanup had started deleting it.
    pub(super) fn describe(&self, kind: ItemKind, retired: &Path, deleted: bool, started: bool) -> String {
        let at = retired.display();
        let original = if started {
            "Cleanup had started, and what's left of the original"
        } else {
            "The original"
        };
        let changed = named(self.changed.iter().map(String::as_str));
        let changed = if changed.is_empty() {
            String::new()
        } else {
            format!(": {changed}")
        };
        let unreadable = named(self.unreadable.iter().map(String::as_str));
        let unreadable = if unreadable.is_empty() {
            "it".to_string()
        } else {
            unreadable
        };
        let mut text = match (kind, !self.changed.is_empty(), deleted) {
            (ItemKind::File, true, _) => format!(
                "{original} changed after Lockwell copied it, so it wasn't deleted. It's still at {at} and isn't \
                 encrypted"
            ),
            (ItemKind::File, false, _) => format!(
                "Lockwell couldn't read the original at {at} to compare it with the protected copy, so it wasn't \
                 deleted. It isn't encrypted"
            ),
            (ItemKind::Directory, true, true) => format!(
                "{original} changed after Lockwell copied it. Lockwell deleted what still matched the protected copy, \
                 and kept what changed or is new, unencrypted, in {at}{changed}"
            ),
            (ItemKind::Directory, true, false) => format!(
                "{original} changed after Lockwell copied it, so Lockwell didn't delete it. It's still at {at} and \
                 isn't encrypted{changed}"
            ),
            (ItemKind::Directory, false, true) => format!(
                "Lockwell deleted what of the original still matched the protected copy. It couldn't read {unreadable} \
                 to compare it with the protected copy, so it kept that, unencrypted, in {at}"
            ),
            (ItemKind::Directory, false, false) => format!(
                "Lockwell couldn't read {unreadable} to compare it with the protected copy, so it didn't delete the \
                 original. It's still at {at} and isn't encrypted"
            ),
        };
        if kind == ItemKind::Directory && !self.changed.is_empty() && !self.unreadable.is_empty() {
            text.push_str(&format!(
                ". Lockwell couldn't read {unreadable} to compare it with the protected copy, so it kept that too"
            ));
        }
        text.push_str(
            ". The protected copy holds the original as Lockwell copied it, so what was kept may be the only copy of \
             your newest changes. Compare it with the protected item before you delete anything",
        );
        text
    }
}
