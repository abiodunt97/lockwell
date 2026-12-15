//! Bounded, no-follow, verified removal (plan section 6.2 step 8).
//!
//! Both public functions walk a plan (what is known to be in the tree) instead of a fresh
//! directory listing, so they never delete something nobody looked at. A directory that
//! gained an entry in the meantime fails to delete because it isn't empty.
//!
//! Every directory on the way down is pinned (`crate::sys::PinnedDir`): on Windows an open
//! handle that refuses rename and delete sharing, on Unix a directory descriptor used with
//! the `*at` calls. Each file and directory is checked through the handle or descriptor
//! that deletes it, right before deleting it.
//!
//! Neither function ever enters a separate file system mounted inside the tree. The scan
//! refuses one before anything is deleted, and on Unix the walk refuses a directory on
//! another device (or, on Linux, on another mount, or whose mount ID can't be read) when it
//! opens it, so a mount made after the scan stops the walk too. On Windows a mounted volume
//! is a reparse point, which the walk never opens, and a directory on another volume
//! (another volume serial number) is refused when it's opened.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use lockwell_core::error::is_network_error;
use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult};

use crate::fsx::{self, EntryType, is_changed_error, is_unsafe_path_error};
use crate::scan::{Inventory, InventoryKind, ItemFacts, ScanPolicy, diff_inventories, scan_tree};
use crate::sys::{self, FileCheck, PinnedDir, RemoveFail};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemoveReport {
    pub files_removed: u64,
    pub dirs_removed: u64,
}

/// Expected identity of a directory (volume or device plus file ID).
type DirId = Option<(u64, u128)>;

/// A file to delete: its name and, when its identity is checked, what it must still be.
type PlannedFile = (String, Option<FileCheck>);

/// What is known to be under the root, grouped by parent directory.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    /// The root's identity when it was inspected. Checked when the root is pinned, so a
    /// folder put in its place since then is never touched.
    root_id: DirId,
    files: HashMap<Vec<String>, Vec<PlannedFile>>,
    dirs: HashMap<Vec<String>, Vec<(String, DirId)>>,
    /// AppleDouble companions: a file `._x` in the same folder as a planned file or folder
    /// `x`, by folder and then by `x`. On a volume without native extended attributes (FAT,
    /// exFAT, an SMB share without streams) macOS keeps `x`'s attributes in `._x` and deletes
    /// it along with `x`. So each one is deleted right after its `x`, and one that's gone by
    /// then counts as removed.
    companions: HashMap<Vec<String>, HashMap<String, PlannedFile>>,
}

/// The name `._x` is the AppleDouble companion of: `x`.
fn companion_of(name: &str) -> Option<&str> {
    name.strip_prefix("._").filter(|main| !main.is_empty())
}

impl Plan {
    fn add_file(&mut self, rel: &[String], check: Option<FileCheck>) {
        if let Some((name, parent)) = rel.split_last() {
            self.files.entry(parent.to_vec()).or_default().push((name.clone(), check));
        }
    }

    fn add_dir(&mut self, rel: &[String], id: DirId) {
        if let Some((name, parent)) = rel.split_last() {
            self.dirs.entry(parent.to_vec()).or_default().push((name.clone(), id));
        }
    }

    /// Plan from an inventory. With `check_identity`, each file must still be the scanned
    /// file (size, modification time and file ID) when it is deleted, and each directory
    /// must still be the scanned directory (file ID) when it is opened. `root_id` is the
    /// root's file ID, read no later than the scan, or `None` to skip that check.
    pub(crate) fn from_inventory(inv: &Inventory, check_identity: bool, root_id: DirId) -> Plan {
        let mut plan = Plan { root_id, ..Plan::default() };
        for e in &inv.entries {
            match e.kind {
                InventoryKind::File => plan.add_file(&e.rel.0, check_identity.then(|| file_check(e))),
                InventoryKind::Dir => plan.add_dir(&e.rel.0, if check_identity { e.file_id } else { None }),
            }
        }
        plan.sort();
        plan
    }

    /// Sort each folder's entries, and set the AppleDouble companions apart.
    fn sort(&mut self) {
        for v in self.files.values_mut() {
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        for v in self.dirs.values_mut() {
            v.sort();
        }
        for (rel, files) in &mut self.files {
            let subdirs = self.dirs.get(rel);
            let mains: std::collections::HashSet<String> = files
                .iter()
                .map(|(name, _)| name.clone())
                .chain(subdirs.into_iter().flatten().map(|(name, _)| name.clone()))
                .collect();
            let (companions, rest): (Vec<_>, Vec<_>) =
                files.drain(..).partition(|(name, _)| companion_of(name).is_some_and(|main| mains.contains(main)));
            *files = rest;
            if !companions.is_empty() {
                let by_main = self.companions.entry(rel.clone()).or_default();
                for (name, check) in companions {
                    let main = companion_of(&name).unwrap_or_default().to_string();
                    by_main.insert(main, (name, check));
                }
            }
        }
    }

    /// Delete the AppleDouble companion of `main` in the folder `dir` (at `rel`), which was
    /// just deleted, then the companion of that companion, and so on. A companion that's gone
    /// already counts as removed: macOS deleted it with `main`.
    fn remove_companions(
        &self,
        dir: &PinnedDir,
        rel: &[String],
        main: &str,
        report: &mut RemoveReport,
    ) -> Result<(), StepFail> {
        let Some(by_main) = self.companions.get(rel) else { return Ok(()) };
        let mut main = main;
        while let Some((name, check)) = by_main.get(main) {
            match dir.remove_child_file(name, check.as_ref()) {
                Ok(()) => {}
                Err(fail) if !fail.delete_issued && fail.err.kind() == io::ErrorKind::NotFound => {}
                Err(fail) => return Err(step(rel, Some(name))(fail)),
            }
            report.files_removed += 1;
            main = name;
        }
        Ok(())
    }
}

/// What a file of the inventory must still be when it's deleted.
fn file_check(e: &crate::InventoryEntry) -> FileCheck {
    FileCheck { size: e.size, modified: e.modified, id: e.file_id, changed: e.changed, created: e.created }
}

/// The files of `current` whose change or creation time isn't the one `expected` has, where
/// both are known. The contents were hashed after `expected` was scanned, so such a file may
/// have been rewritten since with its size and its old modification time, which
/// [`diff_inventories`] can't see. `current` must have passed that comparison.
fn touched_since(expected: &Inventory, current: &Inventory) -> Vec<String> {
    fn differ(a: Option<std::time::SystemTime>, b: Option<std::time::SystemTime>) -> bool {
        matches!((a, b), (Some(a), Some(b)) if a != b)
    }
    let before = expected.by_key();
    let mut touched: Vec<String> = current
        .entries
        .iter()
        .filter(|entry| entry.kind == InventoryKind::File)
        .filter(|entry| {
            before
                .get(&entry.rel.nfc_key())
                .is_some_and(|old| differ(old.changed, entry.changed) || differ(old.created, entry.created))
        })
        .map(|entry| entry.rel.to_slash_string())
        .collect();
    touched.sort();
    touched
}

/// `SOURCE_CHANGED` when [`touched_since`] finds anything.
fn require_untouched(expected: &Inventory, current: &Inventory, what: &str) -> LwResult<()> {
    let touched = touched_since(expected, current);
    let Some(first) = touched.first() else {
        return Ok(());
    };
    let more = match touched.len() {
        1 => String::new(),
        n => format!(" and {} more", n - 1),
    };
    Err(LwError::new(
        ErrorCode::SourceChanged,
        format!("{what} changed since it was verified, nothing was removed: '{first}' has a new change time{more}"),
    ))
}

/// Delete the file at `path` only while it's still the one `entry` describes, scanned before
/// its content was verified: the same size, times and file ID, checked on the handle (Windows)
/// or in the folder (Unix) that deletes it, and on Windows with no program that can still
/// write to it. [`fsx::is_changed_error`] is true for the error of a file that changed.
pub fn remove_entry_verified(path: &Path, entry: &crate::InventoryEntry) -> io::Result<()> {
    sys::remove_file_nofollow(path, Some(&file_check(entry))).map_err(|fail| fail.err)
}

/// A failed step: the low-level failure plus where it happened.
#[derive(Debug)]
pub(crate) struct StepFail {
    fail: RemoveFail,
    rel: String,
}

fn step(rel: &[String], name: Option<&str>) -> impl FnOnce(RemoveFail) -> StepFail {
    let mut parts = rel.to_vec();
    if let Some(n) = name {
        parts.push(n.to_string());
    }
    let rel = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    };
    move |fail| StepFail { fail, rel }
}

struct Frame {
    rel: Vec<String>,
    dir: PinnedDir,
    files_done: bool,
    next_dir: usize,
}

/// Delete everything in `plan` and then `root` itself, depth first: in each directory
/// the files first, then each subdirectory (recursively), then the directory once empty.
/// Each AppleDouble companion goes right after the file or folder it belongs to.
///
/// A folder without owner write permission gets it for the deletions inside it, and its
/// old permissions back before it's deleted itself or when the removal stops.
pub(crate) fn delete_plan(root: &Path, plan: &Plan, report: &mut RemoveReport) -> Result<(), StepFail> {
    let no_files = Vec::new();
    let no_dirs = Vec::new();
    let root_dir = PinnedDir::open(root).map_err(|e| step(&[], None)(RemoveFail::before(e)))?;
    if let (Some(want), Some(got)) = (plan.root_id, root_dir.id())
        && want != got
    {
        return Err(step(&[], None)(RemoveFail::before(fsx::changed_error("was replaced by another directory"))));
    }
    let mut stack = vec![Frame { rel: Vec::new(), dir: root_dir, files_done: false, next_dir: 0 }];

    while let Some(top) = stack.last_mut() {
        if !top.files_done {
            // Best effort: when it fails (not the owner), the unlinks below report the real error.
            let _ = top.dir.make_writable();
            for (name, check) in plan.files.get(&top.rel).unwrap_or(&no_files) {
                top.dir.remove_child_file(name, check.as_ref()).map_err(step(&top.rel, Some(name)))?;
                report.files_removed += 1;
                plan.remove_companions(&top.dir, &top.rel, name, report)?;
            }
            top.files_done = true;
            continue;
        }
        let subdirs = plan.dirs.get(&top.rel).unwrap_or(&no_dirs);
        if let Some((name, want_id)) = subdirs.get(top.next_dir) {
            top.next_dir += 1;
            let child = top.dir.open_child(name).map_err(|e| step(&top.rel, Some(name))(RemoveFail::before(e)))?;
            // The pinned directory must be the scanned one, or nothing in it is touched.
            if let (Some(want), Some(got)) = (want_id, child.id())
                && *want != got
            {
                let fail = RemoveFail::before(fsx::changed_error("was replaced by another directory"));
                return Err(step(&top.rel, Some(name))(fail));
            }
            let mut rel = top.rel.clone();
            rel.push(name.clone());
            stack.push(Frame { rel, dir: child, files_done: false, next_dir: 0 });
            continue;
        }
        let Some(frame) = stack.pop() else { break };
        let id = frame.dir.id();
        // Unpin first: the directory can't be deleted while this process holds it open.
        // That also gives it back its own permissions.
        drop(frame.dir);
        match (stack.last(), frame.rel.split_last()) {
            (Some(parent), Some((name, _))) => {
                parent.dir.remove_child_dir(name, id).map_err(step(&parent.rel, Some(name)))?;
                report.dirs_removed += 1;
                plan.remove_companions(&parent.dir, &parent.rel, name, report)?;
            }
            _ => {
                sys::remove_dir_nofollow(root, id).map_err(step(&[], None))?;
                report.dirs_removed += 1;
            }
        }
    }
    Ok(())
}

fn describe(fail: &StepFail) -> String {
    let err = &fail.fail.err;
    let what = if is_unsafe_path_error(err) || is_changed_error(err) {
        err.to_string()
    } else {
        match err.raw_os_error() {
            Some(code) => format!("{:?} (os error {code})", err.kind()),
            None => format!("{:?}", err.kind()),
        }
    };
    format!("'{}': {what}", fail.rel)
}

/// Code for a failure before anything was deleted.
fn code_before_deletion(err: &io::Error) -> ErrorCode {
    if is_unsafe_path_error(err) {
        ErrorCode::PathUnsafe
    } else if is_network_error(err) {
        // Before the `NotFound` test: a lost share (Windows os error 53 or 67) has that kind.
        ErrorCode::NetworkUnavailable
    } else if is_changed_error(err)
        || matches!(
            err.kind(),
            io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    {
        // An entry that vanished since the rescan is a changed tree too.
        ErrorCode::SourceChanged
    } else if sys::is_sharing_violation(err) {
        ErrorCode::ItemBusy
    } else {
        // "Something unexpected went wrong. No data was deleted." is accurate here.
        lockwell_core::error::classify_io(err).unwrap_or(ErrorCode::Internal)
    }
}

/// A failed [`remove_tree_verified_detailed`] or [`remove_file_verified_detailed`]: the
/// error, and when a step on an entry failed, which entry and why, so a caller can act on
/// the cause without reading the message.
#[derive(Debug)]
pub struct RemoveFailure {
    /// The same error the plain functions return.
    pub error: LwError,
    /// The entry the removal stopped at, relative to the root of a tree (`.` for the root
    /// itself), or the file's name for a single file. `None` when it stopped before it got
    /// to an entry (the rescan or the comparison).
    pub rel: Option<String>,
    /// The kind of the I/O error of that step. `PermissionDenied` (EPERM or EACCES on Unix,
    /// access denied on Windows) means this account isn't allowed to delete the entry.
    pub kind: Option<io::ErrorKind>,
}

impl RemoveFailure {
    /// True when the file system refused to delete the entry for lack of permission.
    pub fn is_refused(&self) -> bool {
        self.kind == Some(io::ErrorKind::PermissionDenied)
    }
}

impl From<LwError> for RemoveFailure {
    fn from(error: LwError) -> Self {
        Self { error, rel: None, kind: None }
    }
}

/// [`verified_failure`] with the entry and the I/O error kind kept.
fn detailed_failure(fail: StepFail, report: &RemoveReport) -> RemoveFailure {
    let rel = Some(fail.rel.clone());
    let kind = Some(fail.fail.err.kind());
    RemoveFailure { error: verified_failure(fail, report), rel, kind }
}

fn verified_failure(fail: StepFail, report: &RemoveReport) -> LwError {
    let started = fail.fail.delete_issued || report.files_removed > 0 || report.dirs_removed > 0;
    if started {
        return LwError::new(
            ErrorCode::PlaintextCleanupIncomplete,
            format!(
                "removed {} files and {} folders, then stopped at {}",
                report.files_removed,
                report.dirs_removed,
                describe(&fail)
            ),
        );
    }
    LwError::new(code_before_deletion(&fail.fail.err), format!("nothing was removed, stopped at {}", describe(&fail)))
}

/// Remove the user tree at `root` only if it still matches `expected` exactly.
///
/// 1. Rescan `root` with `policy`. Any blocking issue: the code from
///    [`crate::scan::ScanReport::into_inventory`] (normally `PATH_UNSAFE`), nothing deleted.
/// 2. Compare with `expected` (`diff_inventories`, which includes file IDs), then the files'
///    change and creation times where both have them. Any difference: `SOURCE_CHANGED`,
///    nothing deleted. So `expected` must come from a scan of the same path, and the content
///    must have been verified after that scan: whatever changed since the scan stops this.
/// 3. Delete files, then directories deepest first, re-checking each entry with
///    `lstat` immediately before deleting it. Clear read-only attributes first on Windows.
///    A link or reparse point appearing mid-way stops with `PATH_UNSAFE`.
/// 4. Any failure after the first deletion: `PLAINTEXT_CLEANUP_INCOMPLETE` with counts.
///
/// Doesn't move anything to a recycle bin.
///
/// Details of this implementation:
///
/// * `root` itself is removed last and counted in `dirs_removed`.
/// * The check in step 3 is made on the same handle (Windows) or directory descriptor
///   (Unix) that deletes the entry. A file must still be the rescanned file: same size,
///   modification time and file ID, and the same change time (Linux, macOS, Windows) and
///   creation time (where the file system has one), which catch a rewrite within the
///   modification time's resolution or one that put it back. A directory must still have
///   its rescanned file ID when it is opened, before anything inside it is deleted. The root
///   must still have the file ID it had before the rescan. So a folder moved away and
///   replaced by a new one, or a file replaced by a different file of the same size, is
///   never deleted. (The times aren't compared on Unix systems other than Linux and macOS.)
/// * Where the file system doesn't keep file IDs (Linux FAT, exFAT, CIFS with
///   `noserverino`), they change when the kernel loads an item again, so they aren't
///   compared: a file is checked by its size and times (on FAT and exFAT the creation
///   time tells a file put in another's place apart), and the caller's digests, taken
///   before `expected`, decide the content. Linux FAT and exFAT don't keep change times
///   either, so those aren't compared there.
/// * A separate file system mounted inside the tree is never entered: the rescan refuses
///   it (`PATH_UNSAFE`, nothing deleted), and the walk refuses one mounted after the rescan.
///   So does a second path to the same item (`SameItem`, see [`scan_tree`]).
/// * A `._x` file next to a file or folder `x` (where macOS keeps `x`'s extended attributes
///   on FAT, exFAT and SMB shares without streams, and deletes it with `x`) is deleted right
///   after `x`, and counts as removed when it's gone by then.
/// * Read-only on Windows: the deletion ignores the attribute
///   (`FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`). File systems without that flag get
///   the attribute cleared on the open handle first. On Unix a directory without owner
///   write permission gets it added (through its descriptor) so its entries can go, and
///   its own permissions back when the removal stops or before it's deleted itself.
/// * Step 3 and step 4 together: a link, reparse point or change found before anything
///   was deleted gives `PATH_UNSAFE` or `SOURCE_CHANGED`. A first delete request that the
///   file system refuses outright (no permission, a running program, a sharing violation,
///   a directory that isn't empty) deleted nothing either and gets the matching code
///   (`PERMISSION_DENIED`, `ITEM_BUSY` or `SOURCE_CHANGED`). Once a deletion may have
///   happened, every stop (including a link found mid-way, or a lost network connection
///   during a delete request) gives `PLAINTEXT_CLEANUP_INCOMPLETE`, because the caller
///   must run recovery.
/// * `cancel` is honoured until the first deletion. After that the cleanup runs to the
///   end, since stopping half-way only leaves more plaintext behind.
pub fn remove_tree_verified(
    root: &Path,
    expected: &Inventory,
    policy: &ScanPolicy,
    cancel: &CancelToken,
) -> LwResult<RemoveReport> {
    remove_tree_verified_detailed(root, expected, policy, cancel).map_err(|failure| failure.error)
}

/// [`remove_tree_verified`], with the entry it stopped at and the cause on failure.
pub fn remove_tree_verified_detailed(
    root: &Path,
    expected: &Inventory,
    policy: &ScanPolicy,
    cancel: &CancelToken,
) -> Result<RemoveReport, RemoveFailure> {
    cancel.check()?;
    // Taken before the rescan: the root pinned for deletion must still be this folder.
    let root_id = fsx::real_dir_info(root)?.file_id;
    let current = scan_tree(root, policy, cancel)?.into_inventory()?;
    let changes = diff_inventories(expected, &current);
    if !changes.is_empty() {
        let shown: Vec<String> = changes.iter().take(5).map(ToString::to_string).collect();
        let more = if changes.len() > 5 {
            format!(" and {} more", changes.len() - 5)
        } else {
            String::new()
        };
        return Err(LwError::new(
            ErrorCode::SourceChanged,
            format!("the folder changed since it was verified, nothing was removed: {}{more}", shown.join(", ")),
        )
        .into());
    }
    require_untouched(expected, &current, "the folder")?;
    cancel.check()?;
    let plan = Plan::from_inventory(&current, true, root_id);
    let mut report = RemoveReport::default();
    delete_plan(root, &plan, &mut report).map_err(|f| detailed_failure(f, &report))?;
    Ok(report)
}

/// Remove the one regular file at `path` only if it still matches `expected`, a single-file
/// inventory from [`crate::scan::scan_file`] of the same path, made before its content was
/// verified. The file counterpart of [`remove_tree_verified`], with the same rules:
///
/// 1. Rescan `path` with [`crate::scan::scan_file`]. Any blocking issue: that code, nothing
///    deleted.
/// 2. Compare with `expected` ([`diff_inventories`], which includes the file ID), then the
///    change and creation times where both have them. Any difference, or an `expected` that isn't a single-file inventory of this path:
///    `SOURCE_CHANGED`, nothing deleted.
/// 3. Pin the parent folder, then delete the file through a handle (Windows) or directory
///    descriptor (Unix) that checks size, modification time and file ID first. A read-only
///    attribute doesn't stop it.
/// 4. A failure before the delete request deleted nothing and gets the matching code
///    (`PATH_UNSAFE`, `SOURCE_CHANGED`, `ITEM_BUSY`, `PERMISSION_DENIED`). A failure after
///    the request may have deleted the file: `PLAINTEXT_CLEANUP_INCOMPLETE`.
///
/// `cancel` is honoured until the delete request.
pub fn remove_file_verified(
    path: &Path,
    expected: &Inventory,
    policy: &ScanPolicy,
    cancel: &CancelToken,
) -> LwResult<RemoveReport> {
    remove_file_verified_detailed(path, expected, policy, cancel).map_err(|failure| failure.error)
}

/// [`remove_file_verified`], with the entry it stopped at and the cause on failure.
pub fn remove_file_verified_detailed(
    path: &Path,
    expected: &Inventory,
    policy: &ScanPolicy,
    cancel: &CancelToken,
) -> Result<RemoveReport, RemoveFailure> {
    cancel.check()?;
    let current = crate::scan::scan_file(path, policy, cancel)?.into_inventory()?;
    let single = |inv: &Inventory| {
        inv.entries.len() == 1 && inv.entries[0].kind == InventoryKind::File && inv.root == current.root
    };
    if !single(expected) || !single(&current) || expected.entries[0].rel != current.entries[0].rel {
        return Err(LwError::new(
            ErrorCode::SourceChanged,
            "the file isn't the one that was verified, nothing was removed",
        )
        .into());
    }
    let changes = diff_inventories(expected, &current);
    if let Some(change) = changes.first() {
        return Err(LwError::new(
            ErrorCode::SourceChanged,
            format!("the file changed since it was verified, nothing was removed: {change}"),
        )
        .into());
    }
    require_untouched(expected, &current, "the file")?;
    cancel.check()?;
    let entry = &current.entries[0];
    let name = &entry.rel.0[0];
    let check = file_check(entry);
    let mut report = RemoveReport::default();
    let parent = PinnedDir::open(&current.root)
        .map_err(|e| detailed_failure(step(&[], None)(RemoveFail::before(e)), &report))?;
    parent.remove_child_file(name, Some(&check)).map_err(|f| detailed_failure(step(&[], Some(name))(f), &report))?;
    report.files_removed = 1;
    Ok(report)
}

/// Walk an app-owned tree without following anything. Any link, reparse point, special
/// file, non-UTF-8 name or separate file system (a folder on another device, or on Linux
/// any mount, the root included, or anything whose mount ID can't be read), and a folder
/// reached twice, gives `PATH_UNSAFE` before anything is deleted.
fn app_owned_plan(root: &Path) -> LwResult<Plan> {
    let root_id = fsx::real_dir_info(root)?.file_id;
    let io_root =
        fsx::verbatim_path(root).map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "resolving the root", &e))?;
    let io_fail = |ctx: &str, e: &io::Error| {
        if is_network_error(e) {
            LwError::from_io(ErrorCode::NetworkUnavailable, ctx, e)
        } else {
            fsx::map_io_error(ErrorCode::Internal, ctx, e)
        }
    };
    let boundary = |rel: &str, crossed: Option<bool>| match crossed {
        Some(false) => Ok(()),
        Some(true) => Err(LwError::new(
            ErrorCode::PathUnsafe,
            format!("app-owned tree contains a separate file system at '{rel}', nothing was removed"),
        )),
        None => Err(LwError::new(
            ErrorCode::PathUnsafe,
            format!(
                "this system doesn't report mount IDs, so Lockwell can't tell whether '{rel}' in an app-owned tree is \
                 a separate file system, nothing was removed"
            ),
        )),
    };
    let (_, root_facts) = sys::mount_facts(&io_root).map_err(|e| io_fail("inspecting an app-owned folder", &e))?;
    let parent_facts = sys::parent_facts(&io_root).map_err(|e| io_fail("inspecting an app-owned folder", &e))?;
    boundary(".", parent_facts.folder_boundary(&root_facts))?;
    // Everything below is on the root's file system (checked for each entry). Where it
    // doesn't keep file IDs (Linux FAT, exFAT, CIFS with noserverino) they aren't compared:
    // they change when the kernel loads a folder again. When it can't be told, they are.
    let ids_kept = fsx::file_ids_kept(&io_root);
    let network = matches!(sys::is_network_path(&io_root), Ok(true));
    let root_id = root_id.filter(|_| ids_kept);
    // Every folder's file ID, so a folder reached twice (a link made on a file server looks
    // like an ordinary folder) is refused before its target's files are deleted. 0 means a
    // file system without file IDs. With each one, what tells it from another folder with a
    // file ID made up from its path ([`ItemFacts`]). `None` for the root, which always
    // counts.
    let mut folder_ids: HashMap<(u64, u128), Option<ItemFacts>> = root_id.into_iter().map(|id| (id, None)).collect();
    let mut plan = Plan { root_id, ..Plan::default() };
    let mut pending: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(dir_rel) = pending.pop() {
        let dir_path = dir_rel.iter().fold(io_root.clone(), |p, c| p.join(c));
        let read = fs::read_dir(&dir_path).map_err(|e| io_fail("listing an app-owned directory", &e))?;
        for item in read {
            let entry = item.map_err(|e| io_fail("listing an app-owned directory", &e))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(LwError::new(
                    ErrorCode::PathUnsafe,
                    "app-owned tree contains a name that isn't valid Unicode",
                ));
            };
            let mut rel = dir_rel.clone();
            rel.push(name.to_string());
            let (info, facts) =
                sys::mount_facts(&dir_path.join(name)).map_err(|e| io_fail("inspecting an app-owned entry", &e))?;
            if info.cloud_placeholder {
                return Err(LwError::new(
                    ErrorCode::PathUnsafe,
                    format!("app-owned tree contains a cloud placeholder at '{}', nothing was removed", rel.join("/")),
                ));
            }
            if matches!(info.entry_type, EntryType::Symlink | EntryType::ReparsePoint | EntryType::Other) {
                return Err(LwError::new(
                    ErrorCode::PathUnsafe,
                    format!(
                        "app-owned tree contains a link, reparse point or special file at '{}', nothing was removed",
                        rel.join("/")
                    ),
                ));
            }
            // Every folder must be on the root's file system. Files are only checked for a
            // mount (Linux), because overlayfs gives a file the device of its layer.
            boundary(
                &rel.join("/"),
                match info.entry_type {
                    EntryType::Dir => root_facts.folder_boundary(&facts),
                    _ => root_facts.file_boundary(&facts),
                },
            )?;
            if info.entry_type == EntryType::Dir {
                let id = info.file_id.filter(|(_, index)| ids_kept && *index != 0);
                if let Some(id) = id {
                    let item = ItemFacts::of(&info);
                    // On a network share 2 folders count as 1 only when their times match
                    // too, as in the scan (`Scanner::same_item`).
                    let reached_twice = match folder_ids.get(&id) {
                        None => false,
                        Some(None) => true,
                        Some(Some(first)) => !network || first.agree(&item),
                    };
                    if reached_twice {
                        return Err(LwError::new(
                            ErrorCode::PathUnsafe,
                            format!(
                                "app-owned tree reaches the same folder twice, at '{}' (a link made on a file server \
                                 looks like an ordinary folder there), nothing was removed",
                                rel.join("/")
                            ),
                        ));
                    }
                    folder_ids.entry(id).or_insert(Some(item));
                }
                plan.add_dir(&rel, id);
                pending.push(rel);
            } else {
                plan.add_file(&rel, None);
            }
        }
    }
    plan.sort();
    Ok(plan)
}

/// Remove an app-owned directory tree (staging ciphertext, probe directories). The caller
/// must have verified ownership first (for example a transaction marker with the right
/// operation ID). No-follow: a link or reparse point anywhere stops with `PATH_UNSAFE`
/// and nothing more is deleted.
///
/// The whole tree is walked first, so a link anywhere is refused before the first
/// deletion. Each directory, the root included, must still have the file ID it had during
/// that walk when it is opened for deletion, where the file system keeps file IDs
/// ([`fsx::file_ids_kept`]). `root` itself is removed last and counted in
/// `dirs_removed`. Errors after a deletion carry the counts in the message.
pub fn remove_app_owned_tree(root: &Path) -> LwResult<RemoveReport> {
    let plan = app_owned_plan(root)?;
    let mut report = RemoveReport::default();
    delete_plan(root, &plan, &mut report).map_err(|f| {
        let err = &f.fail.err;
        let code = if is_unsafe_path_error(err) || is_changed_error(err) {
            ErrorCode::PathUnsafe
        } else if is_network_error(err) {
            ErrorCode::NetworkUnavailable
        } else if sys::is_sharing_violation(err) || err.kind() == io::ErrorKind::DirectoryNotEmpty {
            ErrorCode::ItemBusy
        } else {
            lockwell_core::error::classify_io(err).unwrap_or(ErrorCode::Internal)
        };
        LwError::new(
            code,
            format!(
                "removed {} files and {} folders of an app-owned tree, then stopped at {}",
                report.files_removed,
                report.dirs_removed,
                describe(&f)
            ),
        )
    })?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_codes_depend_on_whether_deletion_started() {
        let unsafe_fail = || StepFail {
            fail: RemoveFail::before(fsx::unsafe_path_error("is a link or reparse point")),
            rel: "x".into(),
        };
        let none = RemoveReport::default();
        assert_eq!(verified_failure(unsafe_fail(), &none).code, ErrorCode::PathUnsafe);
        let some = RemoveReport { files_removed: 2, dirs_removed: 0 };
        let err = verified_failure(unsafe_fail(), &some);
        assert_eq!(err.code, ErrorCode::PlaintextCleanupIncomplete);
        assert!(err.message.contains("removed 2 files and 0 folders"), "{}", err.message);
        let changed = StepFail { fail: RemoveFail::before(fsx::changed_error("size changed")), rel: "y".into() };
        assert_eq!(verified_failure(changed, &none).code, ErrorCode::SourceChanged);
        let issued = StepFail { fail: RemoveFail::during(io::Error::other("lost")), rel: "z".into() };
        assert_eq!(verified_failure(issued, &none).code, ErrorCode::PlaintextCleanupIncomplete);
    }

    /// The tree changes after the plan was made: a scanned directory is replaced by a
    /// junction to somewhere else. Deletion must stop at the junction and the junction's
    /// target must survive.
    #[cfg(windows)]
    #[test]
    fn stale_plan_stops_at_a_swapped_in_junction() {
        let t = tempfile::tempdir().unwrap();
        let outside = t.path().join("outside");
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("file.txt"), b"precious").unwrap();
        fs::write(outside.join("sub").join("deep.txt"), b"precious too").unwrap();

        let root = t.path().join("root");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("file.txt"), b"precious").unwrap();
        fs::write(root.join("zzz.txt"), b"z").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);

        // Swap root/sub for a junction pointing outside the tree.
        fs::remove_file(root.join("sub").join("file.txt")).unwrap();
        fs::remove_dir(root.join("sub")).unwrap();
        let out = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(root.join("sub"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(out.status.success());

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_unsafe_path_error(&fail.fail.err), "{fail:?}");
        assert_eq!(fail.rel, "sub");
        assert_eq!(report, RemoveReport { files_removed: 1, dirs_removed: 0 });
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::PlaintextCleanupIncomplete);
        assert_eq!(fs::read(outside.join("file.txt")).unwrap(), b"precious");
        assert_eq!(fs::read(outside.join("sub").join("deep.txt")).unwrap(), b"precious too");
        assert!(root.join("sub").exists(), "the junction itself is left alone");
    }

    /// A file that changed size after the plan was made isn't deleted.
    #[test]
    fn stale_plan_stops_at_a_resized_file() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), b"short").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        fs::write(root.join("a.txt"), b"much longer content now").unwrap();
        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::SourceChanged);
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"much longer content now");
    }

    /// A folder replaced after the plan was made (moved away, a new one with the same name
    /// and a same-size file created) is a different folder. Nothing in it may be deleted.
    #[test]
    fn stale_plan_stops_at_a_replaced_directory() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs").join("readme.md"), b"verified").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);

        fs::rename(root.join("docs"), t.path().join("docs-moved")).unwrap();
        fs::create_dir(root.join("docs")).unwrap();
        fs::write(root.join("docs").join("readme.md"), b"NEW DATA").unwrap();

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(fail.rel, "docs");
        assert_eq!(report, RemoveReport::default());
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::SourceChanged);
        assert_eq!(fs::read(root.join("docs").join("readme.md")).unwrap(), b"NEW DATA");
        assert_eq!(fs::read(t.path().join("docs-moved").join("readme.md")).unwrap(), b"verified");
    }

    /// The root itself replaced after the plan was made (moved away, a different folder
    /// put in its place) is a different folder. Nothing in it may be deleted, even by an
    /// app-owned plan, whose files carry no identity check.
    #[test]
    fn stale_plan_stops_at_a_replaced_root() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("staging");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("f.bin"), b"app data").unwrap();
        let plan = app_owned_plan(&root).unwrap();

        fs::rename(&root, t.path().join("staging-moved")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(root.join("f.bin"), b"someone else's data").unwrap();

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(fail.rel, ".");
        assert_eq!(report, RemoveReport::default());
        assert_eq!(fs::read(root.join("f.bin")).unwrap(), b"someone else's data");
        assert_eq!(fs::read(t.path().join("staging-moved").join("f.bin")).unwrap(), b"app data");
    }

    /// A file replaced by a different file of the same size isn't the verified file.
    #[test]
    fn stale_plan_stops_at_a_replaced_same_size_file() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);

        // The new file exists before the old one goes, so it can't reuse its file ID.
        fs::write(root.join("a.new"), b"ALPHA").unwrap();
        fs::rename(root.join("a.new"), root.join("a.txt")).unwrap();

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(fail.rel, "a.txt");
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::SourceChanged);
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"ALPHA");
    }

    /// A file changed in place (same file, same size, new modification time) isn't the
    /// verified content any more.
    #[test]
    fn stale_plan_stops_at_a_file_changed_in_place() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);

        let mut f = fs::OpenOptions::new().write(true).open(root.join("a.txt")).unwrap();
        std::io::Write::write_all(&mut f, b"ALPHA").unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)).unwrap();
        drop(f);

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::SourceChanged);
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"ALPHA");
    }

    /// An entry that vanished between the rescan and its deletion means the tree changed.
    /// Before anything was deleted that's `SOURCE_CHANGED`, not an internal error.
    #[test]
    fn vanished_entry_before_deletion_is_source_changed() {
        let gone = StepFail { fail: RemoveFail::before(io::Error::from(io::ErrorKind::NotFound)), rel: "x".into() };
        assert_eq!(verified_failure(gone, &RemoveReport::default()).code, ErrorCode::SourceChanged);
    }

    /// The very first delete request is refused (a directory that gained an entry isn't
    /// empty). The file system did nothing, so it's a clean failure with nothing removed,
    /// not PLAINTEXT_CLEANUP_INCOMPLETE.
    #[test]
    fn refused_first_delete_is_a_clean_failure() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(root.join("d")).unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        fs::write(root.join("d").join("new.txt"), b"added later").unwrap();
        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert_eq!(fail.rel, "d");
        assert!(!fail.fail.delete_issued, "a refused request isn't an issued delete: {fail:?}");
        assert_eq!(report, RemoveReport::default());
        let err = verified_failure(fail, &report);
        assert_eq!(err.code, ErrorCode::SourceChanged, "{}", err.message);
        assert!(err.message.contains("nothing was removed"), "{}", err.message);
        assert_eq!(fs::read(root.join("d").join("new.txt")).unwrap(), b"added later");
    }

    /// A deletion the file system refuses after the rescan keeps the entry and I/O cause.
    #[test]
    fn a_refused_deletion_names_the_entry_and_the_cause() {
        let denied = StepFail {
            fail: RemoveFail::before(io::Error::from(io::ErrorKind::PermissionDenied)),
            rel: "sub/b.txt".into(),
        };
        let failure = detailed_failure(denied, &RemoveReport::default());
        assert!(failure.is_refused(), "{failure:?}");
        assert_eq!(failure.rel.as_deref(), Some("sub/b.txt"), "{failure:?}");
        assert_eq!(failure.kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// A file system mounted after the plan was made (here even a plan without identity
    /// checks, as for app-owned trees) is never entered: its files survive.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn stale_plan_never_enters_a_mounted_file_system() {
        crate::test_mounts::with_mounts("remove::tests::stale_plan_never_enters_a_mounted_file_system", |mounter| {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("root");
            fs::create_dir_all(root.join("nas")).unwrap();
            fs::write(root.join("a.txt"), b"a").unwrap();
            fs::write(root.join("nas").join("own.txt"), b"under the mount").unwrap();
            let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
            let plan = Plan::from_inventory(&inv, false, None);
            let _nas = mounter.new_fs(&root.join("nas"));
            fs::write(root.join("nas").join("own.txt"), b"precious").unwrap();
            let mut report = RemoveReport::default();
            let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
            assert!(is_unsafe_path_error(&fail.fail.err), "{fail:?}");
            assert_eq!(fail.rel, "nas");
            assert_eq!(fs::read(root.join("nas").join("own.txt")).unwrap(), b"precious");
        });
    }

    /// Each `._x` goes right after `x`, the file or folder it belongs to. One that's already
    /// gone then (macOS deletes it with `x` on FAT, exFAT and SMB shares without streams)
    /// counts as removed, also where `x` sorts before `._x` (`-a`, as about 1 in 64 encrypted
    /// names do). A `._` file without its `x` is an ordinary file.
    #[test]
    fn appledouble_companions_go_with_their_item() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        for rel in ["-a", "._-a", "b", "._b", "._orphan", "d/x", "._d", "._._b"] {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, rel).unwrap();
        }
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        let top: Vec<&str> = plan.files[&Vec::new()].iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(top, ["-a", "._orphan", "b"]);
        let companions = &plan.companions[&Vec::new()];
        assert_eq!(companions["-a"].0, "._-a");
        assert_eq!(companions["b"].0, "._b");
        assert_eq!(companions["._b"].0, "._._b");
        assert_eq!(companions["d"].0, "._d");

        // As macOS does on FAT: `._-a` and `._d` vanish before their turn.
        fs::remove_file(root.join("._-a")).unwrap();
        fs::remove_file(root.join("._d")).unwrap();
        let mut report = RemoveReport::default();
        delete_plan(&root, &plan, &mut report).unwrap();
        assert_eq!(report, RemoveReport { files_removed: 8, dirs_removed: 2 });
        assert!(!root.exists());
    }

    /// A companion that changed is still checked like any file, and stops the removal.
    #[test]
    fn a_changed_appledouble_companion_stops_the_removal() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a"), b"a").unwrap();
        fs::write(root.join("._a"), b"attributes").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        fs::write(root.join("._a"), b"other attributes").unwrap();
        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert_eq!(fail.rel, "._a");
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(fs::read(root.join("._a")).unwrap(), b"other attributes");
    }

    /// A same-size rewrite that put the old modification time back is still a change: the
    /// change time moved, and nobody can set it back.
    #[cfg(unix)]
    #[test]
    fn stale_plan_stops_at_a_rewrite_with_the_old_modification_time() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        let modified = fs::metadata(root.join("a.txt")).unwrap().modified().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));
        let f = fs::OpenOptions::new().write(true).open(root.join("a.txt")).unwrap();
        std::io::Write::write_all(&mut &f, b"ALPHA").unwrap();
        f.set_modified(modified).unwrap();
        drop(f);
        assert_eq!(fs::metadata(root.join("a.txt")).unwrap().modified().unwrap(), modified);

        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert!(is_changed_error(&fail.fail.err), "{fail:?}");
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::SourceChanged);
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"ALPHA");
    }

    /// Cleanup gives a folder without owner write permission that permission while it
    /// deletes the entries in it. A removal that stops puts the old permissions back, and so
    /// does one that finishes, right before the emptied folder goes.
    #[cfg(unix)]
    #[test]
    fn folder_permissions_come_back_when_the_removal_stops() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(root.join("locked")).unwrap();
        fs::write(root.join("locked").join("a.txt"), b"short").unwrap();
        fs::write(root.join("locked").join("b.txt"), b"b").unwrap();
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);

        // The first check fails: nothing removed, and no folder's permissions changed.
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("locked").join("a.txt"), b"much longer now").unwrap();
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert_eq!(fail.rel, "locked/a.txt");
        assert_eq!(report, RemoveReport::default());
        assert_eq!((mode(&root), mode(&root.join("locked"))), (0o555, 0o555));

        // Unchanged: everything goes, the read-only folders included.
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("locked").join("a.txt"), b"short").unwrap();
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let mut report = RemoveReport::default();
        delete_plan(&root, &Plan::from_inventory(&inv, true, None), &mut report).unwrap();
        assert_eq!(report, RemoveReport { files_removed: 2, dirs_removed: 2 });
        assert!(!root.exists());
    }

    /// A file added to a directory after the plan was made keeps that directory alive.
    #[test]
    fn stale_plan_never_deletes_unknown_entries() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("d").join("known.txt"), b"k").unwrap();
        let inv = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
        let plan = Plan::from_inventory(&inv, true, None);
        fs::write(root.join("d").join("unknown.txt"), b"u").unwrap();
        let mut report = RemoveReport::default();
        let fail = delete_plan(&root, &plan, &mut report).unwrap_err();
        assert_eq!(fail.rel, "d");
        assert_eq!(fs::read(root.join("d").join("unknown.txt")).unwrap(), b"u");
        assert!(!root.join("d").join("known.txt").exists());
        assert_eq!(verified_failure(fail, &report).code, ErrorCode::PlaintextCleanupIncomplete);
    }
}
