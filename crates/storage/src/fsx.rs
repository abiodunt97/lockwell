//! Low-level no-follow, no-replace and durable file operations.
//!
//! Windows: use `windows-sys` directly where `std` would follow reparse points or replace
//! destinations (`std::fs::rename` replaces on Windows). Unix: `libc`.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockwell_core::error::is_network_error;
use lockwell_core::layout::temp_name;
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId};

use crate::sys;

/// What a path is, determined without following links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    File,
    Dir,
    /// Unix symlink or Windows symbolic link.
    Symlink,
    /// Any other Windows reparse point: junction, mount point, cloud placeholder, dedup, ...
    ReparsePoint,
    /// FIFO, socket, device or anything else that is not a regular file or directory.
    Other,
}

/// Metadata of one path, read without following links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub entry_type: EntryType,
    /// Size in bytes for files. 0 for directories.
    pub len: u64,
    pub modified: Option<SystemTime>,
    /// The change time: Unix `st_ctime`, Windows `ChangeTime`. Any write or metadata
    /// change sets it, and programs can't set it back.
    pub changed: Option<SystemTime>,
    /// The creation time, where the platform reports it.
    pub created: Option<SystemTime>,
    pub readonly: bool,
    /// Windows hidden attribute, or a dot-prefixed name on Unix.
    pub hidden: bool,
    /// Hard link count when the platform reports it.
    pub nlink: Option<u64>,
    /// Volume serial plus file index on Windows, device plus inode on Unix. On Linux FAT,
    /// exFAT and CIFS with `noserverino` the inode number changes when the kernel loads the
    /// item again ([`file_ids_kept`]).
    pub file_id: Option<(u64, u128)>,
    /// Windows cloud files placeholder (OneDrive and similar), offline or recall-on-access.
    pub cloud_placeholder: bool,
}

impl EntryInfo {
    /// True for symlinks and every other reparse point.
    pub fn is_link_or_reparse(&self) -> bool {
        matches!(self.entry_type, EntryType::Symlink | EntryType::ReparsePoint)
    }
}

// ---------------------------------------------------------------------------------------
// Error markers
// ---------------------------------------------------------------------------------------

/// Carried inside an `io::Error` when a path is a link, reparse point or special file.
#[derive(Debug)]
struct UnsafePath(&'static str);

impl fmt::Display for UnsafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsafe path: {}", self.0)
    }
}

impl std::error::Error for UnsafePath {}

/// Carried inside an `io::Error` when an entry no longer matches what was expected.
#[derive(Debug)]
struct EntryChanged(&'static str);

impl fmt::Display for EntryChanged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entry changed: {}", self.0)
    }
}

impl std::error::Error for EntryChanged {}

pub(crate) fn unsafe_path_error(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, UnsafePath(what))
}

pub(crate) fn changed_error(what: &'static str) -> io::Error {
    io::Error::other(EntryChanged(what))
}

/// True when an error from this crate means the path is a link, reparse point or special
/// file (for example [`open_read_nofollow`] on a junction). Map it to `PATH_UNSAFE`.
pub fn is_unsafe_path_error(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<UnsafePath>())
}

/// True when an error from this crate means an entry changed between a check and its use
/// (for example a file whose size differs from the inventory at removal time).
pub fn is_changed_error(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<EntryChanged>())
}

/// Map an `io::Error` from this crate to a Lockwell error: unsafe paths give
/// `PATH_UNSAFE`, changed entries `SOURCE_CHANGED`, Windows sharing violations
/// `ITEM_BUSY`, everything else goes through [`LwError::from_io`] with `fallback`.
pub fn map_io_error(fallback: ErrorCode, context: &str, err: &io::Error) -> LwError {
    if is_unsafe_path_error(err) {
        return LwError::new(ErrorCode::PathUnsafe, format!("{context}: {err}"));
    }
    if is_changed_error(err) {
        return LwError::new(ErrorCode::SourceChanged, format!("{context}: {err}"));
    }
    if sys::is_sharing_violation(err) {
        return LwError::from_io(ErrorCode::ItemBusy, context, err);
    }
    LwError::from_io(fallback, context, err)
}

// ---------------------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------------------

/// Read metadata without following a link at the final component. Windows: open with
/// `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` and query
/// `FILE_ATTRIBUTE_TAG_INFO` plus `BY_HANDLE_FILE_INFORMATION`, or use
/// `std::fs::symlink_metadata` plus `MetadataExt::file_attributes` where that is enough.
pub fn lstat(path: &Path) -> io::Result<EntryInfo> {
    sys::lstat(path)
}

/// Whether the file system that holds `path` keeps an item's file ID
/// ([`EntryInfo::file_id`]) for as long as the item exists. Linux FAT, exFAT and CIFS
/// mounted with `noserverino` give an item a new inode number each time the kernel loads
/// it, so a file ID read there proves nothing later. `true` when that can't be told.
pub fn file_ids_kept(path: &Path) -> bool {
    sys::persistent_facts(path).map_or(true, |kept| kept.file_ids)
}

/// Windows: the `\\?\` verbatim form of `path` (absolute, long-path safe, no Win32 name
/// normalisation), as used for every raw API call in this crate. Unix: `path` unchanged.
pub fn verbatim_path(path: &Path) -> io::Result<PathBuf> {
    sys::verbatim(path)
}

fn lstat_for_check(path: &Path) -> LwResult<EntryInfo> {
    lstat(path).map_err(|e| {
        // Checked first: an unreachable share (Windows os error 53 or 67) has the kind
        // `NotFound`, and must never read as missing data.
        if is_network_error(&e) {
            LwError::from_io(ErrorCode::NetworkUnavailable, &format!("can't reach {}", path.display()), &e)
        } else if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) {
            LwError::new(ErrorCode::PayloadMissing, format!("{} doesn't exist", path.display()))
        } else {
            map_io_error(ErrorCode::PathUnsafe, &format!("can't inspect {}", path.display()), &e)
        }
    })
}

fn unsafe_kind(path: &Path, info: &EntryInfo, wanted: &str) -> LwError {
    let what = match info.entry_type {
        EntryType::Symlink => "is a symbolic link",
        EntryType::ReparsePoint => "is a junction or other reparse point",
        EntryType::Other => "is a special file",
        EntryType::File => "is a file",
        EntryType::Dir => "is a directory",
    };
    LwError::new(ErrorCode::PathUnsafe, format!("{} {what}, expected {wanted}", path.display()))
}

/// `Ok(())` if `path` is an existing real directory (not a link or reparse point).
/// Errors: `PAYLOAD_MISSING` if absent, `PATH_UNSAFE` if a link, reparse point or not a
/// directory, `NETWORK_UNAVAILABLE` or `PERMISSION_DENIED` from I/O classification.
pub fn ensure_real_dir(path: &Path) -> LwResult<()> {
    real_dir_info(path).map(|_| ())
}

/// [`ensure_real_dir`] that also returns the directory's metadata (its file ID).
pub(crate) fn real_dir_info(path: &Path) -> LwResult<EntryInfo> {
    let info = lstat_for_check(path)?;
    if info.entry_type == EntryType::Dir {
        Ok(info)
    } else {
        Err(unsafe_kind(path, &info, "a real directory"))
    }
}

/// `Ok(info)` if `path` is an existing regular file (not a link or reparse point).
/// Same error mapping as [`ensure_real_dir`] (`INVALID_SELECTION` is never used here).
pub fn ensure_regular_file(path: &Path) -> LwResult<EntryInfo> {
    let info = lstat_for_check(path)?;
    if info.entry_type == EntryType::File {
        Ok(info)
    } else {
        Err(unsafe_kind(path, &info, "a regular file"))
    }
}

/// Open a regular file for reading. Fails if the final component is a link or reparse
/// point, or not a regular file. Windows: `FILE_FLAG_OPEN_REPARSE_POINT` then check the
/// handle's attributes. Unix: `O_NOFOLLOW | O_CLOEXEC` then `fstat`.
///
/// A link, reparse point or special file gives an error for which
/// [`is_unsafe_path_error`] is true. A directory gives `ErrorKind::IsADirectory`.
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    sys::open_read_nofollow(path)
}

// ---------------------------------------------------------------------------------------
// Creating and renaming
// ---------------------------------------------------------------------------------------

/// Create exactly one directory. Fails with `AlreadyExists` if anything is at `path`.
/// Never creates parents. This is the server-mediated atomic create used for claims.
pub fn create_dir_exclusive(path: &Path) -> io::Result<()> {
    sys::create_dir_exclusive(path)
}

/// Rename `from` to `to` without ever replacing an existing `to`. Works for files and
/// directories. Windows: `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` and without
/// `MOVEFILE_REPLACE_EXISTING`. Linux: `renameat2(RENAME_NOREPLACE)`, falling back to
/// `link` plus `unlink` for files only. macOS: `renamex_np(RENAME_EXCL)`.
/// If no-replace semantics can't be guaranteed: `ErrorKind::Unsupported`, nothing renamed.
/// Must not fall back to a check-then-rename.
pub fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    sys::rename_no_replace(from, to)
}

/// Atomically replace `to` with `from` (both files in the same directory). Used only for
/// journals, markers and similar app-owned metadata. Windows: `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`. Unix: `rename`.
///
/// `from` must be a regular file (checked without following links).
pub fn rename_replace_file(from: &Path, to: &Path) -> io::Result<()> {
    sys::rename_replace_file(from, to)
}

/// Create a new file (`create_new`), write `bytes`, flush to storage, close, reopen without
/// following links, and check the content matches. Fails if `path` exists.
///
/// A read-back mismatch gives `ErrorKind::InvalidData`. The file is left in place for the
/// caller to clean up.
pub fn write_new_file_durable(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = sys::create_new_file(path)?;
    file.write_all(bytes)?;
    sys::sync_file(&file)?;
    drop(file);
    verify_content(path, bytes)
}

fn verify_content(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let back = read_file_bounded(path, bytes.len())?;
    if back != bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "read-back content doesn't match what was written"));
    }
    Ok(())
}

fn split_parent_name(final_path: &Path) -> io::Result<(PathBuf, &str)> {
    let name = final_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "final path needs a UTF-8 file name"))?;
    let parent = match final_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parent, name))
}

/// Remove a stale temp file left by an interrupted earlier call with the same operation
/// ID. Only a regular file is removed. Anything else at that name is an error.
fn clear_stale_temp(temp: &Path) -> io::Result<()> {
    match lstat(temp) {
        Ok(info) if info.entry_type == EntryType::File => remove_file_nofollow(temp),
        Ok(_) => Err(unsafe_path_error("temp name is taken by something that isn't a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Best-effort removal of a temp file this call created. Errors are ignored because the
/// original failure is the one worth reporting.
fn discard_temp(temp: &Path) {
    let _ = remove_file_nofollow(temp);
}

/// Publish a new file at `final_path` without ever replacing an existing one: durable
/// write to a temp sibling named with `lockwell_core::layout::temp_name`, then
/// [`rename_no_replace`], then sync the parent directory. Removes the temp file on failure
/// when that is safe. `AlreadyExists` if `final_path` exists.
///
/// A regular file left at the temp name by an interrupted call with the same `op` is
/// removed first. The temp name carries the operation ID, so it can't belong to anyone else.
pub fn publish_file_no_replace(final_path: &Path, bytes: &[u8], op: OperationId) -> io::Result<()> {
    let (parent, name) = split_parent_name(final_path)?;
    // Early exit only. The no-replace guarantee comes from rename_no_replace below.
    match lstat(final_path) {
        Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "destination already exists")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let temp = parent.join(temp_name(name, op));
    clear_stale_temp(&temp)?;
    let mut file = sys::create_new_file(&temp)?;
    // From here the temp file is ours, so removing it on failure is safe.
    let written = file.write_all(bytes).and_then(|()| sys::sync_file(&file));
    drop(file);
    if let Err(e) = written.and_then(|()| verify_content(&temp, bytes)) {
        discard_temp(&temp);
        return Err(e);
    }
    if let Err(e) = rename_no_replace(&temp, final_path) {
        // If the outcome is unknown (network) and the rename did happen, the temp name is
        // gone and this removes nothing.
        discard_temp(&temp);
        return Err(e);
    }
    sync_dir(&parent)
}

/// Durable atomic replace for app-owned metadata (journals, markers): temp sibling,
/// durable write, [`rename_replace_file`], sync parent, read back and compare.
///
/// A regular file left at the temp name by an interrupted call with the same `op` is
/// removed first, so the same operation can rewrite its journal many times.
pub fn replace_file_durable(final_path: &Path, bytes: &[u8], op: OperationId) -> io::Result<()> {
    let (parent, name) = split_parent_name(final_path)?;
    let temp = parent.join(temp_name(name, op));
    clear_stale_temp(&temp)?;
    let mut file = sys::create_new_file(&temp)?;
    let written = file.write_all(bytes).and_then(|()| sys::sync_file(&file));
    drop(file);
    if let Err(e) = written.and_then(|()| verify_content(&temp, bytes)) {
        discard_temp(&temp);
        return Err(e);
    }
    if let Err(e) = rename_replace_file(&temp, final_path) {
        discard_temp(&temp);
        return Err(e);
    }
    sync_dir(&parent)?;
    verify_content(final_path, bytes)
}

/// Read a whole regular file without following links. `InvalidData` if it is larger
/// than `max_bytes`. Never reads more than `max_bytes + 1` bytes.
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = open_read_nofollow(path)?;
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1);
    let mut out = Vec::with_capacity(max_bytes.min(64 * 1024));
    file.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("file is larger than {max_bytes} bytes")));
    }
    Ok(out)
}

/// Flush directory metadata to storage where the OS supports it (Unix `fsync` on the
/// directory). No-op on Windows, where `MOVEFILE_WRITE_THROUGH` and file flushes are used.
pub fn sync_dir(path: &Path) -> io::Result<()> {
    sys::sync_dir(path)
}

/// What [`sync_tree`] flushes besides the folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncScope<'a> {
    /// Every regular file. For app-owned trees only: on Windows each file is opened for
    /// writing (nothing is written), which a read-only file refuses.
    Everything,
    /// Only regular files with one of these names, anywhere in the tree. For trees whose
    /// other files were already flushed as they were written, such as a vault whose content
    /// files the engine flushed while it copied them.
    Named(&'a [&'a str]),
    /// No file, only the folders, so the names in them are on storage. For trees whose files
    /// were all flushed as they were written. Windows has no folder flush, so this does
    /// nothing there and doesn't even walk the tree.
    FoldersOnly,
}

impl SyncScope<'_> {
    fn includes(&self, name: &std::ffi::OsStr) -> bool {
        match self {
            SyncScope::Everything => true,
            SyncScope::Named(names) => name.to_str().is_some_and(|name| names.contains(&name)),
            SyncScope::FoldersOnly => false,
        }
    }
}

/// Flush the tree at `root` to storage, never following a link: the regular files `scope`
/// includes, then every folder, deepest first, so each folder's names are flushed after what
/// they point to (a no-op on Windows, where renames are written through). `root` may be a
/// single file.
///
/// A link, reparse point or special file anywhere in the tree fails with an error for
/// which [`is_unsafe_path_error`] is true. Nothing is changed in the tree either way.
pub fn sync_tree(root: &Path, scope: SyncScope<'_>) -> io::Result<()> {
    if cfg!(windows) && scope == SyncScope::FoldersOnly {
        return Ok(());
    }
    let refuse = || unsafe_path_error("is a link, reparse point or special file");
    match lstat(root)?.entry_type {
        EntryType::File => {
            if root.file_name().is_some_and(|name| scope.includes(name)) {
                sys::sync_file_nofollow(root)?;
            }
            return Ok(());
        }
        EntryType::Dir => {}
        _ => return Err(refuse()),
    }
    let mut pending = vec![root.to_path_buf()];
    let mut folders = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(sys::verbatim(&dir)?)? {
            let name = entry?.file_name();
            let path = dir.join(&name);
            match lstat(&path)?.entry_type {
                EntryType::File if scope.includes(&name) => sys::sync_file_nofollow(&path)?,
                EntryType::File => {}
                EntryType::Dir => pending.push(path),
                _ => return Err(refuse()),
            }
        }
        folders.push(dir);
    }
    // A folder is found before the folders inside it, so the reverse order flushes the
    // deepest first.
    for dir in folders.iter().rev() {
        sys::sync_dir(dir)?;
    }
    Ok(())
}

/// Best-effort cosmetic hiding. Windows: add `FILE_ATTRIBUTE_HIDDEN`. Unix: no-op (the
/// reserved names already start with a dot). Never a security property.
///
/// Windows refuses links and reparse points (the attribute would land on the link).
pub fn set_hidden(path: &Path) -> io::Result<()> {
    sys::set_hidden(path)
}

/// Clear a read-only attribute on a file so it can be deleted (Windows). No-op on Unix.
///
/// Windows refuses links and reparse points.
pub fn clear_readonly(path: &Path) -> io::Result<()> {
    sys::clear_readonly(path)
}

/// The label of the volume that holds `path` (which must exist). Windows:
/// `GetVolumePathNameW`, then `GetVolumeInformationW` on that volume root. `path` itself is
/// never opened. `Ok(None)` on other platforms, where Lockwell mounts live in folders that
/// `lockwell_platform::check_selectable` already refuses.
///
/// Lockwell mounts every unlocked item with the label `Lockwell`
/// (`lockwell_operations::session::VOLUME_NAME`), so this tells whether a selection lives on
/// an unlocked Lockwell drive.
pub fn volume_label(path: &Path) -> io::Result<Option<String>> {
    sys::volume_label(path)
}

/// True when the path is on a network filesystem (UNC path or remote drive on Windows,
/// cifs/smbfs/nfs on Unix). Used for messages and timeouts only.
pub fn is_network_path(path: &Path) -> io::Result<bool> {
    sys::is_network_path(path)
}

// ---------------------------------------------------------------------------------------
// Single-entry removal
// ---------------------------------------------------------------------------------------

/// Delete one regular file without following links. A link, reparse point, directory or
/// special file at `path` is refused ([`is_unsafe_path_error`] or [`is_changed_error`])
/// and left alone. Windows: the check and the deletion use one handle and a read-only
/// attribute doesn't block the deletion. Unix: `fstatat(AT_SYMLINK_NOFOLLOW)` then
/// `unlinkat`, which never follows a link.
pub fn remove_file_nofollow(path: &Path) -> io::Result<()> {
    sys::remove_file_nofollow(path, None).map_err(|f| f.err)
}

/// Delete one empty, real directory without following links. A link or reparse point at
/// `path` is refused and left alone. A non-empty directory gives `DirectoryNotEmpty`.
pub fn remove_empty_dir_nofollow(path: &Path) -> io::Result<()> {
    sys::remove_dir_nofollow(path, None).map_err(|f| f.err)
}
