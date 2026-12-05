//! File system helpers shared by claims and markers. Everything goes through the storage
//! crate, so nothing here follows a link or replaces an existing entry.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use lockwell_core::error::is_network_error;
use lockwell_core::{ErrorCode, LwError, LwResult};
use lockwell_storage::fsx::{self, EntryType};
use sha2::{Digest, Sha256};

/// How many times a rename or removal is tried when the storage reports the entry as busy
/// (Windows sharing violations, a virus scanner or indexer holding a file open).
const BUSY_ATTEMPTS: u32 = 8;

/// True when the entry really isn't there. A network failure is never "not found", even
/// when its kind says so: on Windows an unreachable share (`ERROR_BAD_NETPATH`,
/// `ERROR_BAD_NET_NAME`) has the kind `NotFound`, and reading that as "nothing there"
/// would report a claim as free, a marker as absent or a clear as done.
pub(crate) fn not_found(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) && !is_network_error(err)
}

/// Map an I/O error. Network failures give `NETWORK_UNAVAILABLE`, links and reparse
/// points `PATH_UNSAFE`, sharing violations `ITEM_BUSY`, anything unclassified `INTERNAL`.
pub(crate) fn io_fail(context: &str, err: &io::Error) -> LwError {
    fsx::map_io_error(ErrorCode::Internal, context, err)
}

/// Like [`io_fail`], for a step that may have partly completed on remote storage (a
/// create, write, rename or flush). A network failure gives `WRITE_OUTCOME_UNKNOWN`.
pub(crate) fn write_fail(context: &str, err: &io::Error) -> LwError {
    if is_network_error(err) {
        unknown_outcome(context, err)
    } else {
        io_fail(context, err)
    }
}

/// `WRITE_OUTCOME_UNKNOWN` with the I/O detail. `LwError::from_io` alone would classify a
/// network failure as `NETWORK_UNAVAILABLE`, which wrongly says nothing happened.
fn unknown_outcome(context: &str, err: &io::Error) -> LwError {
    let mut e = LwError::from_io(ErrorCode::WriteOutcomeUnknown, context, err);
    e.code = ErrorCode::WriteOutcomeUnknown;
    e
}

/// True when retrying the same step shortly may succeed.
fn is_busy(err: &io::Error) -> bool {
    if io_fail("", err).code == ErrorCode::ItemBusy {
        return true;
    }
    // Windows refuses to rename or remove a directory while something inside it is open
    // with ERROR_ACCESS_DENIED. A virus scanner opening a fresh file does that briefly.
    cfg!(windows) && err.kind() == io::ErrorKind::PermissionDenied
}

fn backoff(attempt: u32) {
    thread::sleep(Duration::from_millis(15 * u64::from(attempt + 1)));
}

/// 32 lowercase hex characters from the OS random number generator.
pub(crate) fn random_hex() -> LwResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| LwError::internal("the OS random number generator is unavailable"))?;
    Ok(hex::encode(bytes))
}

/// Short fingerprint of untrusted content, so 2 different malformed records can be told apart.
pub(crate) fn fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..8])
}

/// Result of a bounded read.
pub(crate) enum Bounded {
    /// The whole file, at most `max` bytes.
    Fits(Vec<u8>),
    /// The file is larger than `max`. Holds the first `max + 1` bytes.
    TooLarge(Vec<u8>),
}

/// Read a regular file without following a link at the final component, never more than
/// `max + 1` bytes.
pub(crate) fn read_bounded(path: &Path, max: usize) -> io::Result<Bounded> {
    let file = fsx::open_read_nofollow(path)?;
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut out = Vec::with_capacity(max.min(16 * 1024) + 1);
    file.take(limit).read_to_end(&mut out)?;
    if out.len() > max {
        Ok(Bounded::TooLarge(out))
    } else {
        Ok(Bounded::Fits(out))
    }
}

/// `Ok(true)` if `dir` is a real directory, `Ok(false)` if nothing is there. A link,
/// reparse point or file gives `PATH_UNSAFE`.
pub(crate) fn real_dir_exists(dir: &Path, what: &str) -> LwResult<bool> {
    match fsx::lstat(dir) {
        Ok(info) if info.entry_type == EntryType::Dir => Ok(true),
        Ok(info) => Err(unsafe_entry(dir, info.entry_type, what)),
        Err(e) if not_found(&e) => Ok(false),
        Err(e) => Err(io_fail(&format!("can't inspect the {what} {}", dir.display()), &e)),
    }
}

pub(crate) fn unsafe_entry(path: &Path, entry_type: EntryType, what: &str) -> LwError {
    let is = match entry_type {
        EntryType::Symlink => "is a symbolic link",
        EntryType::ReparsePoint => "is a junction or other reparse point",
        EntryType::Other => "is a special file",
        EntryType::File => "is a file",
        EntryType::Dir => "is a directory",
    };
    LwError::new(ErrorCode::PathUnsafe, format!("the {what} {} {is}, expected a real directory", path.display()))
}

/// Create the coordination directory if it's missing.
///
/// * Missing: created with an exclusive create (never creates parents), then the parent
///   is flushed.
/// * Already a real directory: `Ok(())`.
/// * A link, junction, reparse point or anything that isn't a real directory:
///   `PATH_UNSAFE`. Nothing is changed.
/// * The parent (the package directory) is missing: `PAYLOAD_MISSING`.
/// * The storage can't be reached: `NETWORK_UNAVAILABLE`. An empty coordination folder
///   that may have been created anyway is harmless, so a retry is safe.
pub fn ensure_coordination_dir(path: &Path) -> LwResult<()> {
    match fsx::create_dir_exclusive(path) {
        Ok(()) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fsx::sync_dir(parent).map_err(|e| io_fail("flushing the package folder", &e))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match fsx::lstat(path) {
            Ok(info) if info.entry_type == EntryType::Dir => Ok(()),
            Ok(info) => Err(unsafe_entry(path, info.entry_type, "coordination folder")),
            Err(e) => Err(io_fail(&format!("can't inspect the coordination folder {}", path.display()), &e)),
        },
        Err(e) if not_found(&e) => Err(LwError::new(
            ErrorCode::PayloadMissing,
            format!("the package folder for {} doesn't exist", path.display()),
        )),
        Err(e) => Err(io_fail(&format!("can't create the coordination folder {}", path.display()), &e)),
    }
}

/// Outcome of moving an entry aside under a fresh unique name.
pub(crate) enum MovedAside {
    /// The entry now lives at this path.
    Moved(PathBuf),
    /// Nothing was at the source name any more. Nothing changed.
    SourceGone,
    /// The storage can't rename this entry without the risk of replacing something.
    /// Nothing changed.
    Unsupported,
}

/// Move `from` to `<dir>/<prefix><32 random hex>` with a no-replace rename.
///
/// A name collision picks a new name. A busy entry is retried a few times. After a
/// network failure the real file system is inspected: if the new name exists the move
/// happened, if only the old name exists nothing changed (`NETWORK_UNAVAILABLE`), and if
/// neither can be confirmed the result is `WRITE_OUTCOME_UNKNOWN`.
pub(crate) fn move_aside(from: &Path, dir: &Path, prefix: &str, what: &str) -> LwResult<MovedAside> {
    let mut attempt = 0;
    loop {
        let to = dir.join(format!("{prefix}{}", random_hex()?));
        match fsx::rename_no_replace(from, &to) {
            Ok(()) => return Ok(MovedAside::Moved(to)),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(MovedAside::Unsupported),
            Err(e) if not_found(&e) => {
                // Either the source is gone or the directory is. Tell them apart.
                return match fsx::lstat(from) {
                    Err(e2) if not_found(&e2) => Ok(MovedAside::SourceGone),
                    _ => Err(io_fail(&format!("can't move the {what} aside"), &e)),
                };
            }
            Err(e) if is_network_error(&e) => return settle_after_network_error(from, &to, what, &e),
            Err(e) if attempt + 1 < BUSY_ATTEMPTS && (e.kind() == io::ErrorKind::AlreadyExists || is_busy(&e)) => {
                backoff(attempt);
                attempt += 1;
            }
            Err(e) => return Err(write_fail(&format!("can't move the {what} aside"), &e)),
        }
    }
}

fn settle_after_network_error(from: &Path, to: &Path, what: &str, err: &io::Error) -> LwResult<MovedAside> {
    if fsx::lstat(to).is_ok() {
        return Ok(MovedAside::Moved(to.to_path_buf()));
    }
    if fsx::lstat(from).is_ok() {
        return Err(LwError::from_io(
            ErrorCode::NetworkUnavailable,
            &format!("the storage dropped while moving the {what} aside, nothing changed"),
            err,
        ));
    }
    Err(unknown_outcome(
        &format!("the storage dropped while moving the {what} aside and the result can't be confirmed"),
        err,
    ))
}

/// Put an entry moved by [`move_aside`] back under its old name, without replacing
/// anything that appeared there in the meantime.
pub(crate) fn move_back(moved: &Path, original: &Path) -> io::Result<()> {
    let mut attempt = 0;
    loop {
        match fsx::rename_no_replace(moved, original) {
            Err(e) if attempt + 1 < BUSY_ATTEMPTS && is_busy(&e) => {
                backoff(attempt);
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Remove an app-owned directory tree (a released claim), retrying briefly while busy.
pub(crate) fn remove_tree_retrying(root: &Path) -> LwResult<()> {
    let mut attempt = 0;
    loop {
        match lockwell_storage::remove::remove_app_owned_tree(root) {
            Ok(_) => return Ok(()),
            Err(e) if e.code == ErrorCode::ItemBusy && attempt + 1 < BUSY_ATTEMPTS => {
                backoff(attempt);
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Remove one regular file without following links, retrying briefly while busy.
pub(crate) fn remove_file_retrying(path: &Path) -> io::Result<()> {
    let mut attempt = 0;
    loop {
        match fsx::remove_file_nofollow(path) {
            Err(e) if attempt + 1 < BUSY_ATTEMPTS && is_busy(&e) => {
                backoff(attempt);
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Seconds since the Unix epoch, for people reading a record. Never used for decisions.
pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_is_unique_and_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2000 {
            let h = random_hex().unwrap();
            assert_eq!(h.len(), 32);
            assert!(h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            assert!(seen.insert(h));
        }
    }

    #[test]
    fn write_fail_marks_network_errors_as_unknown_outcome() {
        let e = io::Error::from(io::ErrorKind::TimedOut);
        assert_eq!(write_fail("x", &e).code, ErrorCode::WriteOutcomeUnknown);
        assert_eq!(io_fail("x", &e).code, ErrorCode::NetworkUnavailable);
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(write_fail("x", &e).code, ErrorCode::PermissionDenied);
    }

    /// A rename that fails because the share is unreachable must never read as "the
    /// source is already gone", which callers treat as "someone else cleared it".
    #[cfg(windows)]
    #[test]
    fn move_aside_on_unreachable_storage_isnt_source_gone() {
        let share = format!(r"\\localhost\lockwell-unreachable-{}", random_hex().unwrap());
        let dir = PathBuf::from(share).join("coordination");
        let from = dir.join("txn.json");
        match fsx::lstat(&from) {
            Err(e) if is_network_error(&e) => {}
            other => {
                println!("SKIPPED: the unreachable share didn't fail as a network error here ({other:?})");
                return;
            }
        }
        assert!(!not_found(&fsx::lstat(&from).unwrap_err()));
        match move_aside(&from, &dir, "txn.json.cleared-", "operation marker") {
            Ok(MovedAside::SourceGone) => panic!("an unreachable share was reported as source gone"),
            Ok(MovedAside::Moved(p)) => panic!("reported a move to {}", p.display()),
            Ok(MovedAside::Unsupported) => panic!("reported unsupported"),
            Err(e) => assert!(matches!(e.code, ErrorCode::NetworkUnavailable | ErrorCode::WriteOutcomeUnknown), "{e}"),
        }
    }

    #[test]
    fn bounded_read_reports_oversize() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        std::fs::write(&p, vec![b'a'; 100]).unwrap();
        assert!(matches!(read_bounded(&p, 100).unwrap(), Bounded::Fits(v) if v.len() == 100));
        assert!(matches!(read_bounded(&p, 99).unwrap(), Bounded::TooLarge(v) if v.len() == 100));
    }
}
