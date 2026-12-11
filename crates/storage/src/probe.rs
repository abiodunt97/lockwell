//! Storage capability probe (plan section 7.1, ADR-003).
//!
//! Writable protection needs exclusive directory creation and no-replace renames from the
//! server. The probe tests them for real in a throwaway directory instead of assuming.

use std::fs;
use std::io;
use std::path::Path;

use lockwell_core::error::is_network_error;
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId};

use crate::fsx::{
    self, create_dir_exclusive, read_file_bounded, rename_no_replace, rename_replace_file, write_new_file_durable,
};
use crate::remove::remove_app_owned_tree;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageCapabilities {
    pub exclusive_dir_create: bool,
    pub no_replace_file_rename: bool,
    pub no_replace_dir_rename: bool,
    pub atomic_replace_file: bool,
    pub case_insensitive: bool,
    pub preserves_unicode_names: bool,
    pub is_network: bool,
}

/// Name prefix of the throwaway probe directory.
pub const PROBE_DIR_PREFIX: &str = ".lockwell-probe-";

/// Outcome of one sub-test. A network failure aborts the probe. Any other I/O failure
/// means the capability is missing.
type Check = Result<bool, io::Error>;

fn content_is(path: &Path, want: &[u8]) -> io::Result<bool> {
    Ok(read_file_bounded(path, want.len())? == want)
}

fn gone(path: &Path) -> io::Result<bool> {
    match fsx::lstat(path) {
        Ok(_) => Ok(false),
        // A lost share (Windows os error 53 or 67) also has the kind `NotFound`.
        Err(e) if e.kind() == io::ErrorKind::NotFound && !is_network_error(&e) => Ok(true),
        Err(e) => Err(e),
    }
}

fn check_exclusive_dir(base: &Path) -> Check {
    let dir = base.join("excl-dir");
    create_dir_exclusive(&dir)?;
    let second = create_dir_exclusive(&dir);
    let file = base.join("excl-file");
    write_new_file_durable(&file, b"f")?;
    let over_file = create_dir_exclusive(&file);
    Ok(matches!(second, Err(ref e) if e.kind() == io::ErrorKind::AlreadyExists)
        && matches!(over_file, Err(ref e) if e.kind() == io::ErrorKind::AlreadyExists))
}

fn check_no_replace_file(base: &Path) -> Check {
    let a = base.join("nr-a");
    let b = base.join("nr-b");
    let c = base.join("nr-c");
    write_new_file_durable(&a, b"aaaa")?;
    write_new_file_durable(&b, b"bbbb")?;
    match rename_no_replace(&a, &b) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(false),
        Err(e) => return Err(e),
        // The existing target was replaced: the one thing this test must never see.
        Ok(()) => return Ok(false),
    }
    if !content_is(&a, b"aaaa")? || !content_is(&b, b"bbbb")? {
        return Ok(false);
    }
    rename_no_replace(&a, &c)?;
    Ok(gone(&a)? && content_is(&c, b"aaaa")?)
}

fn check_no_replace_dir(base: &Path) -> Check {
    let a = base.join("nrd-a");
    let b = base.join("nrd-b");
    let c = base.join("nrd-c");
    create_dir_exclusive(&a)?;
    write_new_file_durable(&a.join("inside"), b"in")?;
    // An empty target is the case POSIX rename(2) would silently replace.
    create_dir_exclusive(&b)?;
    match rename_no_replace(&a, &b) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(false),
        Err(e) => return Err(e),
        Ok(()) => return Ok(false),
    }
    if !content_is(&a.join("inside"), b"in")? || fs::read_dir(fsx::verbatim_path(&b)?)?.next().is_some() {
        return Ok(false);
    }
    rename_no_replace(&a, &c)?;
    Ok(gone(&a)? && content_is(&c.join("inside"), b"in")?)
}

fn check_atomic_replace(base: &Path) -> Check {
    let target = base.join("rep-target");
    let source = base.join("rep-source");
    write_new_file_durable(&target, b"old")?;
    write_new_file_durable(&source, b"new!")?;
    rename_replace_file(&source, &target)?;
    Ok(gone(&source)? && content_is(&target, b"new!")?)
}

fn check_case_insensitive(base: &Path) -> Check {
    write_new_file_durable(&base.join("CaseProbe"), b"c")?;
    match fsx::lstat(&base.join("caseprobe")) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !is_network_error(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn check_unicode_names(base: &Path) -> Check {
    let dir = base.join("unicode");
    create_dir_exclusive(&dir)?;
    // Different stems, so a normalising file system can't merge the two names.
    let composed = "caf\u{e9}-nfc";
    let decomposed = "cafe\u{301}-nfd";
    let result = write_new_file_durable(&dir.join(composed), b"u")
        .and_then(|()| write_new_file_durable(&dir.join(decomposed), b"u"))
        .and_then(|()| {
            let mut seen = Vec::new();
            for entry in fs::read_dir(fsx::verbatim_path(&dir)?)? {
                seen.push(entry?.file_name());
            }
            Ok(seen.iter().any(|n| n == composed) && seen.iter().any(|n| n == decomposed))
        });
    // Removed here by the names they were made with. The listing may not give a name
    // that deletes: exFAT on macOS lists a composed name decomposed, finds the file by
    // that name, and still can't delete it by it, so the probe folder stayed behind.
    for name in [composed, decomposed] {
        match fsx::remove_file_nofollow(&dir.join(name)) {
            Err(e) if is_network_error(&e) => return Err(e),
            _ => {}
        }
    }
    result
}

fn run_checks(base: &Path, is_network: bool) -> LwResult<StorageCapabilities> {
    let settle = |name: &str, r: Check| -> LwResult<bool> {
        match r {
            Ok(v) => Ok(v),
            Err(e) if is_network_error(&e) => Err(LwError::from_io(ErrorCode::NetworkUnavailable, name, &e)),
            Err(_) => Ok(false),
        }
    };
    Ok(StorageCapabilities {
        exclusive_dir_create: settle("exclusive create probe", check_exclusive_dir(base))?,
        no_replace_file_rename: settle("file rename probe", check_no_replace_file(base))?,
        no_replace_dir_rename: settle("directory rename probe", check_no_replace_dir(base))?,
        atomic_replace_file: settle("atomic replace probe", check_atomic_replace(base))?,
        case_insensitive: settle("case probe", check_case_insensitive(base))?,
        preserves_unicode_names: settle("Unicode name probe", check_unicode_names(base))?,
        is_network,
    })
}

/// Probe `dir` (a real, writable directory) by creating `.lockwell-probe-<op>` inside
/// it, running each test there, and removing it again. Never touches anything else.
///
/// A sub-test that fails with an I/O error reports the capability as missing, except
/// network errors, which end the probe with `NETWORK_UNAVAILABLE`. The probe directory is
/// removed in every case. If that removal fails, the probe fails with an error that names
/// the folder, so it can be deleted by hand. A failure without a code of its own (`INTERNAL`,
/// say a file the storage lists but can't find again) is `UNSUPPORTED_FS`: storage that
/// won't let Lockwell delete what it just made can't be used.
pub fn probe_capabilities(dir: &Path, op: OperationId) -> LwResult<StorageCapabilities> {
    fsx::ensure_real_dir(dir)?;
    let is_network = fsx::is_network_path(dir).unwrap_or(false);
    let probe_dir = dir.join(format!("{PROBE_DIR_PREFIX}{}", op.to_canonical()));
    create_dir_exclusive(&probe_dir)
        .map_err(|e| fsx::map_io_error(ErrorCode::UnsupportedFs, "creating the probe directory", &e))?;
    let result = run_checks(&probe_dir, is_network);
    let cleanup = remove_app_owned_tree(&probe_dir).map_err(|mut error| {
        error.message = format!("couldn't remove the test folder {}: {}", probe_dir.display(), error.message);
        if error.code == ErrorCode::Internal {
            error.code = ErrorCode::UnsupportedFs;
        }
        error
    });
    let caps = result?;
    cleanup?;
    Ok(caps)
}

/// `UNSUPPORTED_FS` unless exclusive create, both no-replace renames and atomic file
/// replace are available.
pub fn require_safe_semantics(caps: &StorageCapabilities) -> LwResult<()> {
    let missing: Vec<&str> = [
        (caps.exclusive_dir_create, "exclusive folder creation"),
        (caps.no_replace_file_rename, "file rename without replacing"),
        (caps.no_replace_dir_rename, "folder rename without replacing"),
        (caps.atomic_replace_file, "atomic file replace"),
    ]
    .into_iter()
    .filter(|(ok, _)| !ok)
    .map(|(_, name)| name)
    .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::UnsupportedFs, format!("the storage doesn't support {}", missing.join(", "))))
    }
}
