//! Publishing a new launcher without ever replacing an existing file.

use std::io;
use std::path::{Path, PathBuf};

use lockwell_core::error::is_network_error;
use lockwell_core::layout::{DESCRIPTOR_MAX_BYTES, launcher_file_name};
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId};
use lockwell_storage::fsx;
use lockwell_storage::names::check_portable_name;

use crate::launcher::{classify, describe};
use crate::schema::{Descriptor, parse, to_bytes};

/// Write a new launcher `<parent>/<stem>.<extension of d.kind>` and return its path.
///
/// Steps:
///
/// 1. The name must pass [`classify`] with `stem` as its display name (portable, not
///    reserved, no separators). Otherwise `INVALID_SELECTION` and nothing is written.
/// 2. `d` must survive [`to_bytes`] then [`parse`] unchanged. Otherwise `INTERNAL` (the
///    caller built an invalid descriptor) and nothing is written.
/// 3. [`fsx::publish_file_no_replace`]: durable write to a temp sibling named with the
///    operation ID, read-back, no-replace rename. If anything exists at the final name
///    (file, directory, link, junction) it's left untouched and the result is
///    `DESTINATION_EXISTS`.
/// 4. Read the final file back through a no-follow handle, require the exact bytes, and
///    parse it again (`VERIFICATION_FAILED` on any difference). A file that fails this
///    check is left in place for recovery, never deleted.
///
/// A network failure, or any failure after which something now exists at the final name,
/// gives `WRITE_OUTCOME_UNKNOWN`: the caller must inspect the storage before retrying.
/// Storage that can't rename without replacing gives `UNSUPPORTED_FS`. A missing `parent`
/// gives `INVALID_SELECTION`. Other I/O failures map through [`fsx::map_io_error`]
/// (`PERMISSION_DENIED`, `INSUFFICIENT_SPACE`, `PATH_UNSAFE`, `ITEM_BUSY`), with `INTERNAL`
/// when nothing more specific applies.
pub fn publish(parent: &Path, stem: &str, d: &Descriptor, op: OperationId) -> LwResult<PathBuf> {
    // Checked before any join: a stem with a separator, a drive or a root would make
    // `Path::join` leave `parent`.
    check_portable_name(stem).map_err(|p| {
        LwError::new(
            ErrorCode::InvalidSelection,
            format!("can't name a launcher {stem:?}: the name isn't allowed because it {}", describe(&p)),
        )
    })?;
    let file_name = launcher_file_name(stem, d.kind);
    let launcher = classify(&parent.join(&file_name)).map_err(|e| {
        LwError::new(ErrorCode::InvalidSelection, format!("can't name a launcher {stem:?}: {}", e.message))
    })?;
    if launcher.display_name != stem || launcher.kind != d.kind || launcher.file_name != file_name {
        return Err(LwError::new(ErrorCode::InvalidSelection, format!("can't name a launcher {stem:?}")));
    }

    let bytes = to_bytes(d);
    match parse(&bytes) {
        Ok(back) if back == *d => {}
        Ok(_) => return Err(LwError::internal("refusing to publish a descriptor that doesn't parse back unchanged")),
        Err(e) => {
            return Err(LwError::internal(format!(
                "refusing to publish a descriptor that doesn't validate ({}: {})",
                e.code, e.message
            )));
        }
    }

    let path = launcher.path;
    if let Err(e) = fsx::publish_file_no_replace(&path, &bytes, op) {
        return Err(publish_error(&path, &e));
    }

    let back = fsx::read_file_bounded(&path, DESCRIPTOR_MAX_BYTES).map_err(|e| readback_error(&path, &e))?;
    if back != bytes {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            format!("launcher {} doesn't contain what was written", path.display()),
        ));
    }
    match parse(&back) {
        Ok(parsed) if parsed == *d => Ok(path),
        _ => Err(LwError::new(
            ErrorCode::VerificationFailed,
            format!("launcher {} doesn't parse back to the published descriptor", path.display()),
        )),
    }
}

fn publish_error(path: &Path, err: &io::Error) -> LwError {
    let context = format!("can't publish launcher {}", path.display());
    if err.kind() == io::ErrorKind::AlreadyExists {
        return LwError::new(ErrorCode::DestinationExists, format!("{context}: something already exists at that name"));
    }
    if is_network_error(err) {
        return outcome_unknown(&context);
    }
    // publish_file_no_replace refuses up front if the final name is taken, so anything
    // there now may be the launcher this call wrote before the step that failed.
    if fsx::lstat(path).is_ok() {
        return outcome_unknown(&context);
    }
    match err.kind() {
        io::ErrorKind::Unsupported => LwError::new(
            ErrorCode::UnsupportedFs,
            format!("{context}: this storage can't rename without replacing, so publishing isn't safe"),
        ),
        io::ErrorKind::InvalidData => LwError::new(
            ErrorCode::VerificationFailed,
            format!("{context}: the temporary file didn't read back intact"),
        ),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            LwError::new(ErrorCode::InvalidSelection, format!("{context}: the folder doesn't exist"))
        }
        _ => fsx::map_io_error(ErrorCode::Internal, &context, err),
    }
}

fn readback_error(path: &Path, err: &io::Error) -> LwError {
    let context = format!("published launcher {} but can't read it back", path.display());
    if is_network_error(err) {
        return outcome_unknown(&context);
    }
    if fsx::is_unsafe_path_error(err) {
        return fsx::map_io_error(ErrorCode::PathUnsafe, &context, err);
    }
    LwError::new(ErrorCode::VerificationFailed, format!("{context}: {:?}", err.kind()))
}

fn outcome_unknown(context: &str) -> LwError {
    LwError::new(
        ErrorCode::WriteOutcomeUnknown,
        format!("{context}: it isn't known whether the launcher was written. Check the storage before retrying"),
    )
}
