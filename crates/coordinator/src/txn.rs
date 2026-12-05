//! Shared incomplete-operation marker (plan sections 6.1 and 6.2 step 7, package format
//! section 6.2).
//!
//! `<coordination>/txn.json` exists while an operation on the package (or staging
//! package) is incomplete. A cooperating client that finds it refuses a normal unlock and
//! offers recovery. The marker holds only an operation ID, kind, short phase name, app
//! version and package ID: never inner file names, hashes, file lists, absolute paths,
//! passwords or keys.

use std::io;
use std::path::Path;

use lockwell_core::layout::{TXN_MARKER_FILE, path_tag};
use lockwell_core::{APP_VERSION, ErrorCode, LwError, LwResult, OperationId, OperationKind, PackageId};
use lockwell_storage::fsx;
use serde::{Deserialize, Serialize};

use crate::claim::{probe_schema_version, to_pretty_json};
use crate::fsio::{
    Bounded, MovedAside, ensure_coordination_dir, io_fail, move_aside, move_back, not_found, read_bounded,
    real_dir_exists, remove_file_retrying, write_fail,
};
use crate::validate::{sanitize, validate_app_version, validate_phase};

/// Version of the `txn.json` format this build writes and reads.
pub const TXN_SCHEMA_VERSION: u32 = 1;
/// Largest `txn.json` accepted, in bytes.
pub const TXN_MARKER_MAX_BYTES: usize = 16 * 1024;
/// Prefix of a cleared marker on its way to deletion: `txn.json.cleared-<32 hex>`.
pub const TXN_TOMBSTONE_PREFIX: &str = "txn.json.cleared-";

/// Content of `txn.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TxnMarker {
    pub schema_version: u32,
    pub operation_id: OperationId,
    pub kind: OperationKind,
    /// Short phase name defined by the operations crate: 1 to 64 characters of
    /// `A-Z a-z 0-9 _ -`.
    pub phase: String,
    pub app_version: String,
    /// The package the marker belongs to. Callers compare it with the package directory the
    /// marker was found in. May be absent for a staging package that has no final ID yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<PackageId>,
}

impl TxnMarker {
    /// A marker for this build (`schema_version` 1, `app_version` of this build).
    /// An invalid phase is a caller bug: `INTERNAL`.
    pub fn new(
        operation_id: OperationId,
        kind: OperationKind,
        phase: &str,
        package_id: Option<PackageId>,
    ) -> LwResult<TxnMarker> {
        let marker = TxnMarker {
            schema_version: TXN_SCHEMA_VERSION,
            operation_id,
            kind,
            phase: phase.to_owned(),
            app_version: APP_VERSION.to_owned(),
            package_id,
        };
        marker.validate()?;
        Ok(marker)
    }

    /// The same marker at another phase.
    pub fn with_phase(&self, phase: &str) -> LwResult<TxnMarker> {
        let marker = TxnMarker { phase: phase.to_owned(), ..self.clone() };
        marker.validate()?;
        Ok(marker)
    }

    fn check(&self) -> Result<(), String> {
        if self.schema_version != TXN_SCHEMA_VERSION {
            return Err(format!("unsupported marker schema version {}", self.schema_version));
        }
        validate_phase(&self.phase)?;
        validate_app_version(&self.app_version)
    }

    /// Check a marker before writing it. An invalid field is a caller bug: `INTERNAL`.
    pub fn validate(&self) -> LwResult<()> {
        self.check().map_err(|r| LwError::internal(format!("invalid operation marker: {r}")))
    }

    /// Pretty JSON with a trailing newline. Validates first.
    pub fn to_json(&self) -> LwResult<Vec<u8>> {
        self.validate()?;
        to_pretty_json(self)
    }

    /// Strict parse of untrusted `txn.json` bytes. A JSON object with a `schemaVersion`
    /// above 1 gives `UNSUPPORTED_FORMAT` (written by a newer Lockwell). Anything else
    /// that isn't a valid version 1 marker gives `RECOVERY_REQUIRED`, including version 0,
    /// which never existed: telling the user to update Lockwell wouldn't help, and
    /// [`clear_unreadable_txn_marker`] must be able to clear it.
    pub fn from_json(bytes: &[u8]) -> LwResult<TxnMarker> {
        let malformed =
            |why: String| LwError::new(ErrorCode::RecoveryRequired, format!("the operation marker isn't valid: {why}"));
        let unsupported = |v: u64| {
            LwError::new(
                ErrorCode::UnsupportedFormat,
                format!("the operation marker has schema version {v}, which this Lockwell version doesn't know"),
            )
        };
        match serde_json::from_slice::<TxnMarker>(bytes) {
            Ok(marker) if marker.schema_version > TXN_SCHEMA_VERSION => {
                Err(unsupported(u64::from(marker.schema_version)))
            }
            Ok(marker) => {
                marker.check().map_err(malformed)?;
                Ok(marker)
            }
            Err(e) => match probe_schema_version(bytes) {
                Some(v) if v > u64::from(TXN_SCHEMA_VERSION) => Err(unsupported(v)),
                _ => Err(malformed(sanitize(&e.to_string()))),
            },
        }
    }
}

/// What is at a marker path.
enum Content {
    Absent,
    Valid(TxnMarker),
    /// Present but not a valid version 1 marker. Holds the `RECOVERY_REQUIRED` or
    /// `UNSUPPORTED_FORMAT` error that describes it.
    Invalid(LwError),
}

fn load_at(path: &Path) -> LwResult<Content> {
    match read_bounded(path, TXN_MARKER_MAX_BYTES) {
        Ok(Bounded::Fits(bytes)) => Ok(match TxnMarker::from_json(&bytes) {
            Ok(marker) => Content::Valid(marker),
            Err(e) => Content::Invalid(e),
        }),
        Ok(Bounded::TooLarge(_)) => Ok(Content::Invalid(LwError::new(
            ErrorCode::RecoveryRequired,
            format!("the operation marker is larger than {} KiB", TXN_MARKER_MAX_BYTES / 1024),
        ))),
        Err(e) if not_found(&e) => Ok(Content::Absent),
        Err(e) if e.kind() == io::ErrorKind::IsADirectory => Ok(Content::Invalid(LwError::new(
            ErrorCode::RecoveryRequired,
            "the operation marker is a folder, not a file",
        ))),
        Err(e) => Err(io_fail(&format!("can't read the operation marker {}", path.display()), &e)),
    }
}

fn other_operation(found: &TxnMarker) -> LwError {
    LwError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "another operation didn't finish: {} {} at phase '{}'",
            found.kind.as_str(),
            found.operation_id,
            found.phase
        ),
    )
}

/// Write or update the marker with an atomic durable replace (temp sibling, flush, atomic
/// rename, read back). Creates the coordination folder if it's missing.
///
/// Refuses, changing nothing:
/// * `RECOVERY_REQUIRED` when a marker of another operation is there, or the existing
///   marker is unreadable (its evidence must not be lost).
/// * `UNSUPPORTED_FORMAT` when the existing marker is from a newer schema.
/// * `INTERNAL` when the marker is invalid or the same operation changes its kind.
///
/// A network failure during the write gives `WRITE_OUTCOME_UNKNOWN`.
pub fn write_txn_marker(coordination_dir: &Path, marker: &TxnMarker) -> LwResult<()> {
    let bytes = marker.to_json()?;
    ensure_coordination_dir(coordination_dir)?;
    let path = coordination_dir.join(TXN_MARKER_FILE);
    match load_at(&path)? {
        Content::Absent => {}
        Content::Valid(found) if found.operation_id == marker.operation_id => {
            if found.kind != marker.kind {
                return Err(LwError::internal(format!(
                    "operation {} can't change its kind from {} to {}",
                    marker.operation_id,
                    found.kind.as_str(),
                    marker.kind.as_str()
                )));
            }
        }
        Content::Valid(found) => return Err(other_operation(&found)),
        Content::Invalid(e) => return Err(e),
    }
    fsx::replace_file_durable(&path, &bytes, marker.operation_id)
        .map_err(|e| write_fail(&format!("can't write the operation marker {}", path.display()), &e))
}

/// Read the marker. `Ok(None)` when there is none (or no coordination folder).
///
/// Errors: `RECOVERY_REQUIRED` for malformed, empty or oversized content,
/// `UNSUPPORTED_FORMAT` for a newer schema, `PATH_UNSAFE` when the marker or the
/// coordination folder is a link or reparse point, I/O codes otherwise. Every error means
/// "don't start a normal unlock".
pub fn read_txn_marker(coordination_dir: &Path) -> LwResult<Option<TxnMarker>> {
    if !real_dir_exists(coordination_dir, "coordination folder")? {
        return Ok(None);
    }
    match load_at(&coordination_dir.join(TXN_MARKER_FILE))? {
        Content::Absent => Ok(None),
        Content::Valid(marker) => Ok(Some(marker)),
        Content::Invalid(e) => Err(e),
    }
}

/// Remove the marker of `expected_op` once that operation is finished or rolled back.
///
/// * No marker: `Ok(())` (idempotent).
/// * A marker of another operation: `RECOVERY_REQUIRED`, nothing changed.
/// * An unreadable marker: its error, nothing changed (see [`clear_unreadable_txn_marker`]).
///
/// The marker is renamed aside first, the moved file is checked to still name
/// `expected_op`, and only then deleted. If it changed in between it's put back.
pub fn clear_txn_marker(coordination_dir: &Path, expected_op: OperationId) -> LwResult<()> {
    if !real_dir_exists(coordination_dir, "coordination folder")? {
        return Ok(());
    }
    let path = coordination_dir.join(TXN_MARKER_FILE);
    match load_at(&path)? {
        Content::Absent => return Ok(()),
        Content::Valid(found) if found.operation_id == expected_op => {}
        Content::Valid(found) => return Err(other_operation(&found)),
        Content::Invalid(e) => return Err(e),
    }
    retire_marker(coordination_dir, &path, |c| matches!(c, Content::Valid(m) if m.operation_id == expected_op))
}

/// Remove a marker that can't be read at all (malformed, empty or oversized). Guided
/// recovery only: the user must first have looked at the package and confirmed that no
/// operation is still running on any device.
///
/// * No marker: `Ok(())`.
/// * A valid marker: `ITEM_BUSY`, nothing changed (use [`clear_txn_marker`] with its ID).
/// * A marker of a newer schema: `UNSUPPORTED_FORMAT`, nothing changed.
pub fn clear_unreadable_txn_marker(coordination_dir: &Path) -> LwResult<()> {
    if !real_dir_exists(coordination_dir, "coordination folder")? {
        return Ok(());
    }
    let path = coordination_dir.join(TXN_MARKER_FILE);
    match load_at(&path)? {
        Content::Absent => Ok(()),
        Content::Valid(found) => Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "the operation marker is readable now ({} {}), so it wasn't cleared",
                found.kind.as_str(),
                found.operation_id
            ),
        )),
        Content::Invalid(e) if e.code == ErrorCode::UnsupportedFormat => Err(e),
        Content::Invalid(_) => retire_marker(
            coordination_dir,
            &path,
            |c| matches!(c, Content::Invalid(e) if e.code == ErrorCode::RecoveryRequired),
        ),
    }
}

/// Move the marker aside, check the moved content with `expected`, then delete it.
fn retire_marker(coordination_dir: &Path, path: &Path, expected: impl Fn(&Content) -> bool) -> LwResult<()> {
    match move_aside(path, coordination_dir, TXN_TOMBSTONE_PREFIX, "operation marker")? {
        MovedAside::Moved(tomb) => {
            if !matches!(load_at(&tomb), Ok(c) if expected(&c)) {
                return Err(match move_back(&tomb, path) {
                    Ok(()) => LwError::new(
                        ErrorCode::RecoveryRequired,
                        "the operation marker changed while it was being cleared, so it was left in place",
                    ),
                    Err(e) => {
                        let mut err = fsx::map_io_error(
                            ErrorCode::RecoveryRequired,
                            &format!(
                                "the operation marker changed while it was being cleared and couldn't be put back, it's now at {}",
                                tomb.display()
                            ),
                            &e,
                        );
                        err.code = ErrorCode::RecoveryRequired;
                        err
                    }
                });
            }
            if let Err(e) = remove_file_retrying(&tomb) {
                // The marker is gone from its name, so the operation counts as finished.
                // The leftover file is only clutter.
                tracing::warn!(
                    dir = %path_tag(coordination_dir),
                    error = ?e.kind(),
                    "the operation marker was cleared but its tombstone couldn't be deleted"
                );
            }
            if let Err(e) = fsx::sync_dir(coordination_dir) {
                tracing::warn!(
                    dir = %path_tag(coordination_dir),
                    error = ?e.kind(),
                    "couldn't flush the coordination folder after clearing the operation marker"
                );
            }
            Ok(())
        }
        // Someone else removed it in the meantime. Nothing is left to clear.
        MovedAside::SourceGone => Ok(()),
        MovedAside::Unsupported => match load_at(path)? {
            Content::Absent => Ok(()),
            c if expected(&c) => remove_file_retrying(path)
                .map_err(|e| write_fail(&format!("can't remove the operation marker {}", path.display()), &e)),
            _ => Err(LwError::new(
                ErrorCode::RecoveryRequired,
                "the operation marker changed while it was being cleared, so it was left in place",
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_json_has_only_the_contract_fields() {
        let m = TxnMarker::new(OperationId::new_random(), OperationKind::Protect, "copying", None).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&m.to_json().unwrap()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["appVersion", "kind", "operationId", "phase", "schemaVersion"]);
        let p = PackageId::new_random();
        let m = m.with_phase("commit").unwrap();
        let m = TxnMarker { package_id: Some(p), ..m };
        let v: serde_json::Value = serde_json::from_slice(&m.to_json().unwrap()).unwrap();
        assert_eq!(v["packageId"], p.to_canonical());
        assert_eq!(v["kind"], "protect");
        assert_eq!(v["phase"], "commit");
    }
}
