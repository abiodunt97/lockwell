//! Comparing a cleartext tree with a vault listing (plan section 6.2 step 5, 6.5).
//!
//! Comparison is by NFC relative path, entry kind, file size and SHA-256 of content.
//! File size alone is never trusted. Directory timestamps are ignored. Any extra,
//! missing, mismatched or symlink entry fails with `VERIFICATION_FAILED`.

use std::collections::BTreeMap;

use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult};
use lockwell_engine_api::{TreeEntry, TreeEntryKind, VaultEngine, VaultHandle};
use lockwell_storage::scan::ScanReport;
use lockwell_storage::{FileDigest, Inventory, InventoryKind, ScanIssue};

/// How many differences to name in an error message.
const MAX_REPORTED: usize = 3;

/// The inventory of a scan made only to compare a tree with a verified copy, when nothing
/// in that tree is deleted on the strength of it: before a retired original is renamed back
/// or before the package is committed, and a restored item before its package is deleted.
/// The scan's check that this account may delete each entry ([`ScanIssue::CantDelete`], a
/// file locked in Finder for example) doesn't apply then. Everything else that blocks still
/// does. A scan before a deletion keeps that check, so the deletion never stops half-way on
/// such an entry.
pub(crate) fn inventory_for_compare(mut report: ScanReport) -> LwResult<Inventory> {
    report.blocking.retain(|issue| !matches!(issue, ScanIssue::CantDelete { .. }));
    report.into_inventory()
}

/// Refuse a vault whose storage holds items that no listing shows (`VERIFICATION_FAILED`).
///
/// The engine leaves items it can't read out of every listing: a name that doesn't decrypt,
/// a damaged folder record, a folder no item points to. Every comparison in this module
/// would then agree with a tree that lacks them. So before an original is deleted after a
/// lock, and before a package is deleted after a restore, the engine counts the vault's
/// storage and this must find nothing hidden.
pub(crate) fn require_no_hidden_items(
    engine: &mut dyn VaultEngine,
    handle: &VaultHandle,
    cancel: &CancelToken,
) -> LwResult<()> {
    let audit = engine.audit_vault(handle, cancel)?;
    if audit.hidden_items > 0 {
        let count = match audit.hidden_items {
            1 => "1 item".to_string(),
            n => format!("{n} items"),
        };
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            format!("the encrypted package holds {count} that can't be read, so nothing was deleted"),
        ));
    }
    Ok(())
}

/// Expected state of one entry, keyed by NFC relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    Dir,
    File(FileDigest),
}

/// Build the expected map from a scanned inventory plus the content digests of its files
/// (keys from `RelPath::nfc_key`). Every file must have a digest.
pub fn expected_from_inventory(
    inventory: &Inventory,
    digests: &BTreeMap<String, FileDigest>,
) -> LwResult<BTreeMap<String, Expected>> {
    let mut out = BTreeMap::new();
    for entry in &inventory.entries {
        let key = entry.rel.nfc_key();
        let value = match entry.kind {
            InventoryKind::Dir => Expected::Dir,
            InventoryKind::File => {
                let digest = digests
                    .get(&key)
                    .copied()
                    .ok_or_else(|| LwError::new(ErrorCode::VerificationFailed, format!("no digest for '{key}'")))?;
                if digest.size != entry.size {
                    return Err(LwError::new(
                        ErrorCode::SourceChanged,
                        format!("'{key}' changed size while it was being read"),
                    ));
                }
                Expected::File(digest)
            }
        };
        if out.insert(key.clone(), value).is_some() {
            return Err(LwError::new(ErrorCode::PathUnsafe, format!("two entries share the name '{key}'")));
        }
    }
    Ok(out)
}

/// Build the expected map from engine entries (for example the hashes the worker reported
/// while copying). Symlinks and files without a hash fail.
pub fn expected_from_entries(entries: &[TreeEntry]) -> LwResult<BTreeMap<String, Expected>> {
    let mut out = BTreeMap::new();
    for e in entries {
        let value = match e.kind {
            TreeEntryKind::Dir => Expected::Dir,
            TreeEntryKind::File => {
                let sha256 = e.sha256.ok_or_else(|| {
                    LwError::new(ErrorCode::VerificationFailed, format!("the engine sent no hash for '{}'", e.path))
                })?;
                Expected::File(FileDigest { size: e.size, sha256 })
            }
            TreeEntryKind::Symlink => {
                return Err(LwError::new(ErrorCode::PathUnsafe, format!("'{}' is a symbolic link", e.path)));
            }
        };
        if out.insert(e.path.clone(), value).is_some() {
            return Err(LwError::new(ErrorCode::VerificationFailed, format!("'{}' was reported twice", e.path)));
        }
    }
    Ok(out)
}

/// `Ok(())` only if both maps hold exactly the same keys with equal values.
pub fn compare(expected: &BTreeMap<String, Expected>, actual: &BTreeMap<String, Expected>) -> LwResult<()> {
    let mut problems = Vec::new();
    let mut count = 0usize;
    for (key, want) in expected {
        match actual.get(key) {
            None => {
                count += 1;
                if problems.len() < MAX_REPORTED {
                    problems.push(format!("'{key}' is missing"));
                }
            }
            Some(got) if got != want => {
                count += 1;
                if problems.len() < MAX_REPORTED {
                    problems.push(format!("'{key}' differs"));
                }
            }
            Some(_) => {}
        }
    }
    for key in actual.keys() {
        if !expected.contains_key(key) {
            count += 1;
            if problems.len() < MAX_REPORTED {
                problems.push(format!("'{key}' is unexpected"));
            }
        }
    }
    if count == 0 {
        Ok(())
    } else {
        Err(LwError::new(
            ErrorCode::VerificationFailed,
            format!("{count} difference(s), for example: {}", problems.join(", ")),
        ))
    }
}

/// Convenience: compare a scanned tree plus digests with an engine listing.
pub fn compare_inventory_with_entries(
    inventory: &Inventory,
    digests: &BTreeMap<String, FileDigest>,
    entries: &[TreeEntry],
) -> LwResult<()> {
    compare(&expected_from_inventory(inventory, digests)?, &expected_from_entries(entries)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, size: u64, b: u8) -> TreeEntry {
        TreeEntry { path: path.into(), kind: TreeEntryKind::File, size, mtime_ms: None, sha256: Some([b; 32]) }
    }

    fn dir(path: &str) -> TreeEntry {
        TreeEntry { path: path.into(), kind: TreeEntryKind::Dir, size: 0, mtime_ms: None, sha256: None }
    }

    #[test]
    fn equal_sets_pass() {
        let a = expected_from_entries(&[dir("d"), file("d/x", 3, 1)]).unwrap();
        let b = expected_from_entries(&[file("d/x", 3, 1), dir("d")]).unwrap();
        compare(&a, &b).unwrap();
    }

    #[test]
    fn hash_size_missing_and_extra_fail() {
        let base = expected_from_entries(&[dir("d"), file("d/x", 3, 1)]).unwrap();
        for other in [
            vec![dir("d"), file("d/x", 3, 2)],
            vec![dir("d"), file("d/x", 4, 1)],
            vec![dir("d")],
            vec![dir("d"), file("d/x", 3, 1), file("d/y", 0, 0)],
            vec![file("d", 0, 0), file("d/x", 3, 1)],
        ] {
            let got = expected_from_entries(&other).unwrap();
            assert_eq!(compare(&base, &got).unwrap_err().code, ErrorCode::VerificationFailed);
        }
    }

    #[test]
    fn symlinks_and_missing_hashes_fail() {
        let link = TreeEntry { path: "l".into(), kind: TreeEntryKind::Symlink, size: 0, mtime_ms: None, sha256: None };
        assert_eq!(expected_from_entries(&[link]).unwrap_err().code, ErrorCode::PathUnsafe);
        let nohash = TreeEntry { path: "f".into(), kind: TreeEntryKind::File, size: 1, mtime_ms: None, sha256: None };
        assert_eq!(expected_from_entries(&[nohash]).unwrap_err().code, ErrorCode::VerificationFailed);
        assert!(expected_from_entries(&[dir("a"), dir("a")]).is_err());
    }
}
