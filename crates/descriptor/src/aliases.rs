//! Finding launchers in one directory that name the same package (plan section 8: a
//! copied launcher in the same parent is an alias, not an independent item).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use lockwell_core::{ErrorCode, ItemKind, LwError, LwResult, PackageId};
use lockwell_storage::fsx;

use crate::launcher::LauncherPath;
use crate::resolve::{ReadFailure, read_launcher_detailed};
use crate::schema::Descriptor;

/// Most directory entries [`scan_aliases`] looks at before it stops.
pub const MAX_ALIAS_SCAN_ENTRIES: usize = 10_000;

/// Result of [`scan_aliases`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasScan {
    /// Launchers naming the package, sorted by path.
    pub aliases: Vec<PathBuf>,
    /// False when the directory had more than [`MAX_ALIAS_SCAN_ENTRIES`] entries and the
    /// listing stopped early, so other aliases may exist.
    pub complete: bool,
}

/// Every launcher directly inside `parent` whose descriptor names `package_id`, sorted.
/// Includes the launcher the caller started from. Stops after
/// [`MAX_ALIAS_SCAN_ENTRIES`] entries. Use [`scan_aliases`] to learn whether it stopped early.
pub fn find_aliases(parent: &Path, package_id: PackageId) -> LwResult<Vec<PathBuf>> {
    scan_aliases(parent, package_id).map(|scan| scan.aliases)
}

/// Non-recursive search of `parent` for `*.lwfolder` and `*.lwfile` launchers (ASCII
/// case-insensitive) that name `package_id`.
///
/// Each candidate goes through [`crate::read_launcher`], so links, junctions,
/// directories, oversized files and invalid descriptors are never followed or trusted.
/// Candidates that aren't usable launchers (`INVALID_DESCRIPTOR`, `UNSUPPORTED_FORMAT` or
/// `PATH_UNSAFE` from the entry itself or its content) are skipped. A candidate that can't
/// be read stops the search with that error (`NETWORK_UNAVAILABLE`, `PERMISSION_DENIED`,
/// `ITEM_BUSY`, `SOURCE_CHANGED`, or `INTERNAL` for an I/O failure nobody classified),
/// because a partial answer could hide an alias. Names that aren't valid Unicode are
/// skipped. Listing errors map through [`fsx::map_io_error`], with `INVALID_SELECTION`
/// when nothing more specific applies. Never writes anything.
pub fn scan_aliases(parent: &Path, package_id: PackageId) -> LwResult<AliasScan> {
    scan_with_limit(parent, package_id, MAX_ALIAS_SCAN_ENTRIES)
}

fn scan_with_limit(parent: &Path, package_id: PackageId, limit: usize) -> LwResult<AliasScan> {
    scan_with(parent, package_id, limit, read_launcher_detailed)
}

fn scan_with<R>(parent: &Path, package_id: PackageId, limit: usize, read: R) -> LwResult<AliasScan>
where
    R: Fn(&Path) -> Result<(LauncherPath, Descriptor), ReadFailure>,
{
    // An empty path means the current directory, as `LauncherPath::parent` would say.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let entries = fs::read_dir(parent).map_err(|e| list_error(parent, &e))?;
    let mut aliases = Vec::new();
    let mut complete = true;
    // `seen` counts the entries already looked at, so this stops before entry `limit + 1`.
    for (seen, entry) in entries.enumerate() {
        if seen == limit {
            complete = false;
            break;
        }
        let entry = entry.map_err(|e| list_error(parent, &e))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let is_candidate = name.rsplit_once('.').is_some_and(|(_, ext)| ItemKind::from_extension(ext).is_some());
        if !is_candidate {
            continue;
        }
        let path = parent.join(name);
        match read(&path) {
            Ok((_, descriptor)) if descriptor.package_id == package_id => aliases.push(path),
            Ok(_) => {}
            Err(ReadFailure::Rejected(_)) => {}
            Err(ReadFailure::Io(mut e)) => {
                // read_launcher's fallback for an unclassified I/O failure is
                // INVALID_DESCRIPTOR, which would wrongly call this a damaged launcher.
                if e.code == ErrorCode::InvalidDescriptor {
                    e.code = ErrorCode::Internal;
                }
                return Err(e);
            }
        }
    }
    aliases.sort();
    Ok(AliasScan { aliases, complete })
}

fn list_error(parent: &Path, err: &io::Error) -> LwError {
    fsx::map_io_error(ErrorCode::InvalidSelection, &format!("can't list {}", parent.display()), err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Descriptor, to_bytes};
    use lockwell_core::EngineVaultId;

    fn id(n: u8) -> PackageId {
        PackageId::parse(&format!("{n:08x}-1111-4111-8111-111111111111")).unwrap()
    }

    fn vault_id() -> EngineVaultId {
        EngineVaultId::parse("b5d77645-c6e4-4b1a-9b75-292837438940").unwrap()
    }

    /// A candidate that can't be read for a reason nobody classified (EIO on a Linux CIFS
    /// mount, for example) might be an alias. The scan must stop, not skip it and claim
    /// to be complete.
    #[test]
    fn unclassified_read_failure_stops_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = to_bytes(&Descriptor::new(ItemKind::Directory, id(1), vault_id()));
        fs::write(dir.path().join("A.lwfolder"), &bytes).unwrap();
        fs::write(dir.path().join("B.lwfolder"), &bytes).unwrap();
        let flaky = |path: &Path| {
            if path.ends_with("B.lwfolder") {
                // What read_launcher returns for an unclassified I/O error.
                let e =
                    fsx::map_io_error(ErrorCode::InvalidDescriptor, "can't read launcher", &io::Error::other("EIO"));
                Err(ReadFailure::Io(e))
            } else {
                read_launcher_detailed(path)
            }
        };
        let result = scan_with(dir.path(), id(1), MAX_ALIAS_SCAN_ENTRIES, flaky);
        assert_eq!(result.unwrap_err().code, ErrorCode::Internal, "the scan skipped an unreadable candidate");

        // The real reader sorts real failures the same way: a rejected entry is skipped,
        // an unclassified read failure isn't.
        assert!(matches!(
            crate::resolve::read_error(Path::new("x.lwfolder"), &io::Error::other("EIO")),
            ReadFailure::Io(_)
        ));
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::NotFound, io::ErrorKind::IsADirectory] {
            let failure = crate::resolve::read_error(Path::new("x.lwfolder"), &io::Error::from(kind));
            assert!(matches!(failure, ReadFailure::Rejected(_)), "{kind:?}");
        }
        let denied =
            crate::resolve::read_error(Path::new("x.lwfolder"), &io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(matches!(denied, ReadFailure::Io(e) if e.code == ErrorCode::PermissionDenied));
    }

    #[test]
    fn stops_at_limit_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = to_bytes(&Descriptor::new(ItemKind::Directory, id(1), vault_id()));
        for i in 0..5 {
            fs::write(dir.path().join(format!("L{i}.lwfolder")), &bytes).unwrap();
        }
        let full = scan_with_limit(dir.path(), id(1), 5).unwrap();
        assert!(full.complete);
        assert_eq!(full.aliases.len(), 5);
        let partial = scan_with_limit(dir.path(), id(1), 3).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.aliases.len(), 3);
    }
}
