//! Read-only resolution of a launcher to its payload (plan section 5.1 and
//! `docs/package-format-v1.md` section 4.4).

use std::io;
use std::path::Path;

use lockwell_core::error::is_network_error;
use lockwell_core::layout::DESCRIPTOR_MAX_BYTES;
use lockwell_core::{ErrorCode, LwError, LwResult, PackageLayout};
use lockwell_storage::fsx::{self, EntryType};

use crate::launcher::{LauncherPath, classify};
use crate::schema::{Descriptor, parse};

/// Cryptomator vault configuration file inside `vault/`. Opaque to this crate.
pub const VAULT_CONFIG_FILE: &str = "vault.cryptomator";
/// Cryptomator master key file inside `vault/`. Opaque to this crate.
pub const MASTERKEY_FILE: &str = "masterkey.cryptomator";
/// The engine's spare copy of the key file, byte for byte the live one.
pub const MASTERKEY_SPARE_FILE: &str = "masterkey.cryptomator.lockwell-spare";

/// A launcher whose descriptor is valid and whose payload directories exist as real
/// directories, checked without following links.
///
/// This is a snapshot. Anything here can change on shared storage right after [`load`]
/// returns, so destructive operations must check again under their claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    pub launcher: LauncherPath,
    pub descriptor: Descriptor,
    /// Computed from `launcher.parent` and `descriptor.package_id`. Never from the descriptor.
    pub layout: PackageLayout,
    /// True when `coordination/` exists as a real directory. Its contents (claim, marker)
    /// aren't inspected here.
    pub coordination_present: bool,
}

fn invalid(message: impl Into<String>) -> LwError {
    LwError::new(ErrorCode::InvalidDescriptor, message)
}

/// Read and validate a launcher without looking at its payload.
///
/// 1. [`classify`] the path (`INVALID_DESCRIPTOR`).
/// 2. Check the launcher without following links: a regular file is accepted, a missing
///    path or a directory gives `INVALID_DESCRIPTOR`, a symbolic link, junction, other
///    reparse point or special file gives `PATH_UNSAFE`.
/// 3. Read at most [`DESCRIPTOR_MAX_BYTES`] + 1 bytes through a no-follow handle. Too large
///    gives `INVALID_DESCRIPTOR`. If the launcher was swapped for a link in the meantime,
///    `PATH_UNSAFE`.
/// 4. [`parse`] it, then require the descriptor `kind` to match the extension
///    (`INVALID_DESCRIPTOR`).
///
/// I/O failures map through [`fsx::map_io_error`]: `NETWORK_UNAVAILABLE`,
/// `PERMISSION_DENIED`, `ITEM_BUSY` (sharing violation), otherwise `INVALID_DESCRIPTOR`.
/// A network failure is always `NETWORK_UNAVAILABLE`, also when the OS reports an
/// unreachable share as a missing path (Windows `ERROR_BAD_NETPATH`,
/// `ERROR_BAD_NET_NAME`). Never writes anything.
pub fn read_launcher(path: &Path) -> LwResult<(LauncherPath, Descriptor)> {
    read_launcher_detailed(path).map_err(ReadFailure::into_error)
}

/// Why [`read_launcher_detailed`] failed. The error inside is exactly what
/// [`read_launcher`] returns.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// The entry isn't a usable launcher: a bad name, gone, a directory, a link, a special
    /// file, too large, or invalid or unsupported content. Codes `INVALID_DESCRIPTOR`,
    /// `UNSUPPORTED_FORMAT` or `PATH_UNSAFE`.
    Rejected(LwError),
    /// Reading failed for a reason that says nothing about the entry (network, permission,
    /// busy, an I/O error nobody classified). The entry may still be a valid launcher.
    Io(LwError),
}

impl ReadFailure {
    pub(crate) fn into_error(self) -> LwError {
        match self {
            ReadFailure::Rejected(e) | ReadFailure::Io(e) => e,
        }
    }
}

/// [`read_launcher`], keeping a rejected entry apart from a failed read. An alias scan
/// may skip the first but must stop on the second, since the entry could be an alias.
pub(crate) fn read_launcher_detailed(path: &Path) -> Result<(LauncherPath, Descriptor), ReadFailure> {
    let launcher = classify(path).map_err(ReadFailure::Rejected)?;
    check_launcher_entry(&launcher.path)?;
    let bytes =
        fsx::read_file_bounded(&launcher.path, DESCRIPTOR_MAX_BYTES).map_err(|e| read_error(&launcher.path, &e))?;
    let descriptor = parse(&bytes).map_err(|e| {
        ReadFailure::Rejected(LwError::new(e.code, format!("{}: {}", launcher.path.display(), e.message)))
    })?;
    if descriptor.kind != launcher.kind {
        return Err(ReadFailure::Rejected(invalid(format!(
            "{}: the descriptor says kind \"{}\" but the extension is .{}",
            launcher.path.display(),
            descriptor.kind.as_str(),
            launcher.kind.extension()
        ))));
    }
    Ok((launcher, descriptor))
}

/// Like [`fsx::ensure_regular_file`], but a missing launcher or a directory is
/// `INVALID_DESCRIPTOR` (it isn't a Lockwell file) rather than `PAYLOAD_MISSING` or
/// `PATH_UNSAFE`.
fn check_launcher_entry(path: &Path) -> Result<(), ReadFailure> {
    let info = fsx::lstat(path).map_err(|e| {
        if is_missing(&e) {
            ReadFailure::Rejected(invalid(format!("launcher {} doesn't exist", path.display())))
        } else {
            let context = format!("can't inspect launcher {}", path.display());
            ReadFailure::Io(fsx::map_io_error(ErrorCode::InvalidDescriptor, &context, &e))
        }
    })?;
    let rejected = match info.entry_type {
        EntryType::File => return Ok(()),
        EntryType::Dir => invalid(format!("{} is a directory, not a launcher file", path.display())),
        EntryType::Symlink => unsafe_launcher(path, "is a symbolic link"),
        EntryType::ReparsePoint => unsafe_launcher(path, "is a junction or other reparse point"),
        EntryType::Other => unsafe_launcher(path, "is a special file"),
    };
    Err(ReadFailure::Rejected(rejected))
}

fn unsafe_launcher(path: &Path, what: &str) -> LwError {
    LwError::new(ErrorCode::PathUnsafe, format!("launcher {} {what}, expected a regular file", path.display()))
}

pub(crate) fn read_error(path: &Path, err: &io::Error) -> ReadFailure {
    let context = format!("can't read launcher {}", path.display());
    if fsx::is_unsafe_path_error(err) {
        return ReadFailure::Rejected(fsx::map_io_error(ErrorCode::PathUnsafe, &context, err));
    }
    if is_network_error(err) {
        return ReadFailure::Io(fsx::map_io_error(ErrorCode::NetworkUnavailable, &context, err));
    }
    match err.kind() {
        io::ErrorKind::InvalidData => ReadFailure::Rejected(invalid(format!(
            "launcher {} is larger than {DESCRIPTOR_MAX_BYTES} bytes",
            path.display()
        ))),
        io::ErrorKind::IsADirectory => {
            ReadFailure::Rejected(invalid(format!("{} is a directory, not a launcher file", path.display())))
        }
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            ReadFailure::Rejected(invalid(format!("launcher {} doesn't exist", path.display())))
        }
        _ => ReadFailure::Io(fsx::map_io_error(ErrorCode::InvalidDescriptor, &context, err)),
    }
}

/// Resolve a launcher to its package. Read-only: never creates, changes or deletes anything.
///
/// After [`read_launcher`], the payload is checked in this order, each step without
/// following a link at the final component:
///
/// 1. `<parent>/.lockwell-data`, then `<packageId>`, then `vault` must be real
///    directories: missing gives `PAYLOAD_MISSING`, a link, junction, reparse point or
///    non-directory gives `PATH_UNSAFE`. Checking each level in order is what keeps each
///    one inside the one before it.
/// 2. `vault/vault.cryptomator` and `vault/masterkey.cryptomator` must be regular files:
///    missing gives `PAYLOAD_MISSING`, a link or non-file gives `PATH_UNSAFE`. Their
///    contents aren't read. They belong to the engine. A missing key file is accepted while
///    its spare copy ([`MASTERKEY_SPARE_FILE`]) is there: the engine restores it from that.
/// 3. `coordination/` is optional. A real directory sets `coordination_present`, a link
///    or non-directory there gives `PATH_UNSAFE`.
///
/// Unreachable storage gives `NETWORK_UNAVAILABLE` at every step, never
/// `INVALID_DESCRIPTOR` or `PAYLOAD_MISSING`.
///
/// The launcher's parent directory itself isn't checked for links, because a user's own
/// path may legitimately pass through one (for example `/tmp` on macOS). A Unix mount point
/// inside the package isn't detected here, though any user can mount a disk image, sshfs or
/// rclone without administrator rights. Every walk that deletes refuses one instead: the
/// storage crate's scan and removal never enter a folder on another device or mount.
pub fn load(path: &Path) -> LwResult<ResolvedPackage> {
    let (launcher, descriptor) = read_launcher(path)?;
    let layout = PackageLayout::new(&launcher.parent, descriptor.package_id);
    check_payload_entry(&layout.data_root, EntryType::Dir)?;
    check_payload_entry(&layout.package_dir, EntryType::Dir)?;
    check_payload_entry(&layout.vault_dir, EntryType::Dir)?;
    check_payload_entry(&layout.vault_dir.join(VAULT_CONFIG_FILE), EntryType::File)?;
    match check_payload_entry(&layout.vault_dir.join(MASTERKEY_FILE), EntryType::File) {
        // The engine puts the spare copy in its place when the password opens it.
        Err(e) if e.code == ErrorCode::PayloadMissing => {
            check_payload_entry(&layout.vault_dir.join(MASTERKEY_SPARE_FILE), EntryType::File).map_err(|_| e)?;
        }
        checked => checked?,
    }
    let coordination_present = match check_payload_entry(&layout.coordination_dir, EntryType::Dir) {
        Ok(()) => true,
        Err(e) if e.code == ErrorCode::PayloadMissing => false,
        Err(e) => return Err(e),
    };
    Ok(ResolvedPackage { launcher, descriptor, layout, coordination_present })
}

/// Check one payload entry without following a link at the final component:
/// [`fsx::ensure_regular_file`] for [`EntryType::File`], [`fsx::ensure_real_dir`] for
/// anything else. Missing gives `PAYLOAD_MISSING`, a link, reparse point or the other kind
/// `PATH_UNSAFE`, and unreachable storage `NETWORK_UNAVAILABLE` (the unit tests below hold
/// the storage crate to that, since "backing data not found" would send the user to
/// Locate for an item that's only offline).
fn check_payload_entry(path: &Path, want: EntryType) -> LwResult<()> {
    match want {
        EntryType::File => fsx::ensure_regular_file(path).map(|_| ()),
        _ => fsx::ensure_real_dir(path),
    }
}

/// True when the entry really isn't there. A network failure never counts, even when its
/// kind is `NotFound` (Windows `ERROR_BAD_NETPATH` and `ERROR_BAD_NET_NAME`).
fn is_missing(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) && !is_network_error(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows an unreachable share has the error kind `NotFound`. A payload check
    /// must still say `NETWORK_UNAVAILABLE`, not `PAYLOAD_MISSING`.
    #[cfg(windows)]
    #[test]
    fn payload_check_on_unreachable_storage_is_a_network_error() {
        let share = format!(r"\\localhost\lockwell-unreachable-{}", lockwell_core::OperationId::new_random());
        let data_root = Path::new(&share).join(".lockwell-data");
        match fsx::lstat(&data_root) {
            Err(e) if lockwell_core::error::is_network_error(&e) => {}
            other => {
                println!("SKIPPED: the unreachable share didn't fail as a network error here ({other:?})");
                return;
            }
        }
        for want in [EntryType::Dir, EntryType::File] {
            let err = check_payload_entry(&data_root, want).unwrap_err();
            assert_eq!(err.code, ErrorCode::NetworkUnavailable, "{want:?}: {err}");
        }
    }

    #[test]
    fn payload_check_codes() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("dir");
        let file = t.path().join("file");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, b"x").unwrap();
        assert!(check_payload_entry(&dir, EntryType::Dir).is_ok());
        assert!(check_payload_entry(&file, EntryType::File).is_ok());
        assert_eq!(check_payload_entry(&file, EntryType::Dir).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(check_payload_entry(&dir, EntryType::File).unwrap_err().code, ErrorCode::PathUnsafe);
        let missing = t.path().join("missing");
        assert_eq!(check_payload_entry(&missing, EntryType::Dir).unwrap_err().code, ErrorCode::PayloadMissing);
        assert_eq!(
            check_payload_entry(&missing.join("x"), EntryType::File).unwrap_err().code,
            ErrorCode::PayloadMissing
        );
    }
}
