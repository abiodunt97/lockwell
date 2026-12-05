//! Reserved names, limits and the computed on-disk layout (plan sections 2.1 and 5).
//!
//! ```text
//! <parent>/
//!   Personal.lwfolder                      launcher (descriptor JSON)
//!   .lockwell-data/                        reserved data root
//!     <packageId>/                         final package
//!       vault/                             engine-owned Cryptomator vault (opaque)
//!       coordination/                      non-secret coordination state
//!         claim/claim.json                 exclusive session or maintenance claim
//!         txn.json                         shared incomplete-operation marker
//!     .staging-<operationId>/              package being built, same inner layout
//!   Personal.lockwell-retired-<opId>       original plaintext during conversion
//! ```
//!
//! Every payload path is computed from the launcher's parent directory and a validated
//! [`PackageId`]. Nothing in a descriptor can name a path. This module does no I/O.
//! Safe resolution (no links, no reparse points, containment) is done by the descriptor
//! and storage crates.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::ids::{OperationId, PackageId};
use crate::kind::ItemKind;

pub const DESCRIPTOR_MAGIC: &str = "Lockwell";
pub const DESCRIPTOR_SCHEMA_VERSION: u32 = 1;
pub const DESCRIPTOR_MAX_BYTES: usize = 16 * 1024;
pub const ENGINE_CRYPTOMATOR_V8: &str = "cryptomator-v8";

pub const RESERVED_DATA_DIR: &str = ".lockwell-data";
pub const VAULT_DIR: &str = "vault";
pub const COORDINATION_DIR: &str = "coordination";
pub const CLAIM_DIR: &str = "claim";
pub const CLAIM_FILE: &str = "claim.json";
pub const TXN_MARKER_FILE: &str = "txn.json";
/// The item's password reminder, next to its vault in the package folder. Not encrypted: it
/// has to be readable before the password is typed.
pub const REMINDER_FILE: &str = "reminder.json";
pub const STAGING_DIR_PREFIX: &str = ".staging-";
pub const RETIRED_INFIX: &str = ".lockwell-retired-";
pub const RESTORING_INFIX: &str = ".lockwell-restoring-";
pub const TEMP_INFIX: &str = ".lockwell-tmp-";
/// Suffix of the folder that remove protection creates next to a restored file for the other
/// files found next to it in its vault (editor sidecars, backups). It's an ordinary user
/// folder after the restore, so it isn't a reserved name.
pub const EXTRA_FILES_SUFFIX: &str = ".lockwell-extra-files";

/// Longest name (in UTF-8 bytes) this crate generates for a sibling. Stays below the 255
/// unit limit of NTFS, APFS, ext4 and SMB, with room for the server's own conventions.
pub const MAX_GENERATED_NAME_BYTES: usize = 240;

/// Default inactivity timeout before an automatic lock attempt.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
/// Maximum size of one controller IPC frame.
pub const IPC_MAX_FRAME_BYTES: usize = 64 * 1024;
/// Maximum size of one engine worker protocol line.
pub const WORKER_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Paths of a committed package, computed from the launcher's parent and the package ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageLayout {
    pub parent: PathBuf,
    pub data_root: PathBuf,
    pub package_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub coordination_dir: PathBuf,
    pub claim_dir: PathBuf,
    pub txn_marker: PathBuf,
}

impl PackageLayout {
    pub fn new(parent: &Path, id: PackageId) -> Self {
        let data_root = parent.join(RESERVED_DATA_DIR);
        let package_dir = data_root.join(id.to_canonical());
        Self::from_package_dir(parent, data_root, package_dir)
    }

    fn from_package_dir(parent: &Path, data_root: PathBuf, package_dir: PathBuf) -> Self {
        let coordination_dir = package_dir.join(COORDINATION_DIR);
        Self {
            parent: parent.to_path_buf(),
            vault_dir: package_dir.join(VAULT_DIR),
            claim_dir: coordination_dir.join(CLAIM_DIR),
            txn_marker: coordination_dir.join(TXN_MARKER_FILE),
            coordination_dir,
            package_dir,
            data_root,
        }
    }
}

/// Paths of a package under construction. Same inner layout as [`PackageLayout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingLayout {
    pub parent: PathBuf,
    pub data_root: PathBuf,
    pub staging_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub coordination_dir: PathBuf,
    pub txn_marker: PathBuf,
}

impl StagingLayout {
    pub fn new(parent: &Path, op: OperationId) -> Self {
        let data_root = parent.join(RESERVED_DATA_DIR);
        let staging_dir = data_root.join(staging_dir_name(op));
        let coordination_dir = staging_dir.join(COORDINATION_DIR);
        Self {
            parent: parent.to_path_buf(),
            vault_dir: staging_dir.join(VAULT_DIR),
            txn_marker: coordination_dir.join(TXN_MARKER_FILE),
            coordination_dir,
            staging_dir,
            data_root,
        }
    }
}

pub fn staging_dir_name(op: OperationId) -> String {
    format!("{STAGING_DIR_PREFIX}{}", op.to_canonical())
}

/// Launcher file name for a display stem, for example `Personal` gives `Personal.lwfolder`.
pub fn launcher_file_name(stem: &str, kind: ItemKind) -> String {
    format!("{stem}.{}", kind.extension())
}

/// Sibling name for the original while a conversion is in progress.
pub fn retired_name(original: &str, op: OperationId) -> String {
    bounded_name(original, &format!("{RETIRED_INFIX}{}", op.to_canonical()))
}

/// Sibling name for plaintext being restored by remove-protection.
pub fn restoring_name(target: &str, op: OperationId) -> String {
    bounded_name(target, &format!("{RESTORING_INFIX}{}", op.to_canonical()))
}

/// Folder name for the other files of a protected file's vault, next to the restored file
/// `target`, for example `Passport.pdf.lockwell-extra-files`. It names no operation, so a
/// restore requires it to be free and never replaces anything there.
pub fn extra_files_name(target: &str) -> String {
    bounded_name(target, EXTRA_FILES_SUFFIX)
}

/// Temporary name used to write a file before an atomic publish.
pub fn temp_name(final_name: &str, op: OperationId) -> String {
    let base = format!(".{final_name}");
    bounded_name(&base, &format!("{TEMP_INFIX}{}", op.to_canonical()))
}

/// `prefix + suffix`, cutting `prefix` at a character boundary so the result stays within
/// [`MAX_GENERATED_NAME_BYTES`]. The suffix carries the operation ID, so names stay unique.
fn bounded_name(prefix: &str, suffix: &str) -> String {
    let budget = MAX_GENERATED_NAME_BYTES.saturating_sub(suffix.len());
    let mut end = prefix.len().min(budget);
    while !prefix.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = &prefix[..end];
    // Windows strips trailing dots and spaces from names. Avoid generating one.
    cut = cut.trim_end_matches(['.', ' ']);
    format!("{cut}{suffix}")
}

/// True for names Lockwell reserves for itself. User items with these names are refused
/// as selections and never treated as user content.
pub fn is_reserved_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(RESERVED_DATA_DIR)
        || contains_ignore_ascii_case(name, RETIRED_INFIX)
        || contains_ignore_ascii_case(name, RESTORING_INFIX)
        || contains_ignore_ascii_case(name, TEMP_INFIX)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// Short, non-reversible tag for a path, for logs and diagnostics that must not show it.
pub fn path_tag(path: &Path) -> String {
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    hex::encode(&digest[..4])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> OperationId {
        OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap()
    }

    #[test]
    fn package_layout_is_computed() {
        let id = PackageId::parse("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd").unwrap();
        let l = PackageLayout::new(Path::new("share"), id);
        assert_eq!(l.package_dir, Path::new("share").join(".lockwell-data").join(id.to_canonical()));
        assert_eq!(l.vault_dir, l.package_dir.join("vault"));
        assert_eq!(l.claim_dir, l.package_dir.join("coordination").join("claim"));
        assert_eq!(l.txn_marker, l.package_dir.join("coordination").join("txn.json"));
    }

    #[test]
    fn staging_layout_is_inside_data_root() {
        let l = StagingLayout::new(Path::new("share"), op());
        assert!(l.staging_dir.starts_with(&l.data_root));
        assert!(l.staging_dir.ends_with(".staging-11111111-2222-4333-8444-555555555555"));
    }

    #[test]
    fn generated_names() {
        assert_eq!(launcher_file_name("Personal", ItemKind::Directory), "Personal.lwfolder");
        assert_eq!(retired_name("Personal", op()), "Personal.lockwell-retired-11111111-2222-4333-8444-555555555555");
        assert!(is_reserved_name(&retired_name("Personal", op())));
        assert!(is_reserved_name(".Lockwell-Data"));
        assert!(!is_reserved_name("Personal"));
    }

    #[test]
    fn long_names_are_bounded_at_char_boundaries() {
        let long = "é".repeat(200);
        let name = retired_name(&long, op());
        assert!(name.len() <= MAX_GENERATED_NAME_BYTES);
        assert!(name.ends_with(&op().to_canonical()));
        let dotted = format!("{}.", "a".repeat(300));
        let name = restoring_name(&dotted, op());
        assert!(name.len() <= MAX_GENERATED_NAME_BYTES);
    }

    #[test]
    fn extra_files_names_are_bounded_and_not_reserved() {
        assert_eq!(extra_files_name("Passport.pdf"), "Passport.pdf.lockwell-extra-files");
        assert!(!is_reserved_name(&extra_files_name("Passport.pdf")), "the restored folder is user data");
        let long = extra_files_name(&"\u{e9}".repeat(200));
        assert!(long.len() <= MAX_GENERATED_NAME_BYTES && long.ends_with(EXTRA_FILES_SUFFIX));
        assert_eq!(extra_files_name("name. "), "name.lockwell-extra-files");
    }

    #[test]
    fn trailing_dots_and_spaces_trimmed() {
        let name = retired_name("name. ", op());
        assert!(name.starts_with("name.lockwell-retired-"));
    }
}
