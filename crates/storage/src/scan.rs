//! No-follow tree scanner and inventories (plan sections 6.2 step 1, 6.2 step 5, 14.2).
//!
//! The scanner never follows links. It reports every entry that Lockwell can't carry
//! into a vault without silent data loss as a blocking [`ScanIssue`], and accepted,
//! documented metadata losses as warnings.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockwell_core::error::is_network_error;
use lockwell_core::layout::is_reserved_name;
use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult};

use crate::fsx::{self, EntryType};
use crate::names::{check_portable_name, collision_key, fold_key, nfc};
use crate::sys::{self, ExtraData};

/// A relative path inside a scanned tree, as a list of original (unnormalised) names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelPath(pub Vec<String>);

impl RelPath {
    /// Components joined with `/`, original spelling.
    pub fn to_slash_string(&self) -> String {
        self.0.join("/")
    }

    /// Components normalised to Unicode NFC and joined with `/`. This is the key used to
    /// compare a source tree with a vault, because the vault stores NFC names.
    pub fn nfc_key(&self) -> String {
        self.0.iter().map(|c| nfc(c)).collect::<Vec<_>>().join("/")
    }

    /// Native path under `root`.
    pub fn to_native(&self, root: &Path) -> PathBuf {
        let mut p = root.to_path_buf();
        for c in &self.0 {
            p.push(c);
        }
        p
    }

    pub fn depth(&self) -> usize {
        self.0.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InventoryKind {
    File,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    pub rel: RelPath,
    pub kind: InventoryKind,
    /// Bytes for files, 0 for directories.
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub readonly: bool,
    pub file_id: Option<(u64, u128)>,
}

/// Result of a successful scan with no blocking issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub root: PathBuf,
    /// Sorted by `rel.nfc_key()`. The root itself is not included.
    pub entries: Vec<InventoryEntry>,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Accepted, documented metadata losses (for example a dropped `Zone.Identifier` stream).
    pub warnings: Vec<ScanIssue>,
}

impl Inventory {
    /// Entries keyed by NFC key.
    pub fn by_key(&self) -> BTreeMap<String, &InventoryEntry> {
        self.entries.iter().map(|e| (e.rel.nfc_key(), e)).collect()
    }
}

/// Something in a tree that needs attention. Paths are relative to the scan root.
///
/// `PermissionDenied`: this account isn't allowed to read the entry or list the folder.
/// `ChangedDuringScan`: the entry disappeared or changed type while the folder was being
/// scanned. `Unreadable`: any other read failure. `ReadOnly`: a read-only file (the Windows
/// attribute, or no write permission on macOS and Linux). The vault doesn't keep that, so
/// it's only ever a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanIssue {
    ReadOnly { rel: String },
    Symlink { rel: String },
    ReparsePoint { rel: String },
    CloudPlaceholder { rel: String },
    SpecialFile { rel: String },
    HardLink { rel: String, links: u64 },
    AlternateDataStream { rel: String, stream: String },
    ExtendedAttribute { rel: String, name: String },
    NonUtf8Name { rel_lossy: String },
    NonPortableName { rel: String, reason: String },
    CaseOrNormalizationCollision { first: String, second: String },
    ReservedName { rel: String },
    TooDeep { rel: String },
    TooManyEntries { limit: u64 },
    Unreadable { rel: String, reason: String },
    PermissionDenied { rel: String },
    ChangedDuringScan { rel: String },
}

impl fmt::Display for ScanIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanIssue::ReadOnly { rel } => write!(
                f,
                "'{rel}' is read-only, but the protected copy doesn't keep that, so it comes back writable after restore"
            ),
            ScanIssue::Symlink { rel } => write!(f, "'{rel}' is a symbolic link"),
            ScanIssue::ReparsePoint { rel } => write!(f, "'{rel}' is a junction or other reparse point"),
            ScanIssue::CloudPlaceholder { rel } => {
                write!(f, "'{rel}' is a cloud placeholder that isn't stored locally")
            }
            ScanIssue::SpecialFile { rel } => write!(f, "'{rel}' is a special file"),
            ScanIssue::HardLink { rel, links } => write!(f, "'{rel}' has {links} hard links"),
            ScanIssue::AlternateDataStream { rel, stream } => {
                write!(f, "'{rel}' has an alternate data stream '{stream}'")
            }
            ScanIssue::ExtendedAttribute { rel, name } => write!(f, "'{rel}' has an extended attribute '{name}'"),
            ScanIssue::NonUtf8Name { rel_lossy } => write!(f, "'{rel_lossy}' has a name that isn't valid Unicode"),
            ScanIssue::NonPortableName { rel, reason } => write!(f, "'{rel}' {reason}"),
            ScanIssue::CaseOrNormalizationCollision { first, second } => {
                write!(f, "'{first}' and '{second}' differ only in case or Unicode form")
            }
            ScanIssue::ReservedName { rel } => write!(f, "'{rel}' uses a name reserved by Lockwell"),
            ScanIssue::TooDeep { rel } => write!(f, "'{rel}' is nested too deeply"),
            ScanIssue::TooManyEntries { limit } => write!(f, "the folder has more than {limit} entries"),
            ScanIssue::Unreadable { rel, reason } => write!(f, "'{rel}' can't be read: {reason}"),
            ScanIssue::PermissionDenied { rel } => write!(f, "'{rel}' can't be read with this account's permissions"),
            ScanIssue::ChangedDuringScan { rel } => write!(f, "'{rel}' changed or disappeared during the scan"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPolicy {
    /// Maximum directory depth below the root.
    pub max_depth: usize,
    /// Maximum number of entries.
    pub max_entries: u64,
    /// Treat a `Zone.Identifier` alternate data stream as an accepted warning (the mark of
    /// the web is dropped inside the vault) instead of a blocking issue. The same goes for
    /// that stream shown as an extended attribute named exactly `Zone.Identifier` (macOS on
    /// an SMB share) or `user.Zone.Identifier` (Linux tools such as ntfs-3g).
    pub accept_zone_identifier: bool,
    /// Extended attribute names (macOS, Linux) accepted as warnings. Everything else blocks.
    pub accepted_xattrs: Vec<String>,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_entries: 5_000_000,
            accept_zone_identifier: true,
            accepted_xattrs: vec![
                "com.apple.quarantine".into(),
                "com.apple.provenance".into(),
                "com.apple.lastuseddate#PS".into(),
                "com.apple.macl".into(),
                "security.selinux".into(),
            ],
        }
    }
}

/// Full scan result: inventory plus every blocking issue and warning found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub inventory: Inventory,
    pub blocking: Vec<ScanIssue>,
}

impl ScanReport {
    /// The inventory if nothing blocks. Otherwise an error listing up to 5 issues, with
    /// the code that matches what the user must do: `PERMISSION_DENIED` when every issue
    /// is an entry this account can't read, `SOURCE_CHANGED` when every issue is an entry
    /// that changed during the scan, and `PATH_UNSAFE` for anything else.
    pub fn into_inventory(self) -> LwResult<Inventory> {
        if self.blocking.is_empty() {
            return Ok(self.inventory);
        }
        let code = if self.blocking.iter().all(|i| matches!(i, ScanIssue::PermissionDenied { .. })) {
            ErrorCode::PermissionDenied
        } else if self.blocking.iter().all(|i| matches!(i, ScanIssue::ChangedDuringScan { .. })) {
            ErrorCode::SourceChanged
        } else {
            ErrorCode::PathUnsafe
        };
        let total = self.blocking.len();
        let shown: Vec<String> = self.blocking.iter().take(5).map(ToString::to_string).collect();
        let mut message = format!(
            "{total} {} found: {}",
            if total == 1 {
                "blocking issue"
            } else {
                "blocking issues"
            },
            shown.join(", ")
        );
        if total > 5 {
            message.push_str(&format!(" and {} more", total - 5));
        }
        Err(LwError::new(code, message))
    }
}

/// Resource fork data on macOS. Always blocks, whatever the policy says.
const RESOURCE_FORK_XATTR: &str = "com.apple.ResourceFork";
const ZONE_IDENTIFIER_STREAM: &str = "Zone.Identifier";
/// How a `Zone.Identifier` stream shows up as an extended attribute. macOS lists the named
/// streams of a file on an SMB share under their own name. Linux tools that map NTFS
/// streams into extended attributes (ntfs-3g, the default for its `streams_interface`) use
/// the `user.` namespace. The Linux CIFS client lists only SMB extended attributes, never
/// streams, so on a CIFS mount a `Zone.Identifier` stream isn't visible at all.
const ZONE_IDENTIFIER_XATTRS: [&str; 2] = ["Zone.Identifier", "user.Zone.Identifier"];

/// True when an extended attribute named `name` is an accepted metadata loss (a warning)
/// under `policy`. Anything else blocks. With `accept_zone_identifier`, the exact names in
/// [`ZONE_IDENTIFIER_XATTRS`] are the same warning as the Windows stream.
fn xattr_is_accepted(policy: &ScanPolicy, name: &str) -> bool {
    if name == RESOURCE_FORK_XATTR {
        return false;
    }
    (policy.accept_zone_identifier && ZONE_IDENTIFIER_XATTRS.contains(&name))
        || policy.accepted_xattrs.iter().any(|a| a == name)
}

/// How often (in entries) the scanner checks for cancellation inside a directory.
const CANCEL_CHECK_INTERVAL: u64 = 256;

fn network_error(context: &str, err: &io::Error) -> LwError {
    LwError::from_io(ErrorCode::NetworkUnavailable, context, err)
}

fn reason(err: &io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => format!("{:?} (os error {code})", err.kind()),
        None => format!("{:?}", err.kind()),
    }
}

/// The issue for an entry that couldn't be read (network errors are handled before this).
/// `step` names what failed, for the generic `Unreadable` case.
fn read_issue(rel: String, err: &io::Error, step: &str) -> ScanIssue {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ScanIssue::PermissionDenied { rel },
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => ScanIssue::ChangedDuringScan { rel },
        _ => ScanIssue::Unreadable { rel, reason: format!("{step}{}", reason(err)) },
    }
}

fn rel_string(comps: &[String]) -> String {
    if comps.is_empty() {
        ".".to_string()
    } else {
        comps.join("/")
    }
}

struct Listed {
    name: OsString,
    offline_hint: bool,
}

struct Scanner<'a> {
    policy: &'a ScanPolicy,
    cancel: &'a CancelToken,
    entries: Vec<InventoryEntry>,
    warnings: Vec<ScanIssue>,
    blocking: Vec<ScanIssue>,
    seen: u64,
    files: u64,
    dirs: u64,
    bytes: u64,
}

/// Why a scan stopped early without an error.
enum Stop {
    TooMany,
}

impl<'a> Scanner<'a> {
    /// Check streams or extended attributes of one entry (or the root, `rel` ".").
    fn check_extra_metadata(&mut self, path: &Path, rel: &str) -> LwResult<()> {
        let items = match sys::extra_metadata(path) {
            Ok(items) => items,
            Err(e) if is_network_error(&e) => return Err(network_error("listing metadata", &e)),
            Err(e) => {
                self.blocking.push(read_issue(rel.to_string(), &e, "can't list streams or extended attributes, "));
                return Ok(());
            }
        };
        for item in items {
            match item {
                ExtraData::Stream(stream) => {
                    let accepted =
                        self.policy.accept_zone_identifier && stream.eq_ignore_ascii_case(ZONE_IDENTIFIER_STREAM);
                    let issue = ScanIssue::AlternateDataStream { rel: rel.to_string(), stream };
                    if accepted {
                        self.warnings.push(issue)
                    } else {
                        self.blocking.push(issue)
                    }
                }
                ExtraData::Xattr(name) => {
                    let accepted = xattr_is_accepted(self.policy, &name);
                    let issue = ScanIssue::ExtendedAttribute { rel: rel.to_string(), name };
                    if accepted {
                        self.warnings.push(issue)
                    } else {
                        self.blocking.push(issue)
                    }
                }
            }
        }
        Ok(())
    }

    /// Read one directory. Returns `None` (after recording an issue) when it can't be read.
    fn list_dir(&mut self, dir_path: &Path, dir_rel: &[String]) -> LwResult<Option<Vec<Listed>>> {
        let read = match fs::read_dir(dir_path) {
            Ok(read) => read,
            Err(e) if is_network_error(&e) => return Err(network_error("reading a directory", &e)),
            Err(e) => {
                self.blocking.push(read_issue(rel_string(dir_rel), &e, ""));
                return Ok(None);
            }
        };
        let mut listed = Vec::new();
        for item in read {
            match item {
                Ok(entry) => {
                    listed.push(Listed { name: entry.file_name(), offline_hint: sys::dir_entry_offline_hint(&entry) })
                }
                Err(e) if is_network_error(&e) => return Err(network_error("reading a directory", &e)),
                Err(e) => {
                    self.blocking.push(read_issue(rel_string(dir_rel), &e, ""));
                    return Ok(None);
                }
            }
        }
        // Stable order makes collision reports deterministic.
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Some(listed))
    }

    fn scan_dir(
        &mut self,
        io_root: &Path,
        dir_rel: &[String],
        pending: &mut Vec<Vec<String>>,
    ) -> LwResult<Result<(), Stop>> {
        self.cancel.check()?;
        let mut dir_path = io_root.to_path_buf();
        for c in dir_rel {
            dir_path.push(c);
        }
        let Some(listed) = self.list_dir(&dir_path, dir_rel)? else {
            return Ok(Ok(()));
        };
        let mut keys: HashMap<String, String> = HashMap::new();
        let mut folds: HashMap<String, String> = HashMap::new();

        for item in listed {
            self.seen += 1;
            if self.seen > self.policy.max_entries {
                self.blocking.push(ScanIssue::TooManyEntries { limit: self.policy.max_entries });
                return Ok(Err(Stop::TooMany));
            }
            if self.seen.is_multiple_of(CANCEL_CHECK_INTERVAL) {
                self.cancel.check()?;
            }

            let Some(name) = item.name.to_str() else {
                let mut lossy = dir_rel.to_vec();
                lossy.push(item.name.to_string_lossy().into_owned());
                self.blocking.push(ScanIssue::NonUtf8Name { rel_lossy: lossy.join("/") });
                continue;
            };
            let mut rel = dir_rel.to_vec();
            rel.push(name.to_string());
            let rel_s = rel.join("/");

            // Any entry deeper than max_depth components. One report per directory.
            if rel.len() > self.policy.max_depth {
                self.blocking.push(ScanIssue::TooDeep { rel: rel_s });
                return Ok(Ok(()));
            }

            if let Err(problem) = check_portable_name(name) {
                self.blocking.push(ScanIssue::NonPortableName { rel: rel_s.clone(), reason: problem.to_string() });
            }
            if is_reserved_name(name) {
                self.blocking.push(ScanIssue::ReservedName { rel: rel_s.clone() });
            }
            let first = keys.get(&collision_key(name)).or_else(|| folds.get(&fold_key(name))).cloned();
            if let Some(first) = first {
                self.blocking.push(ScanIssue::CaseOrNormalizationCollision { first, second: rel_s.clone() });
            } else {
                keys.insert(collision_key(name), rel_s.clone());
                folds.insert(fold_key(name), rel_s.clone());
            }

            if item.offline_hint {
                // Don't open it: opening a placeholder can start a download.
                self.blocking.push(ScanIssue::CloudPlaceholder { rel: rel_s });
                continue;
            }

            let path = dir_path.join(name);
            let info = match fsx::lstat(&path) {
                Ok(info) => info,
                Err(e) if is_network_error(&e) => return Err(network_error("inspecting an entry", &e)),
                Err(e) => {
                    self.blocking.push(read_issue(rel_s, &e, ""));
                    continue;
                }
            };
            let kind = match info.entry_type {
                EntryType::Symlink => {
                    self.blocking.push(ScanIssue::Symlink { rel: rel_s });
                    continue;
                }
                EntryType::ReparsePoint => {
                    self.blocking.push(if info.cloud_placeholder {
                        ScanIssue::CloudPlaceholder { rel: rel_s }
                    } else {
                        ScanIssue::ReparsePoint { rel: rel_s }
                    });
                    continue;
                }
                EntryType::Other => {
                    self.blocking.push(ScanIssue::SpecialFile { rel: rel_s });
                    continue;
                }
                EntryType::File => InventoryKind::File,
                EntryType::Dir => InventoryKind::Dir,
            };
            if info.cloud_placeholder {
                self.blocking.push(ScanIssue::CloudPlaceholder { rel: rel_s });
                continue;
            }
            if kind == InventoryKind::File
                && let Some(links) = info.nlink
                && links > 1
            {
                self.blocking.push(ScanIssue::HardLink { rel: rel_s.clone(), links });
            }
            self.check_extra_metadata(&path, &rel_s)?;

            match kind {
                InventoryKind::File => {
                    self.files += 1;
                    self.bytes = self.bytes.saturating_add(info.len);
                    if info.readonly {
                        self.warnings.push(ScanIssue::ReadOnly { rel: rel_s });
                    }
                }
                InventoryKind::Dir => {
                    self.dirs += 1;
                    pending.push(rel.clone());
                }
            }
            self.entries.push(InventoryEntry {
                rel: RelPath(rel),
                kind,
                size: info.len,
                modified: info.modified,
                readonly: info.readonly,
                file_id: info.file_id,
            });
        }
        Ok(Ok(()))
    }
}

/// Scan the tree under `root` (a real directory, not a link) without following links.
/// Checks every name with [`crate::names::check_portable_name`], detects case and
/// normalisation collisions per directory, hard links, alternate data streams (Windows
/// `FindFirstStreamW`), extended attributes (Unix `listxattr`), reparse points, cloud
/// placeholders and special files.
///
/// Notes on the details:
///
/// * Names reserved by Lockwell (`lockwell_core::layout::is_reserved_name`) block at
///   every depth.
/// * Any entry with more than `max_depth` components blocks as `TooDeep`.
/// * Streams and extended attributes of the root directory itself are checked too and
///   reported with the path `.`.
/// * A read-only file gives a `ReadOnly` warning: the vault doesn't keep the attribute.
///   Folders don't (on Windows the attribute on a folder only marks a customised folder).
/// * Network failures end the scan with `NETWORK_UNAVAILABLE`. Other unreadable entries
///   block: `PermissionDenied` when this account isn't allowed to read them,
///   `ChangedDuringScan` when they disappeared or changed type, `Unreadable` otherwise.
/// * Inventory entries cover every regular file and directory found, also ones that carry
///   a blocking issue. Links, reparse points and special files are never inventory entries.
pub fn scan_tree(root: &Path, policy: &ScanPolicy, cancel: &CancelToken) -> LwResult<ScanReport> {
    cancel.check()?;
    fsx::ensure_real_dir(root)?;
    let io_root =
        fsx::verbatim_path(root).map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "resolving the root", &e))?;

    let mut scanner = Scanner {
        policy,
        cancel,
        entries: Vec::new(),
        warnings: Vec::new(),
        blocking: Vec::new(),
        seen: 0,
        files: 0,
        dirs: 0,
        bytes: 0,
    };
    scanner.check_extra_metadata(&io_root, ".")?;

    let mut pending: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(dir_rel) = pending.pop() {
        if let Err(Stop::TooMany) = scanner.scan_dir(&io_root, &dir_rel, &mut pending)? {
            break;
        }
    }

    let mut entries = scanner.entries;
    entries.sort_by_cached_key(|e| e.rel.nfc_key());
    Ok(ScanReport {
        inventory: Inventory {
            root: root.to_path_buf(),
            entries,
            files: scanner.files,
            dirs: scanner.dirs,
            bytes: scanner.bytes,
            warnings: scanner.warnings,
        },
        blocking: scanner.blocking,
    })
}

/// Scan the one regular file at `path` with the same rules [`scan_tree`] applies to every
/// file in a tree, without following links. Used to protect a single file.
///
/// The inventory's `root` is the file's parent folder and its only entry is the file, with
/// the file's own name as its relative path. So [`crate::hash::hash_inventory_files`],
/// [`diff_inventories`] and [`crate::remove::remove_file_verified`] work on it unchanged.
///
/// * The parent must be a real directory (`PATH_UNSAFE` for a link, `PAYLOAD_MISSING` when
///   it's missing). A name that isn't valid Unicode, or a path without a parent or a name,
///   gives `INVALID_SELECTION`, and so does a missing file or a folder.
/// * Blocking issues, as for a file in a tree: a symbolic link, junction or other reparse
///   point, a cloud placeholder (found from the folder listing first, so a placeholder is
///   never opened), a special file, more than 1 hard link, and an alternate data stream or
///   extended attribute other than the accepted ones. A `Zone.Identifier` stream and a
///   read-only file are warnings.
/// * The file's own name isn't checked, just as [`scan_tree`] doesn't check its root's
///   name: Lockwell scans its own retired and staged copies under reserved names. Callers
///   that scan a user's selection check its name themselves.
/// * Network failures give `NETWORK_UNAVAILABLE`.
pub fn scan_file(path: &Path, policy: &ScanPolicy, cancel: &CancelToken) -> LwResult<ScanReport> {
    cancel.check()?;
    let invalid = |message: &str| LwError::new(ErrorCode::InvalidSelection, message.to_string());
    let name = path.file_name().ok_or_else(|| invalid("select a file by its full path"))?;
    let parent =
        path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| invalid("select a file by its full path"))?;
    let name = name.to_str().ok_or_else(|| invalid("the file name isn't valid Unicode"))?.to_string();
    fsx::ensure_real_dir(parent)?;
    let io_parent =
        fsx::verbatim_path(parent).map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "resolving the folder", &e))?;
    let io_path = io_parent.join(&name);

    let mut scanner = Scanner {
        policy,
        cancel,
        entries: Vec::new(),
        warnings: Vec::new(),
        blocking: Vec::new(),
        seen: 1,
        files: 0,
        dirs: 0,
        bytes: 0,
    };
    let rel = vec![name.clone()];
    // The folder listing says whether the file is a placeholder without opening it: opening
    // a placeholder can start a download.
    let offline = match fs::read_dir(&io_parent) {
        Ok(listing) => {
            let mut hint = false;
            for item in listing {
                match item {
                    Ok(entry) if entry.file_name() == name.as_str() => {
                        hint = sys::dir_entry_offline_hint(&entry);
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if is_network_error(&e) => return Err(network_error("reading the folder", &e)),
                    Err(_) => {}
                }
            }
            hint
        }
        Err(e) if is_network_error(&e) => return Err(network_error("reading the folder", &e)),
        Err(e) => return Err(fsx::map_io_error(ErrorCode::PermissionDenied, "reading the folder", &e)),
    };
    let finish = |scanner: Scanner<'_>| ScanReport {
        inventory: Inventory {
            root: parent.to_path_buf(),
            entries: scanner.entries,
            files: scanner.files,
            dirs: scanner.dirs,
            bytes: scanner.bytes,
            warnings: scanner.warnings,
        },
        blocking: scanner.blocking,
    };
    if offline {
        scanner.blocking.push(ScanIssue::CloudPlaceholder { rel: name });
        return Ok(finish(scanner));
    }
    let info = match fsx::lstat(&io_path) {
        Ok(info) => info,
        Err(e) if is_network_error(&e) => return Err(network_error("inspecting the file", &e)),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            return Err(invalid("the selected file doesn't exist"));
        }
        Err(e) => {
            scanner.blocking.push(read_issue(name, &e, ""));
            return Ok(finish(scanner));
        }
    };
    match info.entry_type {
        EntryType::File => {}
        EntryType::Dir => return Err(invalid("the selection is a folder, not a file")),
        EntryType::Symlink => {
            scanner.blocking.push(ScanIssue::Symlink { rel: name });
            return Ok(finish(scanner));
        }
        EntryType::ReparsePoint => {
            scanner.blocking.push(if info.cloud_placeholder {
                ScanIssue::CloudPlaceholder { rel: name }
            } else {
                ScanIssue::ReparsePoint { rel: name }
            });
            return Ok(finish(scanner));
        }
        EntryType::Other => {
            scanner.blocking.push(ScanIssue::SpecialFile { rel: name });
            return Ok(finish(scanner));
        }
    }
    if info.cloud_placeholder {
        scanner.blocking.push(ScanIssue::CloudPlaceholder { rel: name });
        return Ok(finish(scanner));
    }
    if let Some(links) = info.nlink
        && links > 1
    {
        scanner.blocking.push(ScanIssue::HardLink { rel: name.clone(), links });
    }
    scanner.check_extra_metadata(&io_path, &name)?;
    if info.readonly {
        scanner.warnings.push(ScanIssue::ReadOnly { rel: name.clone() });
    }
    scanner.files = 1;
    scanner.bytes = info.len;
    scanner.entries.push(InventoryEntry {
        rel: RelPath(rel),
        kind: InventoryKind::File,
        size: info.len,
        modified: info.modified,
        readonly: info.readonly,
        file_id: info.file_id,
    });
    Ok(finish(scanner))
}

/// One difference between two inventories of the same tree. `Replaced`: same name, kind,
/// size and time, but a different file or folder (another file ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryChange {
    Added { key: String },
    Removed { key: String },
    KindChanged { key: String },
    SizeChanged { key: String, before: u64, after: u64 },
    ModifiedChanged { key: String },
    Replaced { key: String },
}

impl fmt::Display for InventoryChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InventoryChange::Added { key } => write!(f, "'{key}' was added"),
            InventoryChange::Removed { key } => write!(f, "'{key}' was removed"),
            InventoryChange::KindChanged { key } => write!(f, "'{key}' changed between file and folder"),
            InventoryChange::SizeChanged { key, before, after } => {
                write!(f, "'{key}' changed size from {before} to {after} bytes")
            }
            InventoryChange::ModifiedChanged { key } => write!(f, "'{key}' has a new modification time"),
            InventoryChange::Replaced { key } => write!(f, "'{key}' was replaced by a different item"),
        }
    }
}

/// Compare two inventories by NFC key, kind, size, file modification time and file ID.
/// Directory modification times are ignored.
///
/// The file ID (volume plus file index, or device plus inode) is compared when both
/// entries have one, for files and directories. A file swapped for a different file with
/// the same size and time (for example a copy that kept the original time) is
/// `Replaced`, so content that was never verified can't pass as the verified file. Both
/// scans must be of the same tree on the same volume: a rename keeps file IDs, a copy
/// gets new ones.
///
/// Changes come out sorted by key.
pub fn diff_inventories(before: &Inventory, after: &Inventory) -> Vec<InventoryChange> {
    let a = before.by_key();
    let b = after.by_key();
    let mut changes = Vec::new();
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        match (a.get(key), b.get(key)) {
            (Some(_), None) => changes.push(InventoryChange::Removed { key: key.clone() }),
            (None, Some(_)) => changes.push(InventoryChange::Added { key: key.clone() }),
            (Some(x), Some(y)) => {
                if x.kind != y.kind {
                    changes.push(InventoryChange::KindChanged { key: key.clone() });
                } else if x.kind == InventoryKind::File && x.size != y.size {
                    changes.push(InventoryChange::SizeChanged { key: key.clone(), before: x.size, after: y.size });
                } else if x.kind == InventoryKind::File && x.modified != y.modified {
                    changes.push(InventoryChange::ModifiedChanged { key: key.clone() });
                } else if let (Some(a_id), Some(b_id)) = (x.file_id, y.file_id)
                    && a_id != b_id
                {
                    changes.push(InventoryChange::Replaced { key: key.clone() });
                }
            }
            (None, None) => {}
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    /// macOS lists the named streams of a file on an SMB share as extended attributes with
    /// the stream's own name. The `Zone.Identifier` stream is a warning on Windows, so it's
    /// the same warning there. Tools that map NTFS streams into the Linux `user.` namespace
    /// (ntfs-3g) show it as `user.Zone.Identifier`.
    #[test]
    fn zone_identifier_as_an_extended_attribute_is_a_warning() {
        let policy = ScanPolicy::default();
        assert!(xattr_is_accepted(&policy, "Zone.Identifier"));
        assert!(xattr_is_accepted(&policy, "user.Zone.Identifier"));
        // Only that exact name. Other streams and spellings still block.
        for name in ["zone.identifier", "Zone.Identifier:$DATA", "Zone.Identifier.x", "user.zone.identifier", "secret"]
        {
            assert!(!xattr_is_accepted(&policy, name), "{name}");
        }
        // The policy switch covers both forms, like the Windows stream.
        let strict = ScanPolicy { accept_zone_identifier: false, ..ScanPolicy::default() };
        assert!(!xattr_is_accepted(&strict, "Zone.Identifier"));
        assert!(!xattr_is_accepted(&strict, "user.Zone.Identifier"));
        // The other accepted names are unchanged, and a resource fork always blocks.
        assert!(xattr_is_accepted(&strict, "com.apple.quarantine"));
        let lax = ScanPolicy { accepted_xattrs: vec![RESOURCE_FORK_XATTR.into()], ..ScanPolicy::default() };
        assert!(!xattr_is_accepted(&lax, RESOURCE_FORK_XATTR));
    }
}
