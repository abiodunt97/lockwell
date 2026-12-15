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
use crate::sys::{self, ExtraData, Persistent, ScanFacts};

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
    /// `None` where the file system doesn't keep file IDs (Linux FAT, exFAT, and CIFS with
    /// `noserverino`, which number an item anew each time the kernel loads it).
    pub file_id: Option<(u64, u128)>,
    /// The change time ([`crate::EntryInfo::changed`]). Not compared between scans (a
    /// metadata change sets it too), only right before the file is deleted. `None` where
    /// the file system doesn't keep it (Linux FAT and exFAT).
    pub changed: Option<SystemTime>,
    /// The creation time ([`crate::EntryInfo::created`]), compared like `changed`.
    pub created: Option<SystemTime>,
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

/// Something in a tree that needs attention. Paths are relative to the scan root, which is
/// `.` itself.
///
/// `PermissionDenied`: this account isn't allowed to read the entry or list the folder.
/// `ChangedDuringScan`: the entry disappeared or changed type while the folder was being
/// scanned. `Unreadable`: any other read failure. `ReadOnly`: a read-only file (the Windows
/// attribute, or no write permission on macOS and Linux). The vault doesn't keep that, so
/// it's only ever a warning. `MountPoint`: a separate file system (a disk image, a network
/// share, sshfs, a bind mount) mounted at the entry. Cleanup would delete its files, so it
/// always blocks. `CantDelete`: something stops this account from deleting the entry, so
/// cleanup after protecting would stop half-way. `MountUnknown`: on Linux, the entry's
/// mount ID can't be read, so a bind mount there can't be ruled out. `SameItem`: 2 paths
/// reach the same file or folder (its file ID), which on a file server is how a link made
/// on the server looks to a client. `first` is `.` for the scanned folder itself and `..`,
/// `../..` and so on for the folders above it. `NetworkShare`: a warning that the folder
/// is on a network share, where Lockwell can't see links made on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanIssue {
    ReadOnly {
        rel: String,
    },
    /// Windows: a file or folder with the hidden or system attribute. The vault doesn't keep
    /// either, so it's only ever a warning.
    HiddenOrSystem {
        rel: String,
    },
    /// Windows: permissions set on a file or folder itself, or on the selected folder (`.`).
    /// The vault keeps none. Inherited ones aren't reported: a restored item inherits them
    /// again from the folder it's in. Only ever a warning.
    OwnPermissions {
        rel: String,
    },
    Symlink {
        rel: String,
    },
    ReparsePoint {
        rel: String,
    },
    CloudPlaceholder {
        rel: String,
    },
    SpecialFile {
        rel: String,
    },
    HardLink {
        rel: String,
        links: u64,
    },
    AlternateDataStream {
        rel: String,
        stream: String,
    },
    ExtendedAttribute {
        rel: String,
        name: String,
    },
    NonUtf8Name {
        rel_lossy: String,
    },
    NonPortableName {
        rel: String,
        reason: String,
    },
    CaseOrNormalizationCollision {
        first: String,
        second: String,
    },
    ReservedName {
        rel: String,
    },
    TooDeep {
        rel: String,
    },
    TooManyEntries {
        limit: u64,
    },
    Unreadable {
        rel: String,
        reason: String,
    },
    PermissionDenied {
        rel: String,
    },
    ChangedDuringScan {
        rel: String,
    },
    MountPoint {
        rel: String,
    },
    CantDelete {
        rel: String,
        why: DeleteBlocker,
    },
    MountUnknown {
        rel: String,
    },
    SameItem {
        first: String,
        second: String,
    },
    NetworkShare,
}

/// What stops this account from deleting an entry, or the entries in a folder. Cleanup
/// after protecting would stop half-way on it, with the protected copy already committed,
/// so the scan refuses it before anything changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteBlocker {
    /// macOS `uchg`: the Locked box in Finder's Get Info window. The owner can clear it.
    Locked,
    /// macOS `uappnd`: append-only. The owner can clear it.
    UserAppendOnly,
    /// macOS `schg`, `sappnd`, `sunlnk` or `restricted`. Only an administrator can clear
    /// the first 3, and nobody can clear `restricted` (System Integrity Protection).
    SystemFlag,
    /// Linux `chattr +i`. Only an administrator can clear it.
    Immutable,
    /// Linux `chattr +a`. Only an administrator can clear it.
    AppendOnly,
    /// A folder that another account owns and this account can't change (no write or search
    /// permission), for example one that `sudo` or Docker left owned by root.
    FolderNotWritable,
    /// An entry that another account owns, in a folder with the sticky bit that this account
    /// doesn't own either. There only the entry's owner may delete it.
    OwnedByAnotherUser,
    /// Windows: the entry's permissions (a deny entry, or no Delete permission on it and no
    /// "Delete subfolders and files" on its folder) don't let this account open it for
    /// deletion, the way cleanup does.
    DeleteDenied,
    /// macOS: an access control list entry denies deleting the entry: `delete` on the entry,
    /// or `delete_child` on its folder. macOS puts "everyone deny delete" on Desktop,
    /// Documents and the other folders in the home folder.
    AclDeniesDelete,
}

/// How a message names the entry at `rel`.
fn subject(rel: &str) -> String {
    if rel == "." {
        "the folder itself".to_string()
    } else {
        format!("'{rel}'")
    }
}

impl fmt::Display for ScanIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanIssue::MountPoint { rel } if rel == "." => write!(
                f,
                "the folder is the root of a separate drive, disk image or share (protect a folder inside it instead)"
            ),
            ScanIssue::MountPoint { rel } => write!(
                f,
                "'{rel}' is a separate file system inside the folder, such as a mounted drive, disk image or share \
                 (unmount it or move it out first)"
            ),
            ScanIssue::MountUnknown { rel } if rel == "." => write!(
                f,
                "this system doesn't report mount IDs, so Lockwell can't tell whether the folder or anything in it \
                 is a separate file system (on Linux, /proc must be mounted)"
            ),
            ScanIssue::MountUnknown { rel } => write!(
                f,
                "this system doesn't report the mount ID of '{rel}', so Lockwell can't tell whether it's a separate \
                 file system (on Linux, /proc must be mounted)"
            ),
            ScanIssue::SameItem { first, second } if first == "." => write!(
                f,
                "'{second}' is the folder itself, reached again (a link made on a file server looks like an ordinary \
                 folder there)"
            ),
            ScanIssue::SameItem { first, second } if first.starts_with("..") => write!(
                f,
                "'{second}' is a folder that holds the selected folder (a link made on a file server looks like an \
                 ordinary folder there)"
            ),
            ScanIssue::SameItem { first, second } => write!(
                f,
                "'{first}' and '{second}' are the same item, reached by 2 paths (a link made on a file server looks \
                 like an ordinary file or folder there)"
            ),
            ScanIssue::NetworkShare => write!(
                f,
                "The item is on a network share. Lockwell can't see links made on the server there, so if the share \
                 follows them (Samba's default), removing the original also deletes what they point to. Turn that off \
                 on the share (follow symlinks = no) or keep the original"
            ),
            ScanIssue::CantDelete { rel, why } => {
                let it = subject(rel);
                match why {
                    DeleteBlocker::Locked => write!(
                        f,
                        "{it} is locked in Finder, so Lockwell can't remove it after protecting (untick Locked in its \
                         Get Info window, or run chflags nouchg on it)"
                    ),
                    DeleteBlocker::UserAppendOnly => write!(
                        f,
                        "{it} is append-only, so Lockwell can't remove it after protecting (run chflags nouappnd on it)"
                    ),
                    DeleteBlocker::SystemFlag => write!(
                        f,
                        "{it} has a system flag that stops Lockwell from removing it after protecting (an administrator \
                         can clear it with chflags)"
                    ),
                    DeleteBlocker::Immutable => write!(
                        f,
                        "{it} is immutable, so Lockwell can't remove it after protecting (an administrator can clear \
                         it with chattr -i)"
                    ),
                    DeleteBlocker::AppendOnly => write!(
                        f,
                        "{it} is append-only, so Lockwell can't remove it after protecting (an administrator can \
                         clear it with chattr -a)"
                    ),
                    DeleteBlocker::FolderNotWritable => write!(
                        f,
                        "{it} belongs to another user and this account can't change it, so Lockwell can't remove what's \
                         in it after protecting (take ownership of it, or get write permission for it)"
                    ),
                    DeleteBlocker::OwnedByAnotherUser => write!(
                        f,
                        "{it} belongs to another user, and its folder only lets owners delete their own items, so \
                         Lockwell can't remove it after protecting (take ownership of it)"
                    ),
                    DeleteBlocker::DeleteDenied => write!(
                        f,
                        "{it} has permissions that don't let this account delete it, so Lockwell can't remove it \
                         after protecting (allow this account Delete in its Security settings, or Delete subfolders \
                         and files on its folder)"
                    ),
                    DeleteBlocker::AclDeniesDelete if rel == "." => write!(
                        f,
                        "the folder itself can't be deleted because of an access control list entry (macOS puts one \
                         on Desktop, Documents and the other folders in the home folder), so it can't be protected \
                         itself (protect a folder inside it instead)"
                    ),
                    DeleteBlocker::AclDeniesDelete => write!(
                        f,
                        "{it} can't be deleted because of an access control list entry on it or on its folder, so \
                         Lockwell can't remove it after protecting (remove the entry with chmod -a, or every entry \
                         with chmod -N)"
                    ),
                }
            }
            ScanIssue::ReadOnly { rel } => write!(
                f,
                "'{rel}' is read-only, but the protected copy doesn't keep that, so it comes back writable after restore"
            ),
            ScanIssue::HiddenOrSystem { rel } => write!(
                f,
                "'{rel}' is a hidden or system item, but the protected copy doesn't keep that, so it's visible after restore"
            ),
            ScanIssue::OwnPermissions { rel } => write!(
                f,
                "'{rel}' has permissions of its own, but the protected copy doesn't keep them, so after restore it \
                 has those of the folder it's in"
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
    /// Extended attribute names (macOS, Linux) accepted as warnings. Everything else blocks,
    /// unless it's in `ignored_xattrs` or starts with one of `accepted_xattr_prefixes`.
    pub accepted_xattrs: Vec<String>,
    /// Prefixes of extended attribute names accepted as warnings.
    pub accepted_xattr_prefixes: Vec<String>,
    /// Extended attribute names the OS itself puts on almost every file, holding no user
    /// data. They're dropped without a warning, or every file on a Mac (and every file on an
    /// SELinux system) would show one.
    pub ignored_xattrs: Vec<String>,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_entries: 5_000_000,
            accept_zone_identifier: true,
            // macOS metadata a vault can't keep (it has no place for extended attributes).
            // Each is a description of the file, never its content, so it's a warning.
            accepted_xattrs: vec![
                // The "downloaded from the internet" mark.
                "com.apple.quarantine".into(),
                // Finder's flags: the colour label of older macOS, the hidden extension.
                "com.apple.FinderInfo".into(),
                // The character set an app saved a text file in.
                "com.apple.TextEncoding".into(),
                // Linux POSIX ACLs. They only grant other accounts access, and a vault keeps no
                // permissions at all (limitations section 10), so dropping one never gives
                // anyone more access.
                POSIX_ACL_XATTRS[0].into(),
                POSIX_ACL_XATTRS[1].into(),
            ],
            // Spotlight metadata: Finder tags, the address a file was downloaded from, Finder
            // comments, screenshot details and the like. The Linux desktop counterparts in the
            // freedesktop.org `user.xdg.` namespace: the address Chrome downloaded a file from,
            // KDE's tags and comments, the language and the like.
            accepted_xattr_prefixes: vec![SPOTLIGHT_XATTR_PREFIX.into(), XDG_XATTR_PREFIX.into()],
            ignored_xattrs: vec![
                // Which app made the file. macOS adds it to files that apps write.
                "com.apple.provenance".into(),
                // When Finder last opened the file.
                "com.apple.lastuseddate#PS".into(),
                // Which sandboxed apps may open the file. macOS rebuilds it.
                "com.apple.macl".into(),
                // The SELinux label. A restored file gets its new folder's label.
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
    /// is an entry this account can't read or can't delete, `SOURCE_CHANGED` when every issue
    /// is an entry that changed during the scan, `UNSUPPORTED_FS` when every issue is a mount
    /// ID this system can't report, and `PATH_UNSAFE` for anything else.
    pub fn into_inventory(self) -> LwResult<Inventory> {
        if self.blocking.is_empty() {
            return Ok(self.inventory);
        }
        let code = if self
            .blocking
            .iter()
            .all(|i| matches!(i, ScanIssue::PermissionDenied { .. } | ScanIssue::CantDelete { .. }))
        {
            ErrorCode::PermissionDenied
        } else if self.blocking.iter().all(|i| matches!(i, ScanIssue::ChangedDuringScan { .. })) {
            ErrorCode::SourceChanged
        } else if self.blocking.iter().all(|i| matches!(i, ScanIssue::MountUnknown { .. })) {
            ErrorCode::UnsupportedFs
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
const SPOTLIGHT_XATTR_PREFIX: &str = "com.apple.metadata:";
const FINDER_TAGS_XATTR: &str = "com.apple.metadata:_kMDItemUserTags";
const DOWNLOAD_SOURCE_XATTR: &str = "com.apple.metadata:kMDItemWhereFroms";
const FINDER_COMMENT_XATTR: &str = "com.apple.metadata:kMDItemFinderComment";
/// freedesktop.org's descriptive attributes (Common Extended Attributes).
const XDG_XATTR_PREFIX: &str = "user.xdg.";
const XDG_DOWNLOAD_SOURCE_XATTRS: [&str; 2] = ["user.xdg.origin.url", "user.xdg.referrer.url"];
const XDG_TAGS_XATTR: &str = "user.xdg.tags";
const XDG_COMMENT_XATTR: &str = "user.xdg.comment";
const POSIX_ACL_XATTRS: [&str; 2] = ["system.posix_acl_access", "system.posix_acl_default"];
const ZONE_IDENTIFIER_STREAM: &str = "Zone.Identifier";
/// How a `Zone.Identifier` stream shows up as an extended attribute. macOS lists the named
/// streams of a file on an SMB share under their own name. Linux tools that map NTFS
/// streams into extended attributes (ntfs-3g, the default for its `streams_interface`) use
/// the `user.` namespace. The Linux CIFS client lists only SMB extended attributes, never
/// streams, so on a CIFS mount a `Zone.Identifier` stream isn't visible at all.
const ZONE_IDENTIFIER_XATTRS: [&str; 2] = ["Zone.Identifier", "user.Zone.Identifier"];

/// What the scan does with an extended attribute it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XattrAction {
    /// OS bookkeeping with no user data: dropped without a word.
    Ignore,
    /// An accepted metadata loss: dropped with a warning.
    Warn,
    /// Anything else: the item can't be protected.
    Block,
}

/// How `policy` treats an extended attribute named `name`. With `accept_zone_identifier`,
/// the exact names in [`ZONE_IDENTIFIER_XATTRS`] are the same warning as the Windows stream.
/// A resource fork always blocks, whatever the lists say.
fn xattr_action(policy: &ScanPolicy, name: &str) -> XattrAction {
    if name == RESOURCE_FORK_XATTR {
        XattrAction::Block
    } else if policy.ignored_xattrs.iter().any(|a| a == name) {
        XattrAction::Ignore
    } else if (policy.accept_zone_identifier && ZONE_IDENTIFIER_XATTRS.contains(&name))
        || policy.accepted_xattrs.iter().any(|a| a == name)
        || policy.accepted_xattr_prefixes.iter().any(|p| name.len() > p.len() && name.starts_with(p.as_str()))
    {
        XattrAction::Warn
    } else {
        XattrAction::Block
    }
}

/// Metadata that a protected copy doesn't keep, grouped for [`describe_warnings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DroppedMetadata {
    DownloadMark,
    DownloadSource,
    FinderTags,
    FinderComments,
    FinderInfo,
    TextEncoding,
    Spotlight,
    DesktopTags,
    DesktopComments,
    DesktopDetails,
    AccessLists,
    HiddenOrSystem,
    OwnPermissions,
}

impl DroppedMetadata {
    fn of(issue: &ScanIssue) -> Option<(Self, &str)> {
        let (rel, kind) = match issue {
            ScanIssue::AlternateDataStream { rel, stream } if stream.eq_ignore_ascii_case(ZONE_IDENTIFIER_STREAM) => {
                (rel, Self::DownloadMark)
            }
            ScanIssue::ExtendedAttribute { rel, name } => {
                let kind = match name.as_str() {
                    "com.apple.quarantine" => Self::DownloadMark,
                    n if ZONE_IDENTIFIER_XATTRS.contains(&n) => Self::DownloadMark,
                    DOWNLOAD_SOURCE_XATTR => Self::DownloadSource,
                    FINDER_TAGS_XATTR => Self::FinderTags,
                    FINDER_COMMENT_XATTR => Self::FinderComments,
                    "com.apple.FinderInfo" => Self::FinderInfo,
                    "com.apple.TextEncoding" => Self::TextEncoding,
                    n if n.starts_with(SPOTLIGHT_XATTR_PREFIX) => Self::Spotlight,
                    n if XDG_DOWNLOAD_SOURCE_XATTRS.contains(&n) => Self::DownloadSource,
                    XDG_TAGS_XATTR => Self::DesktopTags,
                    XDG_COMMENT_XATTR => Self::DesktopComments,
                    n if n.starts_with(XDG_XATTR_PREFIX) => Self::DesktopDetails,
                    n if POSIX_ACL_XATTRS.contains(&n) => Self::AccessLists,
                    _ => return None,
                };
                (rel, kind)
            }
            ScanIssue::HiddenOrSystem { rel } => (rel, Self::HiddenOrSystem),
            ScanIssue::OwnPermissions { rel } => (rel, Self::OwnPermissions),
            _ => return None,
        };
        Some((kind, rel.as_str()))
    }

    fn label(self) -> &'static str {
        match self {
            Self::DownloadMark => "The \"downloaded from the internet\" mark",
            Self::DownloadSource => "The address a file was downloaded from",
            Self::FinderTags => "Finder tags",
            Self::FinderComments => "Finder comments",
            Self::FinderInfo => "Finder settings (a colour label, a hidden extension)",
            Self::TextEncoding => "The text encoding an app noted",
            Self::Spotlight => "Other Spotlight details (such as screenshot details)",
            Self::DesktopTags => "Tags set in the file manager",
            Self::DesktopComments => "Comments set in the file manager",
            Self::DesktopDetails => "Other details the desktop noted (such as the language)",
            Self::AccessLists => "Access control lists (ACLs) that give other accounts access",
            Self::HiddenOrSystem => "The hidden or system attribute",
            Self::OwnPermissions => "Permissions set specially, not taken from the folder above,",
        }
    }
}

/// The text of `warnings` for people. Metadata the protected copy doesn't keep is grouped
/// into 1 line per kind, naming the first few items, so a folder of downloads gives 1 line,
/// not 1 per file: "Finder tags on 3 items won't be kept: 'a.pdf', 'b.pdf' and 'c.pdf'". An item
/// counts once per kind. Every other warning keeps its own line, first, in scan order.
pub fn describe_warnings(warnings: &[ScanIssue]) -> Vec<String> {
    const NAMED: usize = 3;
    let mut lines = Vec::new();
    let mut groups: std::collections::BTreeMap<DroppedMetadata, Vec<&str>> = std::collections::BTreeMap::new();
    for issue in warnings {
        match DroppedMetadata::of(issue) {
            Some((kind, rel)) => {
                let items = groups.entry(kind).or_default();
                if !items.contains(&rel) {
                    items.push(rel);
                }
            }
            None => lines.push(issue.to_string()),
        }
    }
    for (kind, items) in groups {
        let count = items.len();
        let name = |rel: &&str| match *rel {
            "." => "the folder itself".to_string(),
            rel => format!("'{rel}'"),
        };
        let quoted: Vec<String> = items.iter().take(NAMED).map(name).collect();
        let named = match (quoted.len(), count - quoted.len()) {
            (1, 0) => quoted[0].clone(),
            (n, 0) => format!("{} and {}", quoted[..n - 1].join(", "), quoted[n - 1]),
            (_, more) => format!("{} and {more} more", quoted.join(", ")),
        };
        let noun = if count == 1 { "item" } else { "items" };
        lines.push(format!("{} on {count} {noun} won't be kept: {named}", kind.label()));
    }
    lines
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

/// What tells 2 items with the same file ID apart where the file ID may be made up (a Mac
/// on a share whose server sends none): kind, size and times. A link made on the server
/// shows all of its target's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ItemFacts {
    kind: Option<InventoryKind>,
    size: u64,
    modified: Option<SystemTime>,
    changed: Option<SystemTime>,
    created: Option<SystemTime>,
}

impl ItemFacts {
    pub(crate) fn of(info: &crate::EntryInfo) -> ItemFacts {
        let kind = match info.entry_type {
            EntryType::File => Some(InventoryKind::File),
            EntryType::Dir => Some(InventoryKind::Dir),
            _ => None,
        };
        ItemFacts { kind, size: info.len, modified: info.modified, changed: info.changed, created: info.created }
    }

    fn of_entry(entry: &InventoryEntry) -> ItemFacts {
        ItemFacts {
            kind: Some(entry.kind),
            size: entry.size,
            modified: entry.modified,
            changed: entry.changed,
            created: entry.created,
        }
    }

    /// The kind, size and every time both sides know agree.
    pub(crate) fn agree(&self, other: &ItemFacts) -> bool {
        let time = |a: Option<SystemTime>, b: Option<SystemTime>| a.zip(b).is_none_or(|(a, b)| a == b);
        self.kind == other.kind
            && self.size == other.size
            && time(self.modified, other.modified)
            && time(self.changed, other.changed)
            && time(self.created, other.created)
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

/// A folder waiting to be listed, with what the scan learned about it when it found it.
struct Pending {
    rel: Vec<String>,
    facts: ScanFacts,
    /// This account may delete the entries in the folder: it owns the folder (cleanup adds
    /// the owner's write permission), or it has write and search permission.
    can_change: bool,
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
    /// The file ID of every item seen so far, the scanned folder and the folders above it
    /// included, with where it was seen first ([`Scanner::note_id`]). An index into
    /// `entries` rather than a path, so a large tree doesn't hold every path twice.
    ids: HashMap<(u64, u128), FirstSeen>,
    /// What the scanned file system keeps of an item's identity. File IDs and change times it
    /// doesn't keep are left out of the inventory, so nothing compares them later.
    persistent: Persistent,
    /// The scanned item is on a network share ([`Scanner::same_item`]).
    network: bool,
}

/// Where the scan first saw a file ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstSeen {
    /// The inventory entry at this index of [`Scanner::entries`].
    Entry(usize),
    /// The scanned folder itself (0), or the folder this many levels above it.
    Above(usize),
}

/// Why a scan stopped early without an error.
enum Stop {
    TooMany,
}

impl<'a> Scanner<'a> {
    fn new(policy: &'a ScanPolicy, cancel: &'a CancelToken) -> Self {
        Scanner {
            policy,
            cancel,
            entries: Vec::new(),
            warnings: Vec::new(),
            blocking: Vec::new(),
            seen: 0,
            files: 0,
            dirs: 0,
            bytes: 0,
            ids: HashMap::new(),
            persistent: Persistent::ALL,
            network: false,
        }
    }

    /// Remember the file ID of the item `info`, found at `here`. Returns where the scan saw
    /// the same file ID first, when it did.
    ///
    /// Nothing on a local disk gives 2 paths to 1 folder (a bind mount is refused as a mount,
    /// a link as a link), but a file server that follows its own links shows each link as an
    /// ordinary file or folder with the file ID of its target. Cleanup would delete through
    /// it, so the second path blocks ([`Scanner::same_item`]). Files with more than 1 hard
    /// link aren't remembered (`HardLink` reports them), and neither is a file ID of 0, which
    /// some servers and drivers report for every item, nor any file ID on a file system that
    /// doesn't keep them.
    fn note_id(&mut self, info: &crate::EntryInfo, here: FirstSeen) -> Option<FirstSeen> {
        if !self.persistent.file_ids {
            return None;
        }
        let id = info.file_id.filter(|(_, index)| *index != 0)?;
        if info.entry_type == EntryType::File && info.nlink.is_some_and(|links| links > 1) {
            return None;
        }
        match self.ids.entry(id) {
            std::collections::hash_map::Entry::Occupied(first) => Some(*first.get()),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(here);
                None
            }
        }
    }

    /// Remember the scanned folder (`.`) and the folders above it (`..`, `../..` and so on),
    /// so a folder inside that leads back to one of them blocks too. A folder above that
    /// can't be read is skipped.
    fn note_root(&mut self, io_root: &Path, root: &crate::EntryInfo) {
        self.note_id(root, FirstSeen::Above(0));
        for (level, ancestor) in io_root.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()).enumerate() {
            if let Ok(info) = sys::lstat(ancestor) {
                self.note_id(&info, FirstSeen::Above(level + 1));
            }
        }
    }

    /// Whether `second`, which has the file ID of the item first seen at `first`, is that
    /// item reached again.
    ///
    /// Locally it always is. On a network share a Mac makes up file IDs when the server sends
    /// none (Samba's `fruit` module does so by default): the folder's ID plus a hash of the
    /// name, so `A/B` and `B/A`, or `2025/01` and `2024/02`, get the same one. A link made on
    /// the server shows its target's kind, size and times, so there 2 items count as 1 only
    /// when those match too. A folder above the scanned one always counts: a made-up ID adds
    /// up the names on the way, a path below practically never adds up to the same, and
    /// cleanup through a link to it would delete everything in it. A link between 2 items
    /// inside the folder that this misses deletes nothing that isn't in the protected copy.
    fn same_item(&self, first: FirstSeen, second: &crate::EntryInfo) -> bool {
        match first {
            FirstSeen::Above(_) => true,
            FirstSeen::Entry(index) => {
                !self.network
                    || self
                        .entries
                        .get(index)
                        .is_none_or(|first| ItemFacts::of_entry(first).agree(&ItemFacts::of(second)))
            }
        }
    }

    /// The path the scan first saw an item at, for a message.
    fn first_rel(&self, first: FirstSeen) -> String {
        match first {
            FirstSeen::Entry(index) => self.entries.get(index).map(|e| e.rel.to_slash_string()).unwrap_or_default(),
            FirstSeen::Above(0) => ".".to_string(),
            FirstSeen::Above(levels) => vec![".."; levels].join("/"),
        }
    }

    /// The inventory entry for `info`, found at `rel`, without what the file system doesn't
    /// keep.
    fn inventory_entry(&self, rel: Vec<String>, kind: InventoryKind, info: &crate::EntryInfo) -> InventoryEntry {
        InventoryEntry {
            rel: RelPath(rel),
            kind,
            size: info.len,
            modified: info.modified,
            readonly: info.readonly,
            file_id: info.file_id.filter(|_| self.persistent.file_ids),
            changed: info.changed.filter(|_| self.persistent.change_times),
            created: info.created,
        }
    }

    /// The checks every entry gets for cleanup: a flag that stops its deletion, a permission
    /// entry that denies it (unless its folder already can't be changed, which is reported
    /// for the folder), and, in a folder with the sticky bit that this account doesn't own,
    /// an owner other than this account. `parent` is `None` for the scan root.
    fn check_deletable(&mut self, rel: &str, facts: &ScanFacts, parent: Option<&Pending>) {
        if let Some(flag) = facts.flag {
            self.blocking.push(ScanIssue::CantDelete { rel: rel.to_string(), why: flag });
        } else if let Some(denied) = facts.denied
            && parent.is_none_or(|parent| parent.can_change)
        {
            self.blocking.push(ScanIssue::CantDelete { rel: rel.to_string(), why: denied });
        }
        // A folder this account can't change is reported once, for the folder.
        if let Some(parent) = parent
            && parent.can_change
            && parent.facts.sticky
            && !parent.facts.owned
            && !facts.owned
        {
            self.blocking.push(ScanIssue::CantDelete { rel: rel.to_string(), why: DeleteBlocker::OwnedByAnotherUser });
        }
    }

    /// A folder about to be listed: whether this account may delete the entries in it.
    /// Reports `FolderNotWritable` when it may not.
    fn folder(&mut self, path: &Path, rel: Vec<String>, facts: ScanFacts) -> LwResult<Pending> {
        let can_change = facts.owned
            || match sys::can_change_dir(path) {
                Ok(yes) => yes,
                Err(e) if is_network_error(&e) => return Err(network_error("checking a folder's permissions", &e)),
                Err(_) => false,
            };
        if !can_change {
            self.blocking.push(ScanIssue::CantDelete { rel: rel_string(&rel), why: DeleteBlocker::FolderNotWritable });
        }
        Ok(Pending { rel, facts, can_change })
    }

    /// The scan root: a separate file system mounted there, its own flags and permissions,
    /// and whether this account may delete what's in it. `None` when the root itself is a
    /// mount or can't be deleted (nothing in it is listed then).
    fn root(&mut self, io_root: &Path) -> LwResult<Option<Pending>> {
        self.note_network_share(io_root);
        let (info, facts) = match sys::lstat_for_scan(io_root, true) {
            Ok(found) => found,
            Err(e) if is_network_error(&e) => return Err(network_error("inspecting the folder", &e)),
            Err(e) => {
                self.blocking.push(read_issue(".".to_string(), &e, ""));
                return Ok(None);
            }
        };
        let boundary = match sys::parent_facts(io_root) {
            Ok(parent) => parent.folder_boundary(&facts),
            Err(e) if is_network_error(&e) => return Err(network_error("inspecting the parent folder", &e)),
            // Without the parent to compare with, the root's own mount flag (Linux) still
            // counts, and so does a missing mount ID.
            Err(_) if facts.mount_root => Some(true),
            Err(_) if sys::MOUNT_IDS_REQUIRED && facts.mount_id.is_none() => None,
            Err(_) => Some(false),
        };
        match boundary {
            Some(false) => {}
            Some(true) => {
                self.blocking.push(ScanIssue::MountPoint { rel: ".".to_string() });
                return Ok(None);
            }
            None => {
                self.blocking.push(ScanIssue::MountUnknown { rel: ".".to_string() });
                return Ok(None);
            }
        }
        // Everything listed is on this file system: a separate one blocks above. When it
        // can't be told, every check runs.
        self.persistent = sys::persistent_facts(io_root).unwrap_or(Persistent::ALL);
        self.note_root(io_root, &info);
        self.check_deletable(".", &facts, None);
        if facts.flag.is_some() || facts.denied.is_some() {
            // The folder itself can't be renamed aside or deleted, so nothing in it matters,
            // and a large folder (Documents) isn't listed for nothing.
            return Ok(None);
        }
        self.folder(io_root, Vec::new(), facts).map(Some)
    }

    /// A `NetworkShare` warning when `path` is on a network file system. Links made on the
    /// file server look like ordinary items to every client, so the scan can't refuse them
    /// the way it refuses local links. Only those that lead back into the scanned tree or
    /// above it show, as [`ScanIssue::SameItem`]. A check that fails gives no warning.
    fn note_network_share(&mut self, path: &Path) {
        if matches!(sys::is_network_path(path), Ok(true)) {
            self.network = true;
            self.warnings.push(ScanIssue::NetworkShare);
        }
    }

    /// What Windows keeps beside an entry and the vault doesn't.
    fn warn_of_lost_attributes(&mut self, rel: &str, facts: &ScanFacts) {
        if facts.hidden_or_system {
            self.warnings.push(ScanIssue::HiddenOrSystem { rel: rel.to_string() });
        }
        if facts.own_permissions {
            self.warnings.push(ScanIssue::OwnPermissions { rel: rel.to_string() });
        }
    }

    /// Check streams or extended attributes of one entry (or the root, `rel` ".").
    fn check_extra_metadata(&mut self, path: &Path, rel: &str, facts: &ScanFacts) -> LwResult<()> {
        let items = match sys::extra_metadata(path, facts.has_eas) {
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
                    let action = xattr_action(self.policy, &name);
                    let issue = ScanIssue::ExtendedAttribute { rel: rel.to_string(), name };
                    match action {
                        XattrAction::Ignore => {}
                        XattrAction::Warn => self.warnings.push(issue),
                        XattrAction::Block => self.blocking.push(issue),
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

    fn scan_dir(&mut self, io_root: &Path, dir: &Pending, pending: &mut Vec<Pending>) -> LwResult<Result<(), Stop>> {
        self.cancel.check()?;
        let dir_rel = dir.rel.as_slice();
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
            let (info, facts) = match sys::lstat_for_scan(&path, false) {
                Ok(found) => found,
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
            // Folders only for the device: overlayfs can give a file the device of the layer
            // it comes from. The Linux mount flag and mount ID find a file bind-mounted here too.
            let boundary = match kind {
                InventoryKind::Dir => dir.facts.folder_boundary(&facts),
                InventoryKind::File => dir.facts.file_boundary(&facts),
            };
            // Nothing on another file system, or reached a second time, is looked at, let
            // alone listed.
            let enter = match boundary {
                Some(true) => {
                    self.blocking.push(ScanIssue::MountPoint { rel: rel_s.clone() });
                    false
                }
                None => {
                    self.blocking.push(ScanIssue::MountUnknown { rel: rel_s.clone() });
                    false
                }
                Some(false) => match self.note_id(&info, FirstSeen::Entry(self.entries.len())) {
                    Some(first) if self.same_item(first, &info) => {
                        self.blocking.push(ScanIssue::SameItem { first: self.first_rel(first), second: rel_s.clone() });
                        false
                    }
                    _ => {
                        self.check_deletable(&rel_s, &facts, Some(dir));
                        self.check_extra_metadata(&path, &rel_s, &facts)?;
                        true
                    }
                },
            };

            self.warn_of_lost_attributes(&rel_s, &facts);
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
                    if enter {
                        pending.push(self.folder(&path, rel.clone(), facts)?);
                    }
                }
            }
            // Its index is the one note_id recorded above.
            let entry = self.inventory_entry(rel, kind, &info);
            self.entries.push(entry);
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
/// * A separate file system blocks as `MountPoint` and is never listed: a folder with
///   another device than the folder it's in (folders only, because overlayfs gives files
///   the device of their layer), and on Linux any entry the kernel reports as a mount root
///   (bind mounts from the same file system included). The root itself counts when its
///   device or mount differs from its parent's (`.`). Cleanup would otherwise delete the
///   files of whatever is mounted there. On Windows the volume serial number is the device.
/// * On Linux the mount ID decides (from `statx`, or `/proc/self/fdinfo` on older kernels).
///   Where neither gives one, `MountUnknown` blocks instead of comparing devices, which
///   can't see a bind mount of the same file system. For the root that's 1 issue, and
///   nothing is listed.
/// * 2 paths that reach the same file or folder (the same file ID) block as `SameItem`,
///   and so does a folder that is the root itself or a folder above it. That's how a link
///   made on a file server that follows its links looks to a client. The second path isn't
///   listed. Files with hard links are left to `HardLink`. On a network share 2 items inside
///   the folder count as 1 only when their kind, size and times match too, because a Mac
///   makes up file IDs from the path where the server sends none.
/// * Where the file system doesn't keep file IDs (Linux FAT, exFAT, CIFS with
///   `noserverino`) they aren't compared and the inventory has none. Linux FAT and exFAT
///   don't keep change times either, so the inventory has none of those there.
/// * A root on a network file system gives a `NetworkShare` warning: links made on the server
///   that lead anywhere else can't be seen at all.
/// * Anything that would stop cleanup from deleting an entry blocks as `CantDelete`, so
///   protecting never commits a copy it can't finish: the macOS `uchg`, `uappnd`, `schg`,
///   `sappnd`, `sunlnk` and `restricted` flags and the Linux immutable and append-only
///   attributes on any entry (the root included), a folder another account owns that this
///   account can't write to and search, and in a folder with the sticky bit owned by
///   another account, an entry owned by another account. Permission entries count too: on
///   Windows a directory or selection root the cleanup's open (with `DELETE` access) is refused for, on macOS
///   an access control list entry that denies `delete` on the entry or `delete_child` on its
///   folder. A root that can't be deleted itself isn't listed.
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

    let mut scanner = Scanner::new(policy, cancel);
    let mut pending: Vec<Pending> = Vec::new();
    if let Some(root_dir) = scanner.root(&io_root)? {
        scanner.warn_of_lost_attributes(".", &root_dir.facts);
        scanner.check_extra_metadata(&io_root, ".", &root_dir.facts)?;
        pending.push(root_dir);
    }
    while let Some(dir) = pending.pop() {
        if let Err(Stop::TooMany) = scanner.scan_dir(&io_root, &dir, &mut pending)? {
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

/// The first folder of `inventory` that a program has open so that Windows wouldn't rename the
/// scanned folder, as its relative path (`.` for the folder itself). Always `None` on macOS and
/// Linux, which rename it anyway. Open files are found by
/// [`crate::hash::hash_unused_inventory_files`].
pub fn first_folder_in_use(inventory: &Inventory, cancel: &CancelToken) -> LwResult<Option<String>> {
    let in_use = |path: &Path, root: bool| {
        sys::folder_in_use(path, root)
            .map_err(|e| fsx::map_io_error(ErrorCode::NetworkUnavailable, "checking whether a folder is open", &e))
    };
    if in_use(&inventory.root, true)? {
        return Ok(Some(".".to_string()));
    }
    for entry in inventory.entries.iter().filter(|entry| entry.kind == InventoryKind::Dir) {
        cancel.check()?;
        if in_use(&entry.rel.to_native(&inventory.root), false)? {
            return Ok(Some(entry.rel.to_slash_string()));
        }
    }
    Ok(None)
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
///   never opened), a special file, more than 1 hard link, a file bind-mounted there (Linux,
///   or `MountUnknown` when its mount ID can't be read),
///   a flag that stops it from being deleted (as in [`scan_tree`]), and an alternate data
///   stream or extended attribute other than the accepted ones. A `Zone.Identifier` stream
///   and a read-only file are warnings.
/// * The file's own name isn't checked, just as [`scan_tree`] doesn't check its root's
///   name: Lockwell scans its own retired and staged copies under reserved names. Callers
///   that scan a user's selection check its name themselves.
/// * A file on a network file system gives a `NetworkShare` warning, as in [`scan_tree`].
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

    let mut scanner = Scanner { seen: 1, ..Scanner::new(policy, cancel) };
    scanner.note_network_share(&io_parent);
    // The file is on its folder's file system, or it blocks as a mount below.
    scanner.persistent = sys::persistent_facts(&io_parent).unwrap_or(Persistent::ALL);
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
    let (info, facts) = match sys::lstat_for_scan(&io_path, true) {
        Ok(found) => found,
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
    // A file bind-mounted here (Linux): its content belongs to another file system.
    let boundary = match sys::mount_facts(&io_parent) {
        Ok((_, parent)) => parent.file_boundary(&facts),
        Err(e) if is_network_error(&e) => return Err(network_error("inspecting the folder", &e)),
        Err(_) if facts.mount_root => Some(true),
        Err(_) if sys::MOUNT_IDS_REQUIRED => None,
        Err(_) => Some(false),
    };
    match boundary {
        Some(false) => {}
        Some(true) => {
            scanner.blocking.push(ScanIssue::MountPoint { rel: name.clone() });
            return Ok(finish(scanner));
        }
        None => {
            scanner.blocking.push(ScanIssue::MountUnknown { rel: name.clone() });
            return Ok(finish(scanner));
        }
    }
    // The folder isn't checked: renaming the file aside before the protected copy is
    // committed needs the same permission as deleting it.
    scanner.check_deletable(&name, &facts, None);
    scanner.check_extra_metadata(&io_path, &name, &facts)?;
    scanner.warn_of_lost_attributes(&name, &facts);
    if info.readonly {
        scanner.warnings.push(ScanIssue::ReadOnly { rel: name.clone() });
    }
    scanner.files = 1;
    scanner.bytes = info.len;
    let entry = scanner.inventory_entry(rel, InventoryKind::File, &info);
    scanner.entries.push(entry);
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
/// gets new ones. Where the file system doesn't keep file IDs the scan records none. Then
/// the creation time stands in for the file ID where both entries have one (Linux FAT and
/// exFAT keep it), and the caller's digests decide the content.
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
                } else if let (None, None, Some(a_created), Some(b_created)) =
                    (x.file_id, y.file_id, x.created, y.created)
                    && a_created != b_created
                {
                    // Without file IDs the creation time tells a different item in the same
                    // place apart: a copy that kept the modification time still gets a new one.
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
        assert_eq!(xattr_action(&policy, "Zone.Identifier"), XattrAction::Warn);
        assert_eq!(xattr_action(&policy, "user.Zone.Identifier"), XattrAction::Warn);
        // Only that exact name. Other streams and spellings still block.
        for name in ["zone.identifier", "Zone.Identifier:$DATA", "Zone.Identifier.x", "user.zone.identifier", "secret"]
        {
            assert_eq!(xattr_action(&policy, name), XattrAction::Block, "{name}");
        }
        // The policy switch covers both forms, like the Windows stream.
        let strict = ScanPolicy { accept_zone_identifier: false, ..ScanPolicy::default() };
        assert_eq!(xattr_action(&strict, "Zone.Identifier"), XattrAction::Block);
        assert_eq!(xattr_action(&strict, "user.Zone.Identifier"), XattrAction::Block);
        // The other accepted names are unchanged, and a resource fork always blocks.
        assert_eq!(xattr_action(&strict, "com.apple.quarantine"), XattrAction::Warn);
        let lax = ScanPolicy {
            accepted_xattrs: vec![RESOURCE_FORK_XATTR.into()],
            ignored_xattrs: vec![RESOURCE_FORK_XATTR.into()],
            ..ScanPolicy::default()
        };
        assert_eq!(xattr_action(&lax, RESOURCE_FORK_XATTR), XattrAction::Block);
    }

    /// macOS puts `com.apple.provenance` on files apps write, and SELinux labels every file.
    /// Neither holds user data, so a warning on each file would only hide the warnings that
    /// matter. The download mark keeps its warning.
    /// Finder tags, the download source and the rest of macOS's descriptive metadata are
    /// accepted with a warning, because a vault can't keep them. A resource fork holds real
    /// data and still blocks, and so does any attribute nobody listed.
    #[test]
    fn macos_metadata_is_a_warning_and_unknown_attributes_still_block() {
        let policy = ScanPolicy::default();
        for name in [
            "com.apple.metadata:_kMDItemUserTags",
            "com.apple.metadata:kMDItemWhereFroms",
            "com.apple.metadata:kMDItemFinderComment",
            "com.apple.metadata:kMDItemIsScreenCapture",
            "com.apple.FinderInfo",
            "com.apple.TextEncoding",
        ] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Warn, "{name}");
        }
        for name in [
            "com.apple.ResourceFork",
            "com.apple.metadata:",
            "com.apple.metadataX",
            "org.example.app.state",
            "user.custom",
        ] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Block, "{name}");
        }
    }

    #[test]
    fn dropped_metadata_is_described_once_per_kind() {
        let attr = |rel: &str, name: &str| ScanIssue::ExtendedAttribute { rel: rel.into(), name: name.into() };
        let warnings = vec![
            ScanIssue::ReadOnly { rel: "notes.txt".into() },
            ScanIssue::HiddenOrSystem { rel: "desktop.ini".into() },
            ScanIssue::OwnPermissions { rel: ".".into() },
            ScanIssue::OwnPermissions { rel: "shared".into() },
            attr("a.pdf", FINDER_TAGS_XATTR),
            attr("a.pdf", DOWNLOAD_SOURCE_XATTR),
            attr("a.pdf", "com.apple.quarantine"),
            attr("b.pdf", FINDER_TAGS_XATTR),
            attr("c.pdf", FINDER_TAGS_XATTR),
            attr("d.pdf", FINDER_TAGS_XATTR),
            attr("e.pdf", FINDER_TAGS_XATTR),
            ScanIssue::AlternateDataStream { rel: "setup.exe".into(), stream: "Zone.Identifier".into() },
            attr("shot.png", "com.apple.metadata:kMDItemScreenCaptureType"),
            attr("shot.png", "com.apple.metadata:kMDItemIsScreenCapture"),
        ];
        assert_eq!(
            describe_warnings(&warnings),
            vec![
                ScanIssue::ReadOnly { rel: "notes.txt".into() }.to_string(),
                "The \"downloaded from the internet\" mark on 2 items won't be kept: 'a.pdf' and 'setup.exe'"
                    .to_string(),
                "The address a file was downloaded from on 1 item won't be kept: 'a.pdf'".to_string(),
                "Finder tags on 5 items won't be kept: 'a.pdf', 'b.pdf', 'c.pdf' and 2 more".to_string(),
                "Other Spotlight details (such as screenshot details) on 1 item won't be kept: 'shot.png'".to_string(),
                "The hidden or system attribute on 1 item won't be kept: 'desktop.ini'".to_string(),
                "Permissions set specially, not taken from the folder above, on 2 items won't be kept: the folder \
                 itself and 'shared'"
                    .to_string(),
            ]
        );
        assert!(describe_warnings(&[]).is_empty());
    }

    /// Linux keeps the same kinds of descriptive metadata as macOS in `user.xdg.`: Chrome
    /// notes the download address, KDE tags and comments. Like their macOS counterparts they
    /// warn and are grouped. POSIX ACLs only give other accounts access, and a vault keeps no
    /// permissions, so they're an accepted loss with a warning too.
    #[test]
    fn linux_desktop_metadata_and_acls_are_grouped_warnings() {
        let policy = ScanPolicy::default();
        for name in [
            "user.xdg.origin.url",
            "user.xdg.referrer.url",
            "user.xdg.tags",
            "user.xdg.comment",
            "user.xdg.language",
            "user.xdg.origin.email.subject",
            "system.posix_acl_access",
            "system.posix_acl_default",
        ] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Warn, "{name}");
        }
        // Other user attributes, the bare prefix and other ACL forms still block.
        for name in ["user.xdg.", "user.xdgx", "user.baloo.rating", "user.custom", "system.posix_acl_other"] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Block, "{name}");
        }
        let attr = |rel: &str, name: &str| ScanIssue::ExtendedAttribute { rel: rel.into(), name: name.into() };
        let warnings = vec![
            attr("setup.deb", "user.xdg.origin.url"),
            attr("setup.deb", "user.xdg.referrer.url"),
            attr("photo.jpg", "user.xdg.tags"),
            attr("photo.jpg", "user.xdg.comment"),
            attr("notes.txt", "user.xdg.language"),
            attr("shared", "system.posix_acl_access"),
            attr("shared", "system.posix_acl_default"),
            attr("mac.pdf", DOWNLOAD_SOURCE_XATTR),
        ];
        assert_eq!(
            describe_warnings(&warnings),
            vec![
                "The address a file was downloaded from on 2 items won't be kept: 'setup.deb' and 'mac.pdf'"
                    .to_string(),
                "Tags set in the file manager on 1 item won't be kept: 'photo.jpg'".to_string(),
                "Comments set in the file manager on 1 item won't be kept: 'photo.jpg'".to_string(),
                "Other details the desktop noted (such as the language) on 1 item won't be kept: 'notes.txt'"
                    .to_string(),
                "Access control lists (ACLs) that give other accounts access on 1 item won't be kept: 'shared'"
                    .to_string(),
            ]
        );
    }

    fn scanner<'a>(policy: &'a ScanPolicy, cancel: &'a CancelToken) -> Scanner<'a> {
        Scanner::new(policy, cancel)
    }

    /// A flag blocks on any entry. In a folder with the sticky bit that another account
    /// owns, only entries this account owns can be deleted. A folder this account can't
    /// change is reported once, for the folder, not again for each entry in it.
    #[test]
    fn what_would_stop_cleanup_blocks() {
        let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
        let mut scan = scanner(&policy, &cancel);
        let mine = ScanFacts { device: Some(1), ..ScanFacts::PLAIN };
        let theirs = ScanFacts { owned: false, ..mine };
        let folder = |owned: bool, sticky: bool, can_change: bool| Pending {
            rel: vec!["d".into()],
            facts: ScanFacts { owned, sticky, ..mine },
            can_change,
        };
        let shared = folder(false, true, true);
        scan.check_deletable("shared/mine.txt", &mine, Some(&shared));
        scan.check_deletable("shared/theirs.txt", &theirs, Some(&shared));
        scan.check_deletable("closed/theirs.txt", &theirs, Some(&folder(false, true, false)));
        scan.check_deletable("own/theirs.txt", &theirs, Some(&folder(true, true, true)));
        scan.check_deletable("plain/theirs.txt", &theirs, Some(&folder(false, false, true)));
        scan.check_deletable("locked.pdf", &ScanFacts { flag: Some(DeleteBlocker::Locked), ..mine }, None);
        // A permission entry that denies the deletion, unless the folder is reported already
        // or a flag says more.
        let denied = ScanFacts { denied: Some(DeleteBlocker::AclDeniesDelete), ..mine };
        scan.check_deletable("open/denied.txt", &denied, Some(&folder(true, false, true)));
        scan.check_deletable("closed/denied.txt", &denied, Some(&folder(false, false, false)));
        scan.check_deletable("both.txt", &ScanFacts { flag: Some(DeleteBlocker::Locked), ..denied }, None);
        let cant = |rel: &str, why| ScanIssue::CantDelete { rel: rel.into(), why };
        assert_eq!(
            scan.blocking,
            vec![
                cant("shared/theirs.txt", DeleteBlocker::OwnedByAnotherUser),
                cant("locked.pdf", DeleteBlocker::Locked),
                cant("open/denied.txt", DeleteBlocker::AclDeniesDelete),
                cant("both.txt", DeleteBlocker::Locked),
            ]
        );
    }

    /// A known Linux mount ID takes precedence over the device number. Bind mount roots
    /// always block. Without both mount IDs a different device still proves a mount, and the
    /// same device proves nothing on Linux, where a bind mount keeps it: the answer is
    /// "can't tell". Other platforms compare devices (volume serial numbers on Windows).
    #[test]
    fn a_folder_on_another_device_or_mount_is_crossed() {
        let base = ScanFacts { device: Some(1), mount_id: Some(10), ..ScanFacts::PLAIN };
        let folder = |child: ScanFacts| base.folder_boundary(&child);
        assert_eq!(folder(base), Some(false));
        assert_eq!(folder(ScanFacts { device: Some(2), ..base }), Some(false), "a btrfs subvolume");
        assert_eq!(folder(ScanFacts { device: Some(2), mount_id: None, ..base }), Some(true));
        assert_eq!(folder(ScanFacts { mount_id: Some(11), ..base }), Some(true));
        assert_eq!(folder(ScanFacts { mount_root: true, ..base }), Some(true));
        let same_device_no_id = if sys::MOUNT_IDS_REQUIRED {
            None
        } else {
            Some(false)
        };
        assert_eq!(folder(ScanFacts { mount_id: None, ..base }), same_device_no_id);
        let windows = ScanFacts { device: Some(0xABCD), ..ScanFacts::PLAIN };
        assert_eq!(windows.folder_boundary(&ScanFacts { device: Some(0x1234), ..windows }), Some(true));
        assert_eq!(
            windows.folder_boundary(&windows),
            if sys::MOUNT_IDS_REQUIRED {
                None
            } else {
                Some(false)
            }
        );
        let plain = if sys::MOUNT_IDS_REQUIRED {
            None
        } else {
            Some(false)
        };
        assert_eq!(ScanFacts::PLAIN.folder_boundary(&ScanFacts::PLAIN), plain);
        // Files: the device never counts (overlayfs), the mount ID and the mount flag do.
        let file = |child: ScanFacts| base.file_boundary(&child);
        assert_eq!(file(ScanFacts { device: Some(2), ..base }), Some(false));
        assert_eq!(file(ScanFacts { mount_id: Some(11), ..base }), Some(true));
        assert_eq!(file(ScanFacts { mount_root: true, mount_id: None, ..base }), Some(true));
        assert_eq!(file(ScanFacts { mount_id: None, ..base }), same_device_no_id);
    }

    /// Every new message names the entry, says why cleanup can't go on and how to fix it,
    /// and follows the writing rules.
    #[test]
    fn mount_and_delete_messages_say_what_to_do() {
        let mount = |rel: &str| ScanIssue::MountPoint { rel: rel.into() }.to_string();
        assert_eq!(
            mount("nas"),
            "'nas' is a separate file system inside the folder, such as a mounted drive, disk image or share \
             (unmount it or move it out first)"
        );
        assert_eq!(
            mount("."),
            "the folder is the root of a separate drive, disk image or share (protect a folder inside it instead)"
        );
        let cant = |rel: &str, why| ScanIssue::CantDelete { rel: rel.into(), why }.to_string();
        let locked = cant("a.pdf", DeleteBlocker::Locked);
        assert!(locked.starts_with("'a.pdf' is locked in Finder"), "{locked}");
        assert!(locked.contains("Get Info") && locked.contains("chflags nouchg"), "{locked}");
        assert!(cant("x", DeleteBlocker::UserAppendOnly).contains("chflags nouappnd"));
        assert!(cant("x", DeleteBlocker::Immutable).contains("chattr -i"));
        assert!(cant("x", DeleteBlocker::AppendOnly).contains("chattr -a"));
        let root = cant(".", DeleteBlocker::FolderNotWritable);
        assert!(root.starts_with("the folder itself belongs to another user"), "{root}");
        let documents = cant(".", DeleteBlocker::AclDeniesDelete);
        assert!(documents.contains("Documents") && documents.contains("protect a folder inside it"), "{documents}");
        assert!(cant("x", DeleteBlocker::AclDeniesDelete).contains("chmod -N"));
        assert!(cant("x", DeleteBlocker::DeleteDenied).contains("Security settings"));
        for why in [
            DeleteBlocker::Locked,
            DeleteBlocker::UserAppendOnly,
            DeleteBlocker::SystemFlag,
            DeleteBlocker::Immutable,
            DeleteBlocker::AppendOnly,
            DeleteBlocker::FolderNotWritable,
            DeleteBlocker::OwnedByAnotherUser,
            DeleteBlocker::DeleteDenied,
            DeleteBlocker::AclDeniesDelete,
        ] {
            let text = cant("item", why);
            assert!(text.starts_with("'item' "), "{text}");
            assert!(!text.contains(';') && !text.contains('\u{2014}') && !text.contains("  "), "{text}");
        }
    }

    /// A file server that follows its own links shows each one as an ordinary item with its
    /// target's file ID. A second path to an item already seen, to the scanned folder itself
    /// or to a folder above it, is found. Hard-linked files and file IDs of 0 aren't
    /// compared.
    /// An item at `rel` as [`Scanner::scan_dir`] treats it: its file ID noted, then its
    /// inventory entry added. The first path to the same item, when it's the same item.
    fn see(scan: &mut Scanner<'_>, info: &crate::EntryInfo, rel: &str) -> Option<String> {
        let first = scan.note_id(info, FirstSeen::Entry(scan.entries.len()));
        let same = first.filter(|first| scan.same_item(*first, info)).map(|first| scan.first_rel(first));
        let kind = if info.entry_type == EntryType::Dir {
            InventoryKind::Dir
        } else {
            InventoryKind::File
        };
        let entry = scan.inventory_entry(rel.split('/').map(String::from).collect(), kind, info);
        scan.entries.push(entry);
        same
    }

    fn item(entry_type: EntryType, index: u128, nlink: u64) -> crate::EntryInfo {
        crate::EntryInfo {
            entry_type,
            len: 0,
            modified: None,
            changed: None,
            created: None,
            readonly: false,
            hidden: false,
            nlink: Some(nlink),
            file_id: Some((7, index)),
            cloud_placeholder: false,
        }
    }

    #[test]
    fn a_second_path_to_the_same_item_is_found() {
        let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
        let mut scan = scanner(&policy, &cancel);
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("share").join("Work");
        fs::create_dir_all(&root).unwrap();
        scan.note_root(&root, &sys::lstat(&root).unwrap());
        assert_eq!(see(&mut scan, &item(EntryType::Dir, 1, 1), "docs"), None);
        assert_eq!(see(&mut scan, &item(EntryType::Dir, 1, 1), "link-to-docs"), Some("docs".into()));
        assert_eq!(see(&mut scan, &item(EntryType::File, 2, 1), "a.txt"), None);
        assert_eq!(see(&mut scan, &item(EntryType::File, 2, 1), "docs/link-to-a"), Some("a.txt".into()));
        // Hard links are HardLink's business, and 0 is no file ID at all.
        assert_eq!(see(&mut scan, &item(EntryType::File, 3, 2), "x"), None);
        assert_eq!(see(&mut scan, &item(EntryType::File, 3, 2), "y"), None);
        assert_eq!(see(&mut scan, &item(EntryType::Dir, 0, 1), "z"), None);
        assert_eq!(see(&mut scan, &item(EntryType::Dir, 0, 1), "w"), None);
        // The scanned folder and the folders above it, as the operating system reports them.
        let again = |path: &Path| sys::lstat(path).unwrap();
        assert_eq!(see(&mut scan, &again(&root), "loop"), Some(".".into()));
        assert_eq!(see(&mut scan, &again(&t.path().join("share")), "up"), Some("..".into()));
        assert_eq!(see(&mut scan, &again(t.path()), "d/up2"), Some("../..".into()));
    }

    /// A Mac on a Samba share with `fruit` defaults makes up file IDs from the path, so
    /// `A/B` and `B/A` share one. On a network share 2 items inside the folder are 1 only
    /// when their kind, size and times match too, as a link made on the server and its
    /// target do. A folder above, or the folder itself, always counts.
    #[test]
    fn on_a_network_share_the_same_file_id_needs_the_same_times() {
        let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
        let mut scan = scanner(&policy, &cancel);
        scan.network = true;
        let at = |secs: u64| Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
        let dir = |index, secs| crate::EntryInfo {
            modified: at(secs),
            changed: at(secs),
            created: at(secs),
            ..item(EntryType::Dir, index, 1)
        };
        scan.note_id(&dir(100, 1), FirstSeen::Above(0));
        assert_eq!(see(&mut scan, &dir(1, 10), "A/B"), None);
        assert_eq!(see(&mut scan, &dir(1, 20), "B/A"), None, "made-up IDs of 2 folders");
        assert_eq!(see(&mut scan, &dir(1, 10), "link"), Some("A/B".into()), "a link made on the server");
        // Each time on its own, and the size and kind, tell items apart.
        let file = |len, secs| crate::EntryInfo { len, ..dir(2, secs) };
        let file = |len, secs| crate::EntryInfo { entry_type: EntryType::File, ..file(len, secs) };
        assert_eq!(see(&mut scan, &file(5, 30), "a.txt"), None);
        assert_eq!(see(&mut scan, &file(6, 30), "b.txt"), None);
        assert_eq!(see(&mut scan, &crate::EntryInfo { created: at(31), ..file(5, 30) }, "c.txt"), None);
        assert_eq!(see(&mut scan, &crate::EntryInfo { changed: at(31), ..file(5, 30) }, "d.txt"), None);
        assert_eq!(see(&mut scan, &crate::EntryInfo { entry_type: EntryType::Dir, ..file(0, 30) }, "e"), None);
        // A time either side doesn't know can't tell them apart.
        assert_eq!(see(&mut scan, &crate::EntryInfo { created: None, ..file(5, 30) }, "f.txt"), Some("a.txt".into()));
        // The scanned folder: always the same item, whatever its times.
        assert_eq!(see(&mut scan, &dir(100, 99), "loop"), Some(".".into()));
        // A local disk doesn't make IDs up: the same ID is the same item.
        scan.network = false;
        assert_eq!(see(&mut scan, &dir(1, 40), "C/D"), Some("A/B".into()));
    }

    /// Where the file system doesn't keep file IDs (Linux FAT and exFAT) the scan neither
    /// compares nor records them, and leaves out change times the file system doesn't keep.
    #[test]
    fn file_ids_the_file_system_doesnt_keep_are_left_out() {
        let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
        let mut scan = scanner(&policy, &cancel);
        let at = Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(5));
        let info = crate::EntryInfo { modified: at, changed: at, created: at, ..item(EntryType::Dir, 1, 1) };
        scan.persistent = Persistent { file_ids: false, change_times: false };
        assert_eq!(see(&mut scan, &info, "a"), None);
        assert_eq!(see(&mut scan, &info, "b"), None);
        let entry = &scan.entries[0];
        assert_eq!((entry.file_id, entry.changed, entry.modified, entry.created), (None, None, at, at));
        // CIFS with noserverino keeps change times.
        scan.persistent = Persistent { file_ids: false, change_times: true };
        assert_eq!(see(&mut scan, &info, "c"), None);
        assert_eq!((scan.entries[2].file_id, scan.entries[2].changed), (None, at));
        scan.persistent = Persistent::ALL;
        assert_eq!(see(&mut scan, &info, "d"), None);
        assert_eq!(see(&mut scan, &info, "e"), Some("d".into()));
        assert_eq!(scan.entries[3].file_id, Some((7, 1)));
    }

    #[test]
    fn same_item_and_mount_messages_say_what_happened() {
        let same =
            |first: &str, second: &str| ScanIssue::SameItem { first: first.into(), second: second.into() }.to_string();
        let text = same("docs", "link");
        assert!(text.starts_with("'docs' and 'link' are the same item"), "{text}");
        assert!(text.contains("file server"), "{text}");
        assert!(same(".", "loop").starts_with("'loop' is the folder itself"));
        assert!(same("../..", "up").starts_with("'up' is a folder that holds the selected folder"));
        let unknown = ScanIssue::MountUnknown { rel: "bound".into() }.to_string();
        assert!(unknown.contains("'bound'") && unknown.contains("mount ID"), "{unknown}");
        assert!(ScanIssue::MountUnknown { rel: ".".into() }.to_string().contains("the folder or anything in it"));
        let share = ScanIssue::NetworkShare.to_string();
        assert!(share.contains("follow symlinks = no") && share.contains("keep the original"), "{share}");
        assert_eq!(describe_warnings(&[ScanIssue::NetworkShare]), vec![share]);
        for text in [same("a", "b"), same(".", "b"), same("..", "b"), unknown, ScanIssue::NetworkShare.to_string()] {
            assert!(!text.contains(';') && !text.contains('\u{2014}') && !text.contains("  "), "{text}");
        }
        // A missing mount ID is the system's limit, not something in the folder.
        let report = |blocking| ScanReport {
            inventory: Inventory {
                root: ".".into(),
                entries: Vec::new(),
                files: 0,
                dirs: 0,
                bytes: 0,
                warnings: Vec::new(),
            },
            blocking,
        };
        let unknown = ScanIssue::MountUnknown { rel: ".".into() };
        assert_eq!(report(vec![unknown.clone()]).into_inventory().unwrap_err().code, ErrorCode::UnsupportedFs);
        let mixed = vec![unknown, ScanIssue::SameItem { first: "a".into(), second: "b".into() }];
        assert_eq!(report(mixed).into_inventory().unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn os_bookkeeping_attributes_are_dropped_without_a_warning() {
        let policy = ScanPolicy::default();
        for name in ["com.apple.provenance", "com.apple.lastuseddate#PS", "com.apple.macl", "security.selinux"] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Ignore, "{name}");
        }
        assert_eq!(xattr_action(&policy, "com.apple.quarantine"), XattrAction::Warn);
        // Exact names only.
        for name in ["com.apple.provenance2", "Com.apple.provenance", "security.selinux.x"] {
            assert_eq!(xattr_action(&policy, name), XattrAction::Block, "{name}");
        }
    }
}
