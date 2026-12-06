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
use crate::sys::{self, ExtraData, ScanFacts};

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
/// cleanup after protecting would stop half-way.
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
    MountPoint { rel: String },
    CantDelete { rel: String, why: DeleteBlocker },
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
    /// is an entry that changed during the scan, and `PATH_UNSAFE` for anything else.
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
        let quoted: Vec<String> = items.iter().take(NAMED).map(|rel| format!("'{rel}'")).collect();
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
}

/// Why a scan stopped early without an error.
enum Stop {
    TooMany,
}

impl<'a> Scanner<'a> {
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
        let facts = match sys::lstat_for_scan(io_root, true) {
            Ok((_, facts)) => facts,
            Err(e) if is_network_error(&e) => return Err(network_error("inspecting the folder", &e)),
            Err(e) => {
                self.blocking.push(read_issue(".".to_string(), &e, ""));
                return Ok(None);
            }
        };
        match sys::parent_facts(io_root) {
            Ok(parent) if parent.crossed_by(&facts) => {
                self.blocking.push(ScanIssue::MountPoint { rel: ".".to_string() });
                return Ok(None);
            }
            Ok(_) => {}
            Err(e) if is_network_error(&e) => return Err(network_error("inspecting the parent folder", &e)),
            // Without the parent to compare with, the root's own mount flag (Linux) still counts.
            Err(_) if facts.mount_root => {
                self.blocking.push(ScanIssue::MountPoint { rel: ".".to_string() });
                return Ok(None);
            }
            Err(_) => {}
        }
        self.check_deletable(".", &facts, None);
        if facts.flag.is_some() || facts.denied.is_some() {
            // The folder itself can't be renamed aside or deleted, so nothing in it matters,
            // and a large folder (Documents) isn't listed for nothing.
            return Ok(None);
        }
        self.folder(io_root, Vec::new(), facts).map(Some)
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
            // it comes from. The Linux mount flag finds a file bind-mounted here too.
            let mounted = match kind {
                InventoryKind::Dir => dir.facts.crossed_by(&facts),
                InventoryKind::File => facts.mount_root,
            };
            if mounted {
                // Nothing on the other file system is looked at, let alone listed.
                self.blocking.push(ScanIssue::MountPoint { rel: rel_s.clone() });
            } else {
                self.check_deletable(&rel_s, &facts, Some(dir));
                self.check_extra_metadata(&path, &rel_s, &facts)?;
            }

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
                    if !mounted {
                        pending.push(self.folder(&path, rel.clone(), facts)?);
                    }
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
/// * A separate file system blocks as `MountPoint` and is never listed: a folder with
///   another device than the folder it's in (folders only, because overlayfs gives files
///   the device of their layer), and on Linux any entry the kernel reports as a mount root
///   (bind mounts from the same file system included). The root itself counts when its
///   device or mount differs from its parent's (`.`). Cleanup would otherwise delete the
///   files of whatever is mounted there.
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
    let mut pending: Vec<Pending> = Vec::new();
    if let Some(root_dir) = scanner.root(&io_root)? {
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
///   never opened), a special file, more than 1 hard link, a file bind-mounted there (Linux),
///   a flag that stops it from being deleted (as in [`scan_tree`]), and an alternate data
///   stream or extended attribute other than the accepted ones. A `Zone.Identifier` stream
///   and a read-only file are warnings.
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
    if facts.mount_root {
        // A file bind-mounted here (Linux): its content belongs to another file system.
        scanner.blocking.push(ScanIssue::MountPoint { rel: name.clone() });
        return Ok(finish(scanner));
    }
    // The folder isn't checked: renaming the file aside before the protected copy is
    // committed needs the same permission as deleting it.
    scanner.check_deletable(&name, &facts, None);
    scanner.check_extra_metadata(&io_path, &name, &facts)?;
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
        }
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
    /// always block, and other platforms fall back to comparing device numbers.
    #[test]
    fn a_folder_on_another_device_or_mount_is_crossed() {
        let base = ScanFacts { device: Some(1), mount_id: Some(10), ..ScanFacts::PLAIN };
        assert!(!base.crossed_by(&base));
        assert!(!base.crossed_by(&ScanFacts { device: Some(2), ..base }));
        assert!(base.crossed_by(&ScanFacts { device: Some(2), mount_id: None, ..base }));
        assert!(base.crossed_by(&ScanFacts { mount_id: Some(11), ..base }));
        assert!(base.crossed_by(&ScanFacts { mount_root: true, ..base }));
        assert!(!base.crossed_by(&ScanFacts { mount_id: None, ..base }));
        assert!(!ScanFacts::PLAIN.crossed_by(&ScanFacts::PLAIN));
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
