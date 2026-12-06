//! Platform layer. Every direct OS call in this crate lives under this module.
//!
//! Both implementations expose the same crate-private functions and the [`PinnedDir`]
//! type, so the portable modules (`fsx`, `scan`, `remove`, `space`, `probe`) never use
//! `cfg` for behaviour, only for tests.

use std::io;
use std::time::SystemTime;

use crate::fsx::changed_error;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

/// A removal step failed. `delete_issued` is true when the file system may have acted on
/// a delete request, so the entry may or may not be gone. A request the file system
/// refused (no permission, a running program, a directory that isn't empty, a sharing
/// violation) deleted nothing and counts as not issued.
#[derive(Debug)]
pub(crate) struct RemoveFail {
    pub(crate) err: io::Error,
    pub(crate) delete_issued: bool,
}

impl RemoveFail {
    /// Failed before anything was asked to be deleted.
    pub(crate) fn before(err: io::Error) -> Self {
        Self { err, delete_issued: false }
    }

    /// Failed while or after the delete request was sent.
    pub(crate) fn during(err: io::Error) -> Self {
        Self { err, delete_issued: true }
    }
}

/// What a file must still be when it is deleted: the file that was scanned and verified,
/// not one that replaced it or changed since. Checked on the handle (Windows) or through
/// the directory descriptor (Unix) that deletes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileCheck {
    pub(crate) size: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) id: Option<(u64, u128)>,
}

impl FileCheck {
    /// `modified` is `None` when the platform layer can't read the time the same way the
    /// scan did. The time is then not compared.
    pub(crate) fn verify(
        &self,
        size: u64,
        id: Option<(u64, u128)>,
        modified: Option<Option<SystemTime>>,
    ) -> io::Result<()> {
        if size != self.size {
            return Err(changed_error("size changed"));
        }
        if let (Some(want), Some(got)) = (self.id, id)
            && want != got
        {
            return Err(changed_error("was replaced by another file"));
        }
        if let Some(now) = modified
            && now != self.modified
        {
            return Err(changed_error("modification time changed"));
        }
        Ok(())
    }
}

/// Data-bearing metadata attached to an entry that a vault can't carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExtraData {
    /// A named NTFS alternate data stream (the default `::$DATA` stream is never listed).
    #[cfg_attr(not(windows), allow(dead_code))]
    Stream(String),
    /// A macOS or Linux extended attribute, or an NTFS extended attribute (EA).
    Xattr(String),
}

/// What the scan reads about an entry besides [`crate::fsx::EntryInfo`]: whether it's a
/// separate file system, and what would stop cleanup from deleting it. Read without
/// following a link, by [`lstat_for_scan`] (or [`mount_facts`], which leaves out what
/// only the protect scan needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScanFacts {
    /// The device (`st_dev`) on Unix. `None` on Windows, where a volume mounted in a folder
    /// is a reparse point, which the scan refuses anyway.
    pub(crate) device: Option<u64>,
    /// The Linux mount ID, when the kernel reports it.
    pub(crate) mount_id: Option<u64>,
    /// Linux: the entry is the root of a mount. This also finds a bind mount from the same
    /// file system, which has the same device as its parent.
    pub(crate) mount_root: bool,
    /// A flag that stops the entry from being deleted, and on a folder the entries in it.
    pub(crate) flag: Option<DeleteBlocker>,
    /// A permission entry stops this account from deleting the entry: on Windows the deletion
    /// open for a directory or selection root is refused, on macOS an ACL entry denies it.
    /// Only [`lstat_for_scan`] reads it.
    pub(crate) denied: Option<DeleteBlocker>,
    /// Windows: the entry has NTFS extended attributes, read on the handle the scan opened
    /// anyway, so only those entries are opened again to list them.
    pub(crate) has_eas: bool,
    /// This account owns the entry. Always true on Windows.
    pub(crate) owned: bool,
    /// A folder with the sticky bit: only the owner of an entry in it (or of the folder) may
    /// delete that entry.
    pub(crate) sticky: bool,
}

impl ScanFacts {
    /// Facts that never block: what Windows reports.
    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) const PLAIN: ScanFacts = ScanFacts {
        device: None,
        mount_id: None,
        mount_root: false,
        flag: None,
        denied: None,
        has_eas: false,
        owned: true,
        sticky: false,
    };

    /// True when `child`, a folder (or, on Linux, a file) found in the folder these facts
    /// describe, is a separate file system mounted there.
    pub(crate) fn crossed_by(&self, child: &ScanFacts) -> bool {
        child.mount_root
            || match (self.mount_id, child.mount_id) {
                // A btrfs subvolume can have a different device number in the same mount.
                (Some(parent), Some(child)) => parent != child,
                _ => matches!((self.device, child.device), (Some(parent), Some(child)) if parent != child),
            }
    }
}

pub(crate) use crate::scan::DeleteBlocker;
