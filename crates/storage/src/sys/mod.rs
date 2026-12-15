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

/// Who else may have a file open while Lockwell reads it ([`open_read_alone`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Others {
    /// Programs that only read it.
    Readers,
    /// No program at all.
    Nobody,
}

/// What a file must still be when it is deleted: the file that was scanned and verified,
/// not one that replaced it or changed since. Checked on the handle (Windows) or through
/// the directory descriptor (Unix) that deletes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileCheck {
    pub(crate) size: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) id: Option<(u64, u128)>,
    /// The change time (Unix `st_ctime`, Windows `ChangeTime`). Every write and every
    /// metadata change sets it, and no program can set it back, so it catches a rewrite
    /// within the modification time's resolution (1 second on HFS+, 2 on FAT) and a rewrite
    /// that put the old modification time back.
    pub(crate) changed: Option<SystemTime>,
    /// The creation time (macOS and Windows). A file replaced by another one in the same
    /// place gets a new one, even where the file system reuses the file ID.
    pub(crate) created: Option<SystemTime>,
}

/// What the platform layer read about a file through the handle or descriptor that
/// deletes it, for [`FileCheck::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observed {
    pub(crate) size: u64,
    pub(crate) id: Option<(u64, u128)>,
    /// `None` when the platform layer can't read the time the same way the scan did. The
    /// time is then not compared.
    pub(crate) modified: Option<Option<SystemTime>>,
    /// `None` when the platform layer can't read it. Compared only when both are known.
    pub(crate) changed: Option<SystemTime>,
    /// `None` when the platform layer can't read it. Compared only when both are known.
    pub(crate) created: Option<SystemTime>,
}

impl FileCheck {
    pub(crate) fn verify(&self, now: &Observed) -> io::Result<()> {
        if now.size != self.size {
            return Err(changed_error("size changed"));
        }
        if let (Some(want), Some(got)) = (self.id, now.id)
            && want != got
        {
            return Err(changed_error("was replaced by another file"));
        }
        if let Some(modified) = now.modified
            && modified != self.modified
        {
            return Err(changed_error("modification time changed"));
        }
        if let (Some(want), Some(got)) = (self.created, now.created)
            && want != got
        {
            return Err(changed_error("was replaced by another file"));
        }
        if let (Some(want), Some(got)) = (self.changed, now.changed)
            && want != got
        {
            return Err(changed_error("changed since it was checked"));
        }
        Ok(())
    }
}

/// Which parts of an item's identity the file system that holds it keeps for as long as the
/// item exists, so that 2 looks at the same item agree. What it doesn't keep is treated as
/// unknown: never compared, never recorded in an inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Persistent {
    /// The file ID. Linux FAT and exFAT number an inode each time the kernel loads it, so an
    /// item gets a new number once it drops out of the cache, and so does the CIFS client
    /// without server inode numbers (`noserverino`).
    pub(crate) file_ids: bool,
    /// The change time. FAT has none (Linux shows the modification time), and Linux exFAT
    /// doesn't store the one it shows, so it changes when the item is loaded again.
    pub(crate) change_times: bool,
}

impl Persistent {
    /// Everything is kept. Also the answer when it can't be told, so every check still runs.
    pub(crate) const ALL: Persistent = Persistent { file_ids: true, change_times: true };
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
    /// The device (`st_dev`) on Unix, the volume serial number on Windows. A volume mounted
    /// in a folder on Windows is a reparse point, which the scan refuses anyway, but a folder
    /// redirected without one (a Windows 11 bind link) shows only in the serial number.
    pub(crate) device: Option<u64>,
    /// The Linux mount ID, from `statx`, or from `/proc/self/fdinfo` where `statx` doesn't
    /// report it (kernels before 5.8, sandboxes that refuse the call).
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
    /// Windows: the entry has the hidden or the system attribute.
    pub(crate) hidden_or_system: bool,
    /// Windows: the entry has permissions that were set on it, not only inherited ones.
    pub(crate) own_permissions: bool,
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
        hidden_or_system: false,
        own_permissions: false,
        owned: true,
        sticky: false,
    };

    /// Whether `child`, a folder found in the folder these facts describe, is a separate file
    /// system mounted there. `None` when that can't be told: on Linux a bind mount of the
    /// same file system has the same device, so without both mount IDs only a different
    /// device proves anything.
    pub(crate) fn folder_boundary(&self, child: &ScanFacts) -> Option<bool> {
        if child.mount_root {
            return Some(true);
        }
        match (self.mount_id, child.mount_id) {
            // A btrfs subvolume can have a different device number in the same mount.
            (Some(parent), Some(child)) => Some(parent != child),
            _ => match (self.device, child.device) {
                (Some(parent), Some(child)) if parent != child => Some(true),
                _ if MOUNT_IDS_REQUIRED => None,
                _ => Some(false),
            },
        }
    }

    /// [`ScanFacts::folder_boundary`] for a file: on Linux a file can be bind-mounted too.
    /// Devices aren't compared, because overlayfs gives a file the device of the layer it
    /// comes from.
    pub(crate) fn file_boundary(&self, child: &ScanFacts) -> Option<bool> {
        if child.mount_root {
            return Some(true);
        }
        match (self.mount_id, child.mount_id) {
            (Some(parent), Some(child)) => Some(parent != child),
            _ if MOUNT_IDS_REQUIRED => None,
            _ => Some(false),
        }
    }
}

/// Linux: only a mount ID tells a bind mount of the same file system from a folder, so
/// without one Lockwell refuses to delete rather than compare devices. Elsewhere a mount
/// always has a device (or volume serial number) of its own.
pub(crate) const MOUNT_IDS_REQUIRED: bool = cfg!(target_os = "linux");

pub(crate) use crate::scan::DeleteBlocker;

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::fsx::is_changed_error;

    /// The last check before a delete: size, file ID, modification time, and the change and
    /// creation times where both sides know them.
    #[test]
    fn the_last_check_compares_every_time_both_sides_know() {
        let at = |secs| Some(UNIX_EPOCH + Duration::from_secs(secs));
        let check = FileCheck { size: 5, modified: at(10), id: Some((1, 2)), changed: at(20), created: at(5) };
        let same = Observed { size: 5, id: Some((1, 2)), modified: Some(at(10)), changed: at(20), created: at(5) };
        check.verify(&same).unwrap();
        for changed in [
            Observed { size: 6, ..same },
            Observed { id: Some((1, 3)), ..same },
            Observed { modified: Some(at(11)), ..same },
            // A rewrite within the modification time's resolution, or one that set it back.
            Observed { changed: at(21), ..same },
            // Another file in its place, with the same file ID (FAT, a reused inode).
            Observed { created: at(6), ..same },
        ] {
            assert!(is_changed_error(&check.verify(&changed).unwrap_err()), "{changed:?}");
        }
        // A time that either side can't read isn't compared.
        check.verify(&Observed { modified: None, changed: None, created: None, ..same }).unwrap();
        let unknown = FileCheck { changed: None, created: None, ..check };
        unknown.verify(&Observed { changed: at(99), created: at(99), ..same }).unwrap();
    }
}
