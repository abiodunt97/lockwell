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
    /// A macOS or Linux extended attribute.
    #[cfg_attr(not(unix), allow(dead_code))]
    Xattr(String),
}
