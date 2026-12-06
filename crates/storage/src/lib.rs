//! Safe filesystem primitives for Lockwell (plan sections 5.1, 6.1, 6.2 and 7.1).
//!
//! Every function here works on local paths and on OS-mounted SMB shares. None of them
//! follow symbolic links, junctions or other reparse points on the final path component,
//! and none overwrite an existing destination unless the name says `replace`.
//!
//! STABLE CONTRACT: the public signatures in this crate are used by the descriptor,
//! coordinator and operations crates. Add functions freely, but don't change or remove
//! an existing public signature without updating every caller.

pub mod fsx;
pub mod hash;
pub mod names;
pub mod probe;
pub mod remove;
pub mod scan;
pub mod space;
mod sys;
#[cfg(all(test, unix))]
mod test_mounts;

pub use fsx::{EntryInfo, EntryType};
pub use hash::FileDigest;
pub use scan::{
    DeleteBlocker, Inventory, InventoryEntry, InventoryKind, RelPath, ScanIssue, ScanPolicy, describe_warnings,
};
