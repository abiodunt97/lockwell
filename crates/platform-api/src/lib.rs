//! Lockwell platform services (plan sections 2.2, 4.4, 6.3 step 6, 9.1, 9.2 and 9.3).
//!
//! * [`appdirs`]: per-user app directories ([`AppDirs`]) and private directory creation.
//! * [`identity`]: the current user's identity, for IPC endpoint naming and peer checks.
//! * [`mount`]: mount target allocation. Drive letters on Windows, private empty
//!   directories on macOS and Linux.
//! * [`open`]: open a folder in the file manager, or a file with its default app, through
//!   OS APIs or argument arrays. Never through a shell command string.
//! * [`locations`]: drive roots, share roots and system locations that can't be protected.
//! * [`storage`]: whether a path is on local, network or removable storage.
//! * [`assoc`]: file association data for all 3 platforms, as pure functions.
//! * `registry` (Windows only): per-user registration of that data in `HKCU`.
//! * `xdg` (Linux only): per-user registration of that data in the XDG data folder.
//! * [`finder`]: registration of the macOS app bundle and its Finder extension.
//! * [`menus`]: which items are unlocked, for the right-click entries: Unlock or Lock.
//! * [`session`]: OS session events. A stub that never fires until WP3.
//!
//! Windows, macOS and Linux are implemented, and the test suite runs on all 3, real mounts
//! included: WinFsp on Windows, macFUSE (FSKit) on macOS and FUSE 3 on Linux.

pub mod appdirs;
pub mod assoc;
pub mod finder;
pub mod identity;
pub mod locations;
pub mod menus;
pub mod mount;
pub mod open;
#[cfg(windows)]
pub mod registry;
pub mod session;
pub mod storage;
pub mod sync;
#[cfg(any(target_os = "linux", all(unix, test)))]
pub mod xdg;

#[cfg(all(test, windows))]
mod test_support;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;

pub use appdirs::{AppDirs, HOME_OVERRIDE_ENV, ensure_private_dir};
pub use assoc::{DOCUMENT_TYPES, DocumentType, RegistryData, RegistryValue};
pub use identity::{ADMINISTRATOR_REFUSAL, started_as_administrator, user_identity};
pub use locations::{
    check_selectable, is_drive_root, is_system_location, is_system_location_with, long_selection_path,
};
pub use mount::{MountTargetSpec, allocate_mount_target, detach_dead_mount, release_mount_target};
pub use open::{check_openable_file, check_openable_folder, open_folder, open_web_page, open_with_default_app};
pub use session::{NoSessionEvents, SessionEvent, SessionEventHandler, SessionEvents, platform_session_events};
pub use storage::{StorageKind, storage_kind};
pub use sync::{sync_note, sync_read_only_note, sync_service};
