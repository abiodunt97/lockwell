//! Per-user app directories (plan sections 2.2, 4.4 and 5.2).
//!
//! | Platform | Base | Runtime and mounts |
//! | --- | --- | --- |
//! | Windows | `%LOCALAPPDATA%\Lockwell` (local, not Roaming, so it isn't synced) | `<base>\run`, `<base>\mounts` |
//! | macOS | `~/Library/Application Support/Lockwell` | `<base>/run`, `<base>/mounts` |
//! | Linux | `$XDG_STATE_HOME/lockwell` (default `~/.local/state/lockwell`) | `$XDG_RUNTIME_DIR/lockwell`, required |
//!
//! On Linux `XDG_RUNTIME_DIR` must be set, and is used only when it's a real directory of the
//! current user that group and others can't use (mode `0700`), as the XDG spec requires.
//! Otherwise (`/tmp`, say) another account could make Lockwell's folder there first and keep
//! it from starting. Then the login session's own runtime folder, `/run/user/<uid>`, is used
//! when it passes the same check, and only without one `<base>/run` and `<base>/mounts`.
//!
//! The order matters for the unlocked views. A runtime folder is in memory, outside the home
//! folder, and goes away at logout, so home backups (Déjà Dup, restic, borg) and syncs of the
//! home folder never see the decrypted files in it. `<base>/mounts` is inside the home folder:
//! a backup that crosses into other file systems reads every unlocked view there. So the
//! mount code tags the folder for backup tools and refuses it inside a synced folder
//! ([`AppDirs::allocate_mount_target`]). A folder outside the home folder that other
//! accounts can't make first doesn't exist without a login session, which is why the state
//! folder stays the last resort rather than `/tmp` or `~/.cache` (which cleaners empty).
//!
//! `LOCKWELL_HOME`, when set, replaces the base on every platform and holds every
//! directory. It exists for tests and portable setups and must be an absolute path.
//!
//! [`AppDirs::resolve`] only computes paths. [`AppDirs::ensure_all`] and
//! [`ensure_private_dir`] create them and check that they are private.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use lockwell_core::{ErrorCode, LwError, LwResult};

/// Environment variable that overrides the base directory (tests, portable setups).
pub const HOME_OVERRIDE_ENV: &str = "LOCKWELL_HOME";
/// Directory name under the platform base on Windows and macOS.
pub const APP_DIR_NAME: &str = "Lockwell";
/// Directory name under the XDG base directories on Linux.
pub const APP_DIR_NAME_XDG: &str = "lockwell";
/// File name of the local SQLite catalogue.
pub const CATALOGUE_FILE: &str = "catalogue.sqlite3";

const JOURNAL_DIR: &str = "journal";
const RUNTIME_DIR: &str = "run";
const MOUNTS_DIR: &str = "mounts";
const LOG_DIR: &str = "logs";
const CRASH_DIR: &str = "crash";

/// Every local location Lockwell owns on this client. All paths are absolute.
///
/// The catalogue and journals hold sensitive location metadata, so every directory here is
/// created private to the user and never placed in a roaming or synced profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDirs {
    /// Base of the persistent per-user state.
    pub data_dir: PathBuf,
    /// Local durable operation journals (plan section 6.1).
    pub journal_dir: PathBuf,
    /// Local SQLite catalogue (plan section 5.2). A file inside `data_dir`.
    pub catalogue_path: PathBuf,
    /// Transient state: IPC endpoints, lock files, worker scratch metadata. Never plaintext.
    pub runtime_dir: PathBuf,
    /// Parent of per-session mount directories on macOS and Linux.
    pub mount_root: PathBuf,
    /// Diagnostic logs. Never secrets.
    pub log_dir: PathBuf,
    /// Crash reports, including JVM `hs_err` files from the engine worker.
    pub crash_dir: PathBuf,
}

impl AppDirs {
    /// Resolve the directories for the current user from the process environment.
    pub fn resolve() -> LwResult<Self> {
        Self::resolve_with(|key| std::env::var_os(key))
    }

    /// Resolve with an explicit environment lookup. Tests use this instead of changing the
    /// process environment, which isn't safe while other threads run.
    pub fn resolve_with(lookup: impl Fn(&str) -> Option<OsString>) -> LwResult<Self> {
        if let Some(base) = non_empty(lookup(HOME_OVERRIDE_ENV)) {
            let base = PathBuf::from(base);
            if !base.is_absolute() {
                return Err(LwError::new(ErrorCode::PathUnsafe, "LOCKWELL_HOME must be an absolute path"));
            }
            return Self::under_base(&base);
        }
        platform_default(&lookup)
    }

    /// Every directory under one absolute base, as used for `LOCKWELL_HOME`.
    pub fn under_base(base: &Path) -> LwResult<Self> {
        if !base.is_absolute() {
            return Err(LwError::new(ErrorCode::PathUnsafe, "app base directory must be an absolute path"));
        }
        Ok(Self {
            data_dir: base.to_path_buf(),
            journal_dir: base.join(JOURNAL_DIR),
            catalogue_path: base.join(CATALOGUE_FILE),
            runtime_dir: base.join(RUNTIME_DIR),
            mount_root: base.join(MOUNTS_DIR),
            log_dir: base.join(LOG_DIR),
            crash_dir: base.join(CRASH_DIR),
        })
    }

    /// The directories that must exist and be private. The catalogue file isn't included.
    pub fn private_dirs(&self) -> [&Path; 6] {
        [&self.data_dir, &self.journal_dir, &self.runtime_dir, &self.mount_root, &self.log_dir, &self.crash_dir]
    }

    /// Every owned location, the catalogue file included. Used by the system location check.
    pub fn all_locations(&self) -> [&Path; 7] {
        [
            &self.data_dir,
            &self.journal_dir,
            &self.catalogue_path,
            &self.runtime_dir,
            &self.mount_root,
            &self.log_dir,
            &self.crash_dir,
        ]
    }

    /// Create every directory with [`ensure_private_dir`].
    pub fn ensure_all(&self) -> LwResult<()> {
        for dir in self.private_dirs() {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|v| !v.is_empty())
}

#[cfg(windows)]
fn platform_default(lookup: &dyn Fn(&str) -> Option<OsString>) -> LwResult<AppDirs> {
    use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;

    let local = crate::win::known_folder(&FOLDERID_LocalAppData)
        .or_else(|| non_empty(lookup("LOCALAPPDATA")).map(PathBuf::from))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| LwError::internal("the local app data folder couldn't be found"))?;
    AppDirs::under_base(&local.join(APP_DIR_NAME))
}

#[cfg(target_os = "macos")]
fn platform_default(lookup: &dyn Fn(&str) -> Option<OsString>) -> LwResult<AppDirs> {
    let home = crate::unix::home_dir(lookup).ok_or_else(|| LwError::internal("the home folder couldn't be found"))?;
    let library = home.join("Library");
    let mut dirs = AppDirs::under_base(&library.join("Application Support").join(APP_DIR_NAME))?;
    dirs.log_dir = library.join("Logs").join(APP_DIR_NAME);
    Ok(dirs)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_default(lookup: &dyn Fn(&str) -> Option<OsString>) -> LwResult<AppDirs> {
    linux_default(lookup, &PathBuf::from(format!("/run/user/{}", crate::unix::euid())))
}

/// The Linux layout, with `login_runtime` as the login session's runtime folder
/// (`/run/user/<uid>`), so tests can pass another.
#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
fn linux_default(lookup: &dyn Fn(&str) -> Option<OsString>, login_runtime: &Path) -> LwResult<AppDirs> {
    // The XDG spec says relative values must be ignored.
    let state_base = match non_empty(lookup("XDG_STATE_HOME")).map(PathBuf::from).filter(|p| p.is_absolute()) {
        Some(p) => p,
        None => crate::unix::home_dir(lookup)
            .ok_or_else(|| LwError::internal("the home folder couldn't be found"))?
            .join(".local")
            .join("state"),
    };
    let runtime_base = non_empty(lookup("XDG_RUNTIME_DIR")).map(PathBuf::from).ok_or_else(|| {
        LwError::new(
            ErrorCode::DependencyMissing,
            "XDG_RUNTIME_DIR isn't set. Lockwell needs a desktop login session with a private runtime folder.",
        )
    })?;
    if !runtime_base.is_absolute() {
        return Err(LwError::new(ErrorCode::DependencyMissing, "XDG_RUNTIME_DIR isn't an absolute path"));
    }
    if is_private_runtime_base(&runtime_base) {
        Ok(xdg_layout(&state_base, &runtime_base))
    } else if is_private_runtime_base(login_runtime) {
        // XDG_RUNTIME_DIR names another folder (after `su`, or a misconfigured session), but
        // the login session made this user's own: as safe, and outside the home folder.
        Ok(xdg_layout(&state_base, login_runtime))
    } else {
        // Another account could make `lockwell` there first. The state folder is this
        // user's own, and every folder in it is made private. It's inside the home folder,
        // which the mount code allows for (see the module docs).
        AppDirs::under_base(&state_base.join(APP_DIR_NAME_XDG))
    }
}

/// True when `dir` is a real directory (not a link) owned by the effective user, with no
/// access for group or others: what the XDG spec requires of `XDG_RUNTIME_DIR`. Nobody else
/// can then make or replace anything in it.
#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
fn is_private_runtime_base(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(dir)
        .is_ok_and(|md| md.is_dir() && md.uid() == crate::unix::euid() && md.mode() & 0o077 == 0)
}

/// Linux layout from the XDG state base and runtime base.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn xdg_layout(state_base: &Path, runtime_base: &Path) -> AppDirs {
    let state = state_base.join(APP_DIR_NAME_XDG);
    let runtime = runtime_base.join(APP_DIR_NAME_XDG);
    AppDirs {
        data_dir: state.clone(),
        journal_dir: state.join(JOURNAL_DIR),
        catalogue_path: state.join(CATALOGUE_FILE),
        runtime_dir: runtime.clone(),
        mount_root: runtime.join(MOUNTS_DIR),
        log_dir: state.join(LOG_DIR),
        crash_dir: state.join(CRASH_DIR),
    }
}

/// Create `path` (and missing parents) and check that it is a private real directory.
///
/// * Unix: the final directory is created with mode `0700`, then opened with `O_NOFOLLOW |
///   O_DIRECTORY`. A symlink fails with `PATH_UNSAFE`. Through that handle the owner must be
///   the effective user (else `PATH_UNSAFE`) and the mode is set to exactly `0700`.
/// * macOS also: an extended ACL is removed through the same handle. An "allow" entry
///   there overrides mode `0700`, and a folder made below one with an inheritable entry
///   (anywhere `LOCKWELL_HOME` points) gets one. The unlocked views are mounted with
///   `noowners`, so these folders are what keeps them private. `PATH_UNSAFE` when the ACL
///   can't be removed.
/// * Windows: the directory is created and then read without following links. A junction,
///   symbolic link or other reparse point fails with `PATH_UNSAFE`. Through a no-follow
///   handle its owner must be the current user (or SYSTEM or the Administrators group,
///   which can change it anyway), else `PATH_UNSAFE`: another user who made the folder
///   first could give itself access again later. It then gets a protected ACL that allows
///   only the current user and SYSTEM, so it stays private even when `LOCKWELL_HOME` points
///   below a folder other users can read. A volume without ACLs (FAT, exFAT) fails with
///   `PERMISSION_DENIED`.
///
/// Parents are created with default permissions and may be links (for example a home
/// folder on another volume). Only the final component is checked.
pub fn ensure_private_dir(path: &Path) -> LwResult<()> {
    if !path.is_absolute() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory path must be absolute"));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "create app directory parent", &e))?;
    }
    create_final(path)?;
    verify_private(path)
}

#[cfg(unix)]
fn create_final(path: &Path) -> LwResult<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "create private directory", &e)),
    }
}

#[cfg(windows)]
fn create_final(path: &Path) -> LwResult<()> {
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, "create private directory", &e)),
    }
}

/// Open `path` as a directory without following a link at the final component.
#[cfg(unix)]
pub(crate) fn open_dir_nofollow(path: &Path) -> LwResult<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path).map_err(|e| {
        match e.raw_os_error() {
            // ELOOP: a symlink (Linux, macOS). EMLINK: a symlink (FreeBSD). ENOTDIR: not a directory.
            Some(libc::ELOOP) | Some(libc::EMLINK) | Some(libc::ENOTDIR) => {
                LwError::new(ErrorCode::PathUnsafe, "private directory is a link or not a directory")
            }
            _ => LwError::from_io(ErrorCode::PermissionDenied, "open private directory", &e),
        }
    })
}

#[cfg(unix)]
fn verify_private(path: &Path) -> LwResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = open_dir_nofollow(path)?;
    let md = dir.metadata().map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "read private directory", &e))?;
    if !md.is_dir() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory isn't a directory"));
    }
    if md.uid() != crate::unix::euid() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory isn't owned by the current user"));
    }
    if md.mode() & 0o7777 != 0o700 {
        // fchmod through the handle, so a swapped path can't redirect the change.
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))
            .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "restrict private directory", &e))?;
        let md =
            dir.metadata().map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "read private directory", &e))?;
        if md.mode() & 0o7777 != 0o700 {
            return Err(LwError::new(ErrorCode::PermissionDenied, "private directory mode couldn't be set to 0700"));
        }
    }
    #[cfg(target_os = "macos")]
    remove_extended_acl(&dir)?;
    Ok(())
}

/// macOS: remove the extended ACL of the open private directory, if it has one.
#[cfg(target_os = "macos")]
fn remove_extended_acl(dir: &std::fs::File) -> LwResult<()> {
    use std::os::fd::AsRawFd;
    let read_failed =
        |e: std::io::Error| LwError::from_io(ErrorCode::PermissionDenied, "read private directory ACL", &e);
    let fd = dir.as_raw_fd();
    if !macos_acl::has_entries(fd).map_err(read_failed)? {
        return Ok(());
    }
    macos_acl::clear(fd)
        .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "remove private directory ACL", &e))?;
    if macos_acl::has_entries(fd).map_err(read_failed)? {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            "private directory keeps an access control list that gives other accounts access",
        ));
    }
    Ok(())
}

/// The macOS ACL calls Lockwell needs, from `<sys/acl.h>` in the system library. The `libc`
/// crate doesn't declare them.
#[cfg(target_os = "macos")]
mod macos_acl {
    use std::ffi::{c_int, c_void};
    use std::io;

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;
    /// `ACL_TYPE_EXTENDED`: macOS's own ACL type (`acl_type_t` is a C enum).
    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    /// `ACL_FIRST_ENTRY` (`acl_entry_id_t`).
    const ACL_FIRST_ENTRY: c_int = 0;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> Acl;
        fn acl_set_fd_np(fd: c_int, acl: Acl, acl_type: c_int) -> c_int;
        fn acl_init(count: c_int) -> Acl;
        fn acl_free(obj: *mut c_void) -> c_int;
        fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut AclEntry) -> c_int;
    }

    /// True when the open file `fd` has an extended ACL with at least 1 entry. A file system
    /// without ACLs has none.
    pub(super) fn has_entries(fd: c_int) -> io::Result<bool> {
        // SAFETY: `fd` is an open descriptor. The result is null or an ACL freed below.
        let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok(false),
                _ => Err(e),
            };
        }
        let mut entry: AclEntry = std::ptr::null_mut();
        // SAFETY: `acl` is a valid ACL and `entry` is a writable entry pointer.
        let found = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) } == 0;
        // SAFETY: `acl` came from acl_get_fd_np and is freed exactly once.
        unsafe { acl_free(acl) };
        Ok(found)
    }

    /// Replace the extended ACL of the open file `fd` with an empty one.
    pub(super) fn clear(fd: c_int) -> io::Result<()> {
        // SAFETY: acl_init allocates an empty ACL, freed below.
        let empty = unsafe { acl_init(0) };
        if empty.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is an open descriptor and `empty` a valid ACL.
        let failed = unsafe { acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) } != 0;
        let err = failed.then(io::Error::last_os_error);
        // SAFETY: `empty` came from acl_init and is freed exactly once.
        unsafe { acl_free(empty) };
        err.map_or(Ok(()), Err)
    }
}

/// True when a private directory owned by `owner` (a SID as text) is safe for `user`: the
/// user, or SYSTEM or the Administrators group, which can change any folder anyway. Any
/// other owner could give itself access again later, whatever ACL Lockwell sets.
#[cfg(any(windows, test))]
pub(crate) fn owner_may_hold_private_dir(owner: &str, user: &str) -> bool {
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    owner.eq_ignore_ascii_case(user) || owner == SYSTEM || owner == ADMINISTRATORS
}

#[cfg(windows)]
fn verify_private(path: &Path) -> LwResult<()> {
    let md = std::fs::symlink_metadata(path)
        .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "read private directory", &e))?;
    if crate::win::is_link_or_reparse(&md) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory is a link or reparse point"));
    }
    if !md.is_dir() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory isn't a directory"));
    }
    crate::win::restrict_dir_to_user(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup_from(pairs: &[(&str, &Path)]) -> impl Fn(&str) -> Option<OsString> {
        let owned: Vec<(String, OsString)> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), v.as_os_str().to_owned())).collect();
        move |key| owned.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }

    #[test]
    fn home_override_holds_every_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("lwhome");
        let dirs = AppDirs::resolve_with(lookup_from(&[(HOME_OVERRIDE_ENV, &base)])).unwrap();
        assert_eq!(dirs.data_dir, base);
        assert_eq!(dirs.journal_dir, base.join("journal"));
        assert_eq!(dirs.catalogue_path, base.join(CATALOGUE_FILE));
        assert_eq!(dirs.runtime_dir, base.join("run"));
        assert_eq!(dirs.mount_root, base.join("mounts"));
        assert_eq!(dirs.log_dir, base.join("logs"));
        assert_eq!(dirs.crash_dir, base.join("crash"));
        for loc in dirs.all_locations() {
            assert!(loc.starts_with(&base));
            assert!(loc.is_absolute());
        }
    }

    #[test]
    fn relative_home_override_is_refused() {
        let err = AppDirs::resolve_with(lookup_from(&[(HOME_OVERRIDE_ENV, Path::new("relative/dir"))])).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe);
        assert!(AppDirs::under_base(Path::new("relative")).is_err());
    }

    #[test]
    fn empty_home_override_is_ignored() {
        let lookup = |key: &str| {
            if key == HOME_OVERRIDE_ENV {
                Some(OsString::new())
            } else {
                std::env::var_os(key)
            }
        };
        let dirs = AppDirs::resolve_with(lookup);
        // Falls back to the platform default, which must not be empty.
        if let Ok(dirs) = dirs {
            assert!(dirs.data_dir.is_absolute());
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_is_local_app_data_not_roaming() {
        let dirs = AppDirs::resolve_with(|_| None).unwrap();
        assert!(dirs.data_dir.ends_with(APP_DIR_NAME));
        let text = dirs.data_dir.to_string_lossy().to_lowercase();
        assert!(text.contains(r"appdata\local"), "{text}");
        assert!(!text.contains("roaming"), "{text}");
    }

    #[test]
    fn xdg_layout_splits_state_and_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let run = tmp.path().join("run-user");
        let dirs = xdg_layout(&state, &run);
        assert_eq!(dirs.data_dir, state.join("lockwell"));
        assert_eq!(dirs.journal_dir, state.join("lockwell").join("journal"));
        assert_eq!(dirs.catalogue_path, state.join("lockwell").join(CATALOGUE_FILE));
        assert_eq!(dirs.runtime_dir, run.join("lockwell"));
        assert_eq!(dirs.mount_root, run.join("lockwell").join("mounts"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_requires_runtime_dir() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        // Like a real runtime folder: private to the user.
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = AppDirs::resolve_with(lookup_from(&[("HOME", tmp.path())])).unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);
        let dirs =
            AppDirs::resolve_with(lookup_from(&[("HOME", tmp.path()), ("XDG_RUNTIME_DIR", tmp.path())])).unwrap();
        assert_eq!(dirs.data_dir, tmp.path().join(".local").join("state").join("lockwell"));
        assert_eq!(dirs.mount_root, tmp.path().join("lockwell").join("mounts"));
    }

    /// Linux: an `XDG_RUNTIME_DIR` other accounts can use, such as `/tmp`, isn't trusted.
    /// Another account could make `lockwell` there first and keep Lockwell from starting,
    /// so the runtime and mount folders go in the state folder instead.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_shared_runtime_dir_is_replaced_by_a_private_one() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join(".local").join("state").join("lockwell");
        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        // What another account could leave there: something at `lockwell` that isn't a
        // private folder of this user. A link stands in for another account's folder here.
        std::os::unix::fs::symlink(tmp.path(), shared.join("lockwell")).unwrap();
        assert_eq!(ensure_private_dir(&shared.join("lockwell")).unwrap_err().code, ErrorCode::PathUnsafe);
        // No login runtime folder either (it's missing here).
        let no_login = tmp.path().join("no-login");
        for runtime in [shared.as_path(), Path::new("/tmp")] {
            let dirs =
                linux_default(&lookup_from(&[("HOME", tmp.path()), ("XDG_RUNTIME_DIR", runtime)]), &no_login).unwrap();
            assert_eq!(dirs.data_dir, state);
            assert_eq!(dirs.runtime_dir, state.join("run"), "{}", runtime.display());
            assert_eq!(dirs.mount_root, state.join("mounts"));
        }
        let dirs =
            linux_default(&lookup_from(&[("HOME", tmp.path()), ("XDG_RUNTIME_DIR", &shared)]), &no_login).unwrap();
        dirs.ensure_all().unwrap();
    }

    /// Linux: when `XDG_RUNTIME_DIR` can't be used, the login session's own runtime folder
    /// (`/run/user/<uid>`) is next, so the unlocked views stay out of the home folder, where
    /// backups and syncs would read them. A login folder that isn't private isn't used.
    #[cfg(unix)]
    #[test]
    fn the_login_runtime_folder_comes_before_the_state_folder() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join(".local").join("state").join("lockwell");
        let login = tmp.path().join("run-user-1000");
        std::fs::create_dir(&login).unwrap();
        std::fs::set_permissions(&login, std::fs::Permissions::from_mode(0o700)).unwrap();
        let shared_tmp = |login: &Path| {
            linux_default(&lookup_from(&[("HOME", tmp.path()), ("XDG_RUNTIME_DIR", Path::new("/tmp"))]), login).unwrap()
        };
        let dirs = shared_tmp(&login);
        assert_eq!(dirs.data_dir, state);
        assert_eq!(dirs.runtime_dir, login.join("lockwell"));
        assert_eq!(dirs.mount_root, login.join("lockwell").join("mounts"));
        // A private XDG_RUNTIME_DIR still comes first.
        let own = tmp.path().join("own-run");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dirs = linux_default(&lookup_from(&[("HOME", tmp.path()), ("XDG_RUNTIME_DIR", &own)]), &login).unwrap();
        assert_eq!(dirs.mount_root, own.join("lockwell").join("mounts"));
        // A login folder others can use is skipped.
        std::fs::set_permissions(&login, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(shared_tmp(&login).mount_root, state.join("mounts"));
    }

    /// Only a real directory of this user that group and others can't use is private.
    #[cfg(unix)]
    #[test]
    fn private_runtime_bases() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let mode = |bits: u32| std::fs::set_permissions(&run, std::fs::Permissions::from_mode(bits)).unwrap();
        mode(0o700);
        assert!(is_private_runtime_base(&run));
        for bits in [0o755, 0o750, 0o710, 0o701, 0o1777, 0o770] {
            mode(bits);
            assert!(!is_private_runtime_base(&run), "mode {bits:o}");
        }
        mode(0o700);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&run, &link).unwrap();
        assert!(!is_private_runtime_base(&link), "a link");
        let file = tmp.path().join("file");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!is_private_runtime_base(&file), "a file");
        assert!(!is_private_runtime_base(&tmp.path().join("missing")));
        assert!(!is_private_runtime_base(Path::new("/tmp")));
        // Another account's private folder: root's home, when this test doesn't run as root.
        let root_home = Path::new("/root");
        if crate::unix::euid() != 0 && std::fs::symlink_metadata(root_home).is_ok_and(|md| md.is_dir()) {
            assert!(!is_private_runtime_base(root_home));
        }
    }

    #[test]
    fn ensure_private_dir_creates_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(&tmp.path().join("a").join("b")).unwrap();
        dirs.ensure_all().unwrap();
        dirs.ensure_all().unwrap();
        for d in dirs.private_dirs() {
            assert!(std::fs::symlink_metadata(d).unwrap().is_dir());
        }
        assert!(!dirs.catalogue_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in dirs.private_dirs() {
                let mode = std::fs::metadata(d).unwrap().permissions().mode();
                assert_eq!(mode & 0o7777, 0o700);
            }
        }
    }

    #[test]
    fn ensure_private_dir_refuses_relative_and_files() {
        assert_eq!(ensure_private_dir(Path::new("rel")).unwrap_err().code, ErrorCode::PathUnsafe);
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(ensure_private_dir(&file).unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_tightens_mode_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let open = tmp.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&open).unwrap();
        assert_eq!(std::fs::metadata(&open).unwrap().permissions().mode() & 0o7777, 0o700);

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&open, &link).unwrap();
        assert_eq!(ensure_private_dir(&link).unwrap_err().code, ErrorCode::PathUnsafe);
    }

    /// macOS: a folder made below one with an inheritable "allow" entry gets that entry,
    /// which overrides mode 0700. The private folders must not keep it.
    #[cfg(target_os = "macos")]
    #[test]
    fn ensure_private_dir_removes_an_inherited_acl_on_macos() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let out = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow list,search,add_file,file_inherit,directory_inherit"])
            .arg(&shared)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let has_acl = |dir: &Path| macos_acl::has_entries(std::fs::File::open(dir).unwrap().as_raw_fd()).unwrap();
        // A folder that already inherited it, and fresh ones below it.
        let existing = shared.join("existing");
        std::fs::create_dir(&existing).unwrap();
        assert!(has_acl(&existing), "the test needs an inherited entry to start with");
        let dirs = AppDirs::under_base(&shared.join("lw")).unwrap();
        ensure_private_dir(&existing).unwrap();
        dirs.ensure_all().unwrap();
        for dir in std::iter::once(existing.as_path()).chain(dirs.private_dirs()) {
            assert!(!has_acl(dir), "{} kept its ACL", dir.display());
        }
        // A session folder made later inherits nothing either.
        let session = dirs.mount_root.join("session");
        std::fs::create_dir(&session).unwrap();
        assert!(!has_acl(&session));
        assert!(has_acl(&shared), "the folder above isn't Lockwell's and is left alone");
    }

    #[test]
    fn private_dir_owners() {
        let me = "S-1-5-21-1-2-3-1001";
        assert!(owner_may_hold_private_dir(me, me));
        assert!(owner_may_hold_private_dir("s-1-5-21-1-2-3-1001", me));
        assert!(owner_may_hold_private_dir("S-1-5-18", me), "SYSTEM");
        assert!(owner_may_hold_private_dir("S-1-5-32-544", me), "Administrators");
        assert!(!owner_may_hold_private_dir("S-1-5-21-1-2-3-1002", me), "another user");
        assert!(!owner_may_hold_private_dir("S-1-5-32-545", me), "Users");
        assert!(!owner_may_hold_private_dir("S-1-1-0", me), "Everyone");
    }

    #[cfg(windows)]
    #[test]
    fn ensure_private_dir_allows_only_the_user_on_windows() {
        // LOCKWELL_HOME can point anywhere, for example below C:\, where new folders
        // inherit read access for every user. The ACL must be set, not inherited.
        let me = crate::identity::user_identity().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let fresh = tmp.path().join("fresh");
        let existing = tmp.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        for dir in [&fresh, &existing] {
            ensure_private_dir(dir).unwrap();
            let (protected, sids) = crate::test_support::dacl_summary(dir);
            assert!(protected, "{} must not inherit its parent's ACL", dir.display());
            assert!(sids.contains(&me), "{sids:?}");
            for sid in &sids {
                assert!(sid == &me || sid == "S-1-5-18", "{} grants access to {sid}", dir.display());
            }
            // The user can still use it.
            std::fs::write(dir.join("probe"), b"x").unwrap();
            std::fs::remove_file(dir.join("probe")).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn ensure_private_dir_refuses_junction() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("junction");
        crate::test_support::create_junction(&link, &target);
        assert!(std::fs::metadata(&link).unwrap().is_dir(), "junction should resolve to a directory");
        assert_eq!(ensure_private_dir(&link).unwrap_err().code, ErrorCode::PathUnsafe);
    }
}
