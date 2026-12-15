//! Mount target allocation (plan sections 2.2, 4.4, 6.3 step 6 and 9).
//!
//! * Windows: a free drive letter. `V`, `W`, `X`, `Y`, `Z` first, then `U` down to `D`.
//!   Never `A`, `B` or `C`. A letter counts as used when `GetLogicalDrives` reports it, when
//!   a DOS device is defined for it, when the user has a remembered network mapping for it
//!   (`HKCU\Network\<letter>`), or when this process already handed it out and it hasn't
//!   been released yet.
//! * macOS and Linux: `<mount_root>/<session-id>`, created as a new private empty directory.
//!   The mount root is refused when a sync service copies a folder above it (the service
//!   would upload every unlocked file), and carries a `CACHEDIR.TAG`, so backup tools that
//!   honour cache tags skip the unlocked views (see [`crate::appdirs`]).
//!
//! Another program can still take a free drive letter between allocation and mount. The
//! engine then reports `MOUNT_FAILED` and the controller allocates again.

use std::path::{Path, PathBuf};

use lockwell_core::{ErrorCode, LwError, LwResult, SessionId};

use crate::appdirs::AppDirs;

/// Drive letters in the order they are tried. `A`, `B` and `C` are never used.
pub const DRIVE_LETTER_PREFERENCE: [char; 23] =
    ['V', 'W', 'X', 'Y', 'Z', 'U', 'T', 'S', 'R', 'Q', 'P', 'O', 'N', 'M', 'L', 'K', 'J', 'I', 'H', 'G', 'F', 'E', 'D'];

/// Where one unlock session mounts its decrypted view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountTargetSpec {
    /// A Windows drive letter. The mount point is the drive root, for example `V:\`.
    DriveLetter { session_id: SessionId, letter: char },
    /// An empty private directory created for this session (macOS, Linux).
    Directory { session_id: SessionId, path: PathBuf },
}

impl MountTargetSpec {
    pub fn session_id(&self) -> SessionId {
        match self {
            MountTargetSpec::DriveLetter { session_id, .. } | MountTargetSpec::Directory { session_id, .. } => {
                *session_id
            }
        }
    }

    /// The absolute mount point to pass to the engine worker as `mountPoint`.
    pub fn mount_point(&self) -> PathBuf {
        match self {
            MountTargetSpec::DriveLetter { letter, .. } => PathBuf::from(format!("{letter}:\\")),
            MountTargetSpec::Directory { path, .. } => path.clone(),
        }
    }
}

/// Bit for `letter` in a `GetLogicalDrives` style mask (bit 0 is `A`). 0 for non-letters.
pub fn drive_letter_bit(letter: char) -> u32 {
    let upper = letter.to_ascii_uppercase();
    if upper.is_ascii_uppercase() {
        1u32 << (upper as u8 - b'A')
    } else {
        0
    }
}

/// First letter in [`DRIVE_LETTER_PREFERENCE`] whose bit isn't set in `used_mask`.
pub fn pick_drive_letter(used_mask: u32) -> Option<char> {
    DRIVE_LETTER_PREFERENCE.iter().copied().find(|c| used_mask & drive_letter_bit(*c) == 0)
}

impl AppDirs {
    /// Allocate a fresh mount target for `session_id`. See the module docs.
    pub fn allocate_mount_target(&self, session_id: SessionId) -> LwResult<MountTargetSpec> {
        allocate_platform(self, session_id)
    }

    /// Give a mount target back after the engine has unmounted it.
    ///
    /// Drive letter: verify there is no mapping before dropping the in-process reservation.
    /// Directory: removed only if it is still the expected real, empty directory inside
    /// [`AppDirs::mount_root`]. A non-empty or still mounted directory is left in place
    /// (`ITEM_BUSY`). A link is left in place (`PATH_UNSAFE`). Already gone is success.
    pub fn release_mount_target(&self, spec: &MountTargetSpec) -> LwResult<()> {
        match spec {
            MountTargetSpec::DriveLetter { letter, .. } => release_letter(*letter),
            MountTargetSpec::Directory { session_id, path } => release_directory(self, *session_id, path),
        }
    }

    /// Detach the mount of a session whose engine process has exited, so the directory can
    /// be released. Call it only then: it never asks the engine.
    ///
    /// A Windows drive ends with the process that served it, so a drive letter has nothing
    /// to detach. A FUSE mount on macOS and Linux outlives its process: every access then
    /// fails ("Transport endpoint is not connected" on Linux) and the directory can't be
    /// removed until the mount is detached. Nothing can reach the vault through it any
    /// more, so detaching loses nothing that isn't lost already.
    ///
    /// Only the session's own directory in [`AppDirs::mount_root`] is touched. A directory
    /// that isn't a mount point, or is gone, is success. Linux runs `fusermount3 -u -z`
    /// (`fusermount` for FUSE 2), macOS `umount`, with argument arrays. `ITEM_BUSY` when the
    /// directory is still a mount point afterwards.
    pub fn detach_dead_mount(&self, spec: &MountTargetSpec) -> LwResult<()> {
        match spec {
            MountTargetSpec::DriveLetter { .. } => Ok(()),
            MountTargetSpec::Directory { session_id, path } => {
                if *path != self.mount_root.join(session_id.to_canonical()) {
                    return Err(LwError::internal(
                        "mount directory isn't the session's directory inside the mount root",
                    ));
                }
                detach_directory(path)
            }
        }
    }
}

/// True when `path` is a mount point: it can't be inspected (a dead FUSE mount) or sits on
/// another device than its parent. `None` when it doesn't exist.
#[cfg(unix)]
fn is_mount_point(path: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().and_then(|p| std::fs::symlink_metadata(p).ok());
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(true),
        Ok(md) => Some(parent.is_none_or(|parent| parent.dev() != md.dev())),
    }
}

#[cfg(unix)]
fn detach_directory(path: &Path) -> LwResult<()> {
    if is_mount_point(path) != Some(true) {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    let commands: [(&str, &[&str]); 1] = [("/sbin/umount", &[])];
    #[cfg(not(target_os = "macos"))]
    let commands: [(&str, &[&str]); 2] = [("fusermount3", &["-u", "-z"]), ("fusermount", &["-u", "-z"])];
    for (program, args) in commands {
        let status = std::process::Command::new(program)
            .args(args)
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match status {
            Ok(_) if is_mount_point(path) != Some(true) => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(LwError::from_io(ErrorCode::ItemBusy, "detaching the mount of a stopped engine", &e)),
        }
    }
    Err(LwError::new(
        ErrorCode::ItemBusy,
        format!("the mount at {} outlived its engine and couldn't be detached", path.display()),
    ))
}

#[cfg(windows)]
fn detach_directory(_path: &Path) -> LwResult<()> {
    Ok(())
}

/// [`AppDirs::allocate_mount_target`] with the directories from [`AppDirs::resolve`].
pub fn allocate_mount_target(session_id: SessionId) -> LwResult<MountTargetSpec> {
    AppDirs::resolve()?.allocate_mount_target(session_id)
}

/// [`AppDirs::release_mount_target`] with the directories from [`AppDirs::resolve`].
pub fn release_mount_target(spec: &MountTargetSpec) -> LwResult<()> {
    AppDirs::resolve()?.release_mount_target(spec)
}

/// [`AppDirs::detach_dead_mount`] with the directories from [`AppDirs::resolve`].
pub fn detach_dead_mount(spec: &MountTargetSpec) -> LwResult<()> {
    AppDirs::resolve()?.detach_dead_mount(spec)
}

#[cfg(windows)]
mod letters {
    use std::sync::{Mutex, PoisonError};

    use lockwell_core::{ErrorCode, LwError, LwResult, SessionId};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW};

    use super::{MountTargetSpec, drive_letter_bit, pick_drive_letter};
    use crate::win::wide_str;

    /// Letters handed out by this process and not yet released.
    static RESERVED: Mutex<u32> = Mutex::new(0);

    pub(super) fn allocate(session_id: SessionId) -> LwResult<MountTargetSpec> {
        let mut reserved = RESERVED.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: no arguments. Returns 0 on failure.
        let logical = unsafe { GetLogicalDrives() };
        if logical == 0 {
            return Err(LwError::new(
                ErrorCode::MountFailed,
                format!("couldn't list drive letters: {}", std::io::Error::last_os_error()),
            ));
        }
        let mut used = logical | *reserved;
        loop {
            let letter = pick_drive_letter(used)
                .ok_or_else(|| LwError::new(ErrorCode::MountFailed, "no free drive letter between D and Z"))?;
            let bit = drive_letter_bit(letter);
            if dos_device_defined(letter) || remembered_network_drive(letter) {
                used |= bit;
                continue;
            }
            *reserved |= bit;
            return Ok(MountTargetSpec::DriveLetter { session_id, letter });
        }
    }

    pub(super) fn release(letter: char) -> LwResult<()> {
        let mut reserved = RESERVED.lock().unwrap_or_else(PoisonError::into_inner);
        if dos_device_defined(letter) {
            return Err(LwError::new(ErrorCode::ItemBusy, "the drive letter is still mapped"));
        }
        *reserved &= !drive_letter_bit(letter);
        Ok(())
    }

    /// True if a DOS device name exists for `X:`. Unknown errors count as defined.
    fn dos_device_defined(letter: char) -> bool {
        let name = wide_str(&format!("{letter}:"));
        let mut target = vec![0u16; 1024];
        // SAFETY: `name` is NUL-terminated and `target` is writable for its full length.
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if n != 0 {
            return true;
        }
        // SAFETY: reads the calling thread's last error code.
        let err = unsafe { GetLastError() };
        err != ERROR_FILE_NOT_FOUND
    }

    /// True if the user has a remembered (persistent) network mapping for the letter, which
    /// Windows reconnects on its own. Unknown errors count as remembered.
    fn remembered_network_drive(letter: char) -> bool {
        let subkey = wide_str(&format!("Network\\{letter}"));
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `subkey` is NUL-terminated and `key` receives a handle closed below.
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) };
        if rc == ERROR_SUCCESS {
            // SAFETY: `key` is the handle opened above, closed exactly once.
            unsafe { RegCloseKey(key) };
            return true;
        }
        rc != ERROR_FILE_NOT_FOUND
    }
}

#[cfg(windows)]
fn allocate_platform(_dirs: &AppDirs, session_id: SessionId) -> LwResult<MountTargetSpec> {
    letters::allocate(session_id)
}

#[cfg(windows)]
fn release_letter(letter: char) -> LwResult<()> {
    letters::release(letter)
}

#[cfg(unix)]
fn release_letter(_letter: char) -> LwResult<()> {
    Err(LwError::new(ErrorCode::PathUnsafe, "drive letters exist only on Windows"))
}

#[cfg(unix)]
fn allocate_platform(dirs: &AppDirs, session_id: SessionId) -> LwResult<MountTargetSpec> {
    use std::os::unix::fs::DirBuilderExt;

    use crate::appdirs::ensure_private_dir;

    if let Some(parent) = dirs.mount_root.parent() {
        ensure_private_dir(parent)?;
    }
    ensure_private_dir(&dirs.mount_root)?;
    refuse_synced_mount_root(&dirs.mount_root)?;
    tag_for_backup_tools(&dirs.mount_root);
    let path = dirs.mount_root.join(session_id.to_canonical());
    std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            LwError::new(ErrorCode::DestinationExists, "mount directory for this session already exists")
        } else {
            LwError::from_io(ErrorCode::MountFailed, "create mount directory", &e)
        }
    })?;
    // Owner, mode and no-link checks through a handle.
    ensure_private_dir(&path)?;
    let mut entries =
        std::fs::read_dir(&path).map_err(|e| LwError::from_io(ErrorCode::MountFailed, "read mount directory", &e))?;
    if entries.next().is_some() {
        return Err(LwError::new(ErrorCode::MountFailed, "new mount directory isn't empty"));
    }
    Ok(MountTargetSpec::Directory { session_id, path })
}

/// `MOUNT_FAILED` when a sync service copies `root` or a folder above it to other devices
/// ([`crate::sync::sync_service_now`]). It would upload the decrypted files of every unlocked
/// item, and its copies would outlive the lock. On Linux this can only happen with the state
/// folder fallback in the home folder, or with `LOCKWELL_HOME`. On macOS the root is in
/// `~/Library/Application Support`, which only a service that syncs the whole home folder
/// copies.
#[cfg(unix)]
fn refuse_synced_mount_root(root: &Path) -> LwResult<()> {
    match crate::sync::sync_service_now(root) {
        None => Ok(()),
        Some(service) => Err(LwError::new(
            ErrorCode::MountFailed,
            format!(
                "Lockwell opens unlocked items in {}, inside a folder that {service} syncs to other devices. It would \
                 copy the unlocked files there, so nothing was unlocked. Stop syncing that folder, then try again.",
                root.display()
            ),
        )),
    }
}

/// The cache directory tag (<https://bford.info/cachedir/>) for the mount root. borg, restic
/// and GNU tar skip a tagged folder with `--exclude-caches`.
#[cfg(unix)]
pub(crate) const CACHEDIR_TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
# This file is a cache directory tag created by Lockwell.\n\
# Lockwell mounts unlocked items in this folder. Backup tools that honour this tag skip it.\n\
# For information about cache directory tags, see https://bford.info/cachedir/\n";

/// Put [`CACHEDIR_TAG`] in the mount root once. Best effort: a backup tool that skips the
/// folder is a bonus, so a failure here doesn't stop an unlock. The root is private, and
/// `create_new` never follows a link at the name.
#[cfg(unix)]
fn tag_for_backup_tools(root: &Path) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let tag = root.join("CACHEDIR.TAG");
    if let Ok(mut file) = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tag)
        && file.write_all(CACHEDIR_TAG.as_bytes()).is_err()
    {
        // A partial tag doesn't count for backup tools. Try again next time.
        let _ = std::fs::remove_file(&tag);
    }
}

fn release_directory(dirs: &AppDirs, session_id: SessionId, path: &Path) -> LwResult<()> {
    if path != dirs.mount_root.join(session_id.to_canonical()) {
        return Err(LwError::internal("mount directory isn't the session's directory inside the mount root"));
    }
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(LwError::from_io(ErrorCode::MountFailed, "read mount directory", &e)),
    };
    if is_link(&md) || !md.is_dir() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "mount directory was replaced by a link or a file"));
    }
    // remove_dir never removes contents. A non-empty or still mounted directory fails.
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) if is_busy_or_not_empty(&e) => Err(LwError::new(
            ErrorCode::ItemBusy,
            "mount directory isn't empty or is still mounted, so it was left in place",
        )),
        Err(e) => Err(LwError::from_io(ErrorCode::MountFailed, "remove mount directory", &e)),
    }
}

fn is_link(md: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        crate::win::is_link_or_reparse(md)
    }
    #[cfg(unix)]
    {
        md.file_type().is_symlink()
    }
}

fn is_busy_or_not_empty(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    if matches!(e.kind(), K::DirectoryNotEmpty | K::ResourceBusy) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(e.raw_os_error(), Some(libc::EBUSY) | Some(libc::ENOTEMPTY) | Some(libc::EEXIST))
    }
    #[cfg(windows)]
    {
        // ERROR_DIR_NOT_EMPTY 145, ERROR_SHARING_VIOLATION 32, ERROR_BUSY 170.
        matches!(e.raw_os_error(), Some(145) | Some(32) | Some(170))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask(letters: &str) -> u32 {
        letters.chars().map(drive_letter_bit).fold(0, |a, b| a | b)
    }

    #[test]
    fn preference_order_and_exclusions() {
        assert_eq!(pick_drive_letter(0), Some('V'));
        assert_eq!(pick_drive_letter(mask("V")), Some('W'));
        assert_eq!(pick_drive_letter(mask("VWXYZ")), Some('U'));
        assert_eq!(pick_drive_letter(mask("VWXYZU")), Some('T'));
        assert_eq!(pick_drive_letter(mask("DEFGHIJKLMNOPQRSTUVWXYZ")), None, "A, B and C must never be used");
        assert_eq!(pick_drive_letter(mask("EFGHIJKLMNOPQRSTUVWXYZ")), Some('D'));
        assert!(!DRIVE_LETTER_PREFERENCE.contains(&'A'));
        assert!(!DRIVE_LETTER_PREFERENCE.contains(&'B'));
        assert!(!DRIVE_LETTER_PREFERENCE.contains(&'C'));
        let mut sorted = DRIVE_LETTER_PREFERENCE.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 23);
    }

    #[test]
    fn every_returned_letter_is_free() {
        // Walk all masks over V..Z plus a few others: the pick is never a used letter.
        for m in 0u32..(1 << 10) {
            let used = (m & 0x1f) << 21 | ((m >> 5) & 0x1f) << 3;
            if let Some(c) = pick_drive_letter(used) {
                assert_eq!(used & drive_letter_bit(c), 0);
                assert!(c >= 'D');
            }
        }
    }

    #[test]
    fn mount_point_forms() {
        let sid = SessionId::new_random();
        let d = MountTargetSpec::DriveLetter { session_id: sid, letter: 'V' };
        assert_eq!(d.mount_point(), PathBuf::from("V:\\"));
        assert_eq!(d.session_id(), sid);
    }

    #[cfg(windows)]
    #[test]
    fn windows_allocation_skips_used_and_reserved_letters() {
        use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
        let dirs = AppDirs::under_base(&std::env::temp_dir().join("lw-unused")).unwrap();
        let a = dirs.allocate_mount_target(SessionId::new_random()).unwrap();
        let b = dirs.allocate_mount_target(SessionId::new_random()).unwrap();
        // SAFETY: no arguments.
        let logical = unsafe { GetLogicalDrives() };
        let (MountTargetSpec::DriveLetter { letter: la, .. }, MountTargetSpec::DriveLetter { letter: lb, .. }) =
            (&a, &b)
        else {
            panic!("Windows must allocate drive letters");
        };
        assert_ne!(la, lb, "a reserved letter must not be handed out twice");
        for l in [*la, *lb] {
            assert_eq!(logical & drive_letter_bit(l), 0, "{l}: is in use");
            assert!(!matches!(l, 'A' | 'B' | 'C'));
        }
        dirs.release_mount_target(&a).unwrap();
        dirs.release_mount_target(&b).unwrap();
        assert!(!dirs.mount_root.exists(), "drive letter allocation must not create directories");
    }

    #[test]
    fn release_directory_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        dirs.ensure_all().unwrap();
        let sid = SessionId::new_random();
        let path = dirs.mount_root.join(sid.to_canonical());

        // Already gone is fine.
        let spec = MountTargetSpec::Directory { session_id: sid, path: path.clone() };
        dirs.release_mount_target(&spec).unwrap();

        // Non-empty is never removed.
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep.txt"), b"data").unwrap();
        assert_eq!(dirs.release_mount_target(&spec).unwrap_err().code, ErrorCode::ItemBusy);
        assert!(path.join("keep.txt").exists());

        // Empty is removed.
        std::fs::remove_file(path.join("keep.txt")).unwrap();
        dirs.release_mount_target(&spec).unwrap();
        assert!(!path.exists());

        // A path outside the mount root is refused without touching it.
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let bad = MountTargetSpec::Directory { session_id: sid, path: outside.clone() };
        assert_eq!(dirs.release_mount_target(&bad).unwrap_err().code, ErrorCode::Internal);
        assert!(outside.exists());
    }

    /// Without a mount there's nothing to detach, and nothing outside the session's own
    /// directory is ever touched. A real dead FUSE mount is covered by the Linux run with
    /// FUSE (a killed worker, then `lockwell lock`).
    #[test]
    fn detaching_touches_only_the_sessions_own_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        dirs.ensure_all().unwrap();
        let sid = SessionId::new_random();
        let path = dirs.mount_root.join(sid.to_canonical());
        let spec = MountTargetSpec::Directory { session_id: sid, path: path.clone() };
        dirs.detach_dead_mount(&spec).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep.txt"), b"data").unwrap();
        dirs.detach_dead_mount(&spec).unwrap();
        assert!(path.join("keep.txt").exists(), "a plain directory isn't a mount");
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let bad = MountTargetSpec::Directory { session_id: sid, path: outside };
        assert_eq!(dirs.detach_dead_mount(&bad).unwrap_err().code, ErrorCode::Internal);
        let letter = MountTargetSpec::DriveLetter { session_id: sid, letter: 'V' };
        dirs.detach_dead_mount(&letter).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn release_directory_refuses_junction() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        dirs.ensure_all().unwrap();
        let sid = SessionId::new_random();
        let path = dirs.mount_root.join(sid.to_canonical());
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        crate::test_support::create_junction(&path, &target);
        let spec = MountTargetSpec::Directory { session_id: sid, path: path.clone() };
        assert_eq!(dirs.release_mount_target(&spec).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_allocation_creates_private_empty_dir() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(tmp.path()).unwrap();
        let sid = SessionId::new_random();
        let spec = dirs.allocate_mount_target(sid).unwrap();
        let MountTargetSpec::Directory { path, .. } = &spec else { panic!("expected a directory") };
        assert_eq!(path, &dirs.mount_root.join(sid.to_canonical()));
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o7777, 0o700);
        assert_eq!(std::fs::metadata(&dirs.mount_root).unwrap().permissions().mode() & 0o7777, 0o700);
        // Same session again: exists, refused.
        assert_eq!(dirs.allocate_mount_target(sid).unwrap_err().code, ErrorCode::DestinationExists);
        dirs.release_mount_target(&spec).unwrap();
        assert!(!path.exists());
        // Backup tools that honour cache tags skip the unlocked views.
        let tag = std::fs::read_to_string(dirs.mount_root.join("CACHEDIR.TAG")).unwrap();
        assert!(tag.starts_with("Signature: 8a477f597d28d172789f06886806bc55"), "{tag}");
        assert_eq!(tag, CACHEDIR_TAG);
    }

    /// A mount root inside a folder a sync service copies is refused before any session
    /// folder is made: the service would upload the decrypted files.
    #[cfg(unix)]
    #[test]
    fn a_mount_root_in_a_synced_folder_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let synced = tmp.path().join("Sync");
        std::fs::create_dir_all(synced.join(".stfolder")).unwrap();
        let dirs = AppDirs::under_base(&synced.join("lockwell")).unwrap();
        let sid = SessionId::new_random();
        let err = dirs.allocate_mount_target(sid).unwrap_err();
        assert_eq!(err.code, ErrorCode::MountFailed);
        assert!(err.message.contains("Syncthing"), "{}", err.message);
        assert!(!dirs.mount_root.join(sid.to_canonical()).exists());
        // Elsewhere the same layout is fine.
        let plain = AppDirs::under_base(&tmp.path().join("plain").join("lockwell")).unwrap();
        let spec = plain.allocate_mount_target(sid).unwrap();
        plain.release_mount_target(&spec).unwrap();
    }

    /// A link at the tag's name is left alone, never written through.
    #[cfg(unix)]
    #[test]
    fn the_backup_tag_never_follows_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under_base(&tmp.path().join("lw")).unwrap();
        dirs.ensure_all().unwrap();
        let elsewhere = tmp.path().join("elsewhere.txt");
        std::os::unix::fs::symlink(&elsewhere, dirs.mount_root.join("CACHEDIR.TAG")).unwrap();
        let spec = dirs.allocate_mount_target(SessionId::new_random()).unwrap();
        assert!(!elsewhere.exists(), "nothing was written through the link");
        dirs.release_mount_target(&spec).unwrap();
    }
}
