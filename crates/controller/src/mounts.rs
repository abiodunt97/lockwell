//! Lockwell mounts this computer can see, for the stale claim recovery (plan section 7.2).
//!
//! After a controller stops, its worker keeps a drive while files on it are open and exits
//! only once it could unmount (`docs/engine-worker-protocol.md` section 1). Such a drive may
//! belong to any item, and its worker may still write to that item's vault, so clearing a
//! claim waits until it's gone.
//!
//! * Windows: a drive letter whose DOS device is a mount manager volume
//!   (`\Device\Volume{...}`, which is how WinFsp mounts a drive) or a WinFsp device, with
//!   the volume label Lockwell mounts with ([`VOLUME_NAME`]) and a FUSE file system. For
//!   every other letter only the DOS device name is read, so a network drive, a disk or
//!   anything else is never touched.
//! * macOS and Linux: a session folder under Lockwell's mount root that is a mount point
//!   or isn't empty.
//!
//! A drive or folder that doesn't answer within [`ANSWER_WAIT`] counts as a Lockwell
//! mount: a worker that stopped answering is exactly what the check is for. The mount
//! points of this controller's own sessions are skipped, never queried.
//!
//! Also what's left at a session's own mount point on macOS and Linux after its volume went
//! away without Lockwell ([`mount_point_state`]), and making that folder safe
//! ([`secure_vanished`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

/// Lists Lockwell mounts on this computer, skipping the given mount points of this
/// controller's own sessions.
pub type MountScan = Arc<dyn Fn(&[PathBuf]) -> Vec<PathBuf> + Send + Sync>;

/// The volume name `lockwell_operations::session::unlock` mounts every item with.
pub use lockwell_operations::session::VOLUME_NAME;

/// How long 1 drive or folder may take to answer before it counts as a Lockwell mount.
pub const ANSWER_WAIT: Duration = Duration::from_secs(5);

/// The real scan of this computer.
pub fn default_scan() -> MountScan {
    Arc::new(lockwell_mounts)
}

/// Lockwell mounts on this computer other than `skip`. See the module docs.
pub fn lockwell_mounts(skip: &[PathBuf]) -> Vec<PathBuf> {
    platform::scan(skip)
}

/// True when `mount_point` is still the drive of a Lockwell item: on Windows a folder whose
/// volume has Lockwell's label and a FUSE file system, answered within [`ANSWER_WAIT`]. So a
/// drive that took the letter after an item's drive went away (a USB stick, a network
/// drive) is never opened as the item. Other platforms mount in private folders, where an
/// existing folder that answers within [`ANSWER_WAIT`] is enough.
pub fn is_lockwell_drive(mount_point: &Path) -> bool {
    platform::is_lockwell_drive(mount_point)
}

/// What is at a session's mount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountPointState {
    /// A volume is on it, or that can't be told (it doesn't answer as a folder would). Always
    /// on Windows, where a drive letter that went away leaves nothing a program could write to.
    Mounted,
    /// The mount point is gone.
    Gone,
    /// An ordinary folder on the disk of its parent: the volume went away without Lockwell
    /// (ejected in the file manager, `diskutil unmount`, `fusermount3 -u`). A program that
    /// saves by path would write there, unencrypted.
    Vanished,
}

/// Looks at a session's mount point ([`MountPointState`]).
pub type VolumeCheck = Arc<dyn Fn(&Path) -> MountPointState + Send + Sync>;

/// What is at `mount_point`. macOS and Linux: [`MountPointState::Vanished`] when it's a folder
/// on the same device as its parent, the check the worker makes too. Anything that can't be
/// read counts as mounted, so a dead or busy volume is never taken for an empty folder.
pub fn mount_point_state(mount_point: &Path) -> MountPointState {
    platform::mount_point_state(mount_point)
}

/// Where the files that programs saved into the folder of a vanished volume are moved:
/// `<mount point>.unsaved`, next to it in Lockwell's private mount folder.
pub fn unsaved_folder(mount_point: &Path) -> PathBuf {
    let mut name = mount_point.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(".unsaved");
    mount_point.with_file_name(name)
}

/// Make the folder of a volume that went away safe: nothing can be made in it any more (no
/// write permission for anyone), and whatever programs saved there is moved, never deleted, to
/// [`unsaved_folder`], so the session's folder is empty and the session can end. Returns that
/// folder and how many entries were moved when there were any. Only call it for
/// [`MountPointState::Vanished`]: it never touches a mounted volume.
#[cfg(unix)]
pub fn secure_vanished(mount_point: &Path) -> std::io::Result<Option<(PathBuf, usize)>> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let closed = std::fs::Permissions::from_mode(0o500);
    std::fs::set_permissions(mount_point, closed.clone())?;
    let mut entries = std::fs::read_dir(mount_point)?.peekable();
    if entries.peek().is_none() {
        return Ok(None);
    }
    let unsaved = unsaved_folder(mount_point);
    match std::fs::DirBuilder::new().mode(0o700).create(&unsaved) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    if !std::fs::symlink_metadata(&unsaved)?.is_dir() {
        return Err(std::io::Error::other("the folder for unsaved files isn't a folder"));
    }
    // Moving entries out needs write permission for a moment. Something made in that moment
    // is moved at the next check.
    std::fs::set_permissions(mount_point, std::fs::Permissions::from_mode(0o700))?;
    let mut moved = 0;
    let result = (|| -> std::io::Result<()> {
        for entry in entries {
            let entry = entry?;
            let mut target = unsaved.join(entry.file_name());
            let mut n = 1;
            while std::fs::symlink_metadata(&target).is_ok() {
                n += 1;
                let mut name = entry.file_name();
                name.push(format!(" ({n})"));
                target = unsaved.join(name);
            }
            std::fs::rename(entry.path(), &target)?;
            moved += 1;
        }
        Ok(())
    })();
    let restored = std::fs::set_permissions(mount_point, closed);
    result?;
    restored?;
    Ok(Some((unsaved, moved)))
}

/// `query(arg)` on a thread of its own. `None` when it doesn't answer within
/// [`ANSWER_WAIT`]. A thread that never answers is left behind: it holds nothing.
fn answered<A, T>(arg: A, query: fn(A) -> T) -> Option<T>
where
    A: Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("lockwell-mount-scan".into()).spawn(move || {
        let _ = tx.send(query(arg));
    });
    if spawned.is_err() {
        return None;
    }
    rx.recv_timeout(ANSWER_WAIT).ok()
}

/// True when `a` and `b` name the same mount point. Drive letters compare without case.
pub fn same_mount_point(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        let key = |p: &Path| p.to_string_lossy().trim_end_matches(['\\', '/']).to_ascii_uppercase();
        key(a) == key(b)
    } else {
        a == b
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, GetVolumeInformationW, QueryDosDeviceW};
    use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetThreadErrorMode};

    use super::{VOLUME_NAME, answered, same_mount_point};

    pub(super) fn scan(skip: &[PathBuf]) -> Vec<PathBuf> {
        // SAFETY: no arguments. 0 on failure, which then lists nothing.
        let mask = unsafe { GetLogicalDrives() };
        let mut found = Vec::new();
        for (bit, letter) in ('A'..='Z').enumerate() {
            let root = PathBuf::from(format!("{letter}:\\"));
            if mask & (1 << bit) == 0 || skip.iter().any(|own| same_mount_point(own, &root)) {
                continue;
            }
            // The object manager's name for the letter. No I/O reaches the drive.
            let Some(device) = dos_device(letter) else { continue };
            if !could_be_winfsp(&device) {
                continue;
            }
            match answered(root.clone(), volume_info) {
                Some(Some((label, file_system))) => {
                    if is_lockwell_volume(&label, &file_system) {
                        found.push(root);
                    }
                }
                // The volume answered with an error: it can't be told apart, and it isn't
                // serving files either.
                Some(None) => {}
                None => found.push(root),
            }
        }
        found
    }

    /// WinFsp drives are mount manager volumes, or WinFsp devices when they bypass it.
    pub(super) fn could_be_winfsp(device: &str) -> bool {
        device.starts_with(r"\Device\Volume{") || device.to_ascii_lowercase().contains("winfsp")
    }

    /// A drive letter that went away leaves no folder behind.
    pub(super) fn mount_point_state(_mount_point: &Path) -> super::MountPointState {
        super::MountPointState::Mounted
    }

    pub(super) fn is_lockwell_volume(label: &str, file_system: &str) -> bool {
        label == VOLUME_NAME && file_system.starts_with("FUSE")
    }

    pub(super) fn is_lockwell_drive(mount_point: &Path) -> bool {
        use std::path::Component;
        let drive_root =
            matches!(mount_point.components().collect::<Vec<_>>()[..], [Component::Prefix(_), Component::RootDir]);
        if !drive_root {
            // A folder mount point (tests use them): it must still be there.
            return std::fs::metadata(mount_point).is_ok_and(|meta| meta.is_dir());
        }
        matches!(
            answered(mount_point.to_path_buf(), volume_info),
            Some(Some((label, file_system))) if is_lockwell_volume(&label, &file_system)
        )
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn text(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        OsString::from_wide(&buffer[..end]).to_string_lossy().into_owned()
    }

    fn dos_device(letter: char) -> Option<String> {
        let name = wide(Path::new(&format!("{letter}:")));
        let mut target = vec![0u16; 1024];
        // SAFETY: `name` is NUL-terminated and `target` is writable for its full length.
        let written = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        (written != 0).then(|| text(&target))
    }

    /// The volume label and file system name. Runs on a scan thread of its own.
    fn volume_info(root: PathBuf) -> Option<(String, String)> {
        // A drive without media must fail, not show a dialog box.
        // SAFETY: sets this thread's own error mode. The old mode isn't needed.
        unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, std::ptr::null_mut()) };
        let root = wide(&root);
        let mut label = [0u16; 261];
        let mut file_system = [0u16; 261];
        let (mut serial, mut longest_name, mut flags) = (0u32, 0u32, 0u32);
        // SAFETY: `root` is NUL-terminated, both buffers are writable for the lengths given,
        // and the 3 numbers are valid places to write to.
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial,
                &mut longest_name,
                &mut flags,
                file_system.as_mut_ptr(),
                file_system.len() as u32,
            )
        };
        (ok != 0).then(|| (text(&label), text(&file_system)))
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::PathBuf;

    use lockwell_platform::AppDirs;

    use super::answered;

    /// The mount point is still a folder. The worker answers for a mounted one, so the
    /// answer is waited for at most [`super::ANSWER_WAIT`], as on Windows: a worker that
    /// stopped answering makes the drive unusable.
    pub(super) fn is_lockwell_drive(mount_point: &std::path::Path) -> bool {
        let is_dir = |path: PathBuf| std::fs::metadata(path).is_ok_and(|meta| meta.is_dir());
        answered(mount_point.to_path_buf(), is_dir).unwrap_or(false)
    }

    pub(super) fn mount_point_state(mount_point: &std::path::Path) -> super::MountPointState {
        use std::os::unix::fs::MetadataExt;
        let here = match std::fs::symlink_metadata(mount_point) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return super::MountPointState::Gone,
            // A dead FUSE mount, or one that doesn't let this account in.
            Err(_) => return super::MountPointState::Mounted,
        };
        let parent = mount_point.parent().map(std::fs::symlink_metadata);
        match parent {
            Some(Ok(parent)) if here.is_dir() && here.dev() == parent.dev() => super::MountPointState::Vanished,
            _ => super::MountPointState::Mounted,
        }
    }

    pub(super) fn scan(skip: &[PathBuf]) -> Vec<PathBuf> {
        let Ok(dirs) = AppDirs::resolve() else { return Vec::new() };
        // No mount root: nothing was ever mounted from this home.
        let Ok(entries) = std::fs::read_dir(&dirs.mount_root) else { return Vec::new() };
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if skip.contains(&path) {
                continue;
            }
            // Only a session's folder is ever mounted on. Files moved out of the folder of a
            // volume that went away (`<session>.unsaved`) are the user's, not a mount.
            if !entry.file_name().to_str().is_some_and(|name| lockwell_core::SessionId::parse(name).is_ok()) {
                continue;
            }
            match answered((path.clone(), dirs.mount_root.clone()), in_use) {
                Some(false) => {}
                Some(true) | None => found.push(path),
            }
        }
        found
    }

    /// A session folder that is a mount point (another device than the mount root) or isn't
    /// empty. Gone is fine. Anything that can't be read counts as in use.
    fn in_use((path, root): (PathBuf, PathBuf)) -> bool {
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
        };
        if !meta.is_dir() {
            return false;
        }
        let other_device = std::fs::symlink_metadata(&root).map(|root| root.dev() != meta.dev()).unwrap_or(true);
        other_device || std::fs::read_dir(&path).map(|mut entries| entries.next().is_some()).unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_points_compare_without_case_on_windows() {
        if cfg!(windows) {
            assert!(same_mount_point(Path::new(r"V:\"), Path::new("v:")));
            assert!(!same_mount_point(Path::new(r"V:\"), Path::new(r"W:\")));
        } else {
            assert!(same_mount_point(Path::new("/run/a"), Path::new("/run/a")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_winfsp_devices_with_the_lockwell_label_count() {
        use platform::{could_be_winfsp, is_lockwell_volume};
        // What a Lockwell mount looked like with WinFsp 2.2 on this machine.
        assert!(could_be_winfsp(r"\Device\Volume{3b5fdfce-f021-11f1-9728-009337701fb5}"));
        assert!(could_be_winfsp(r"\Device\WinFsp.Disk\VOLUME{1}"));
        for other in [
            r"\Device\HarddiskVolume3",
            r"\Device\LanmanRedirector\;Z:0000000000055086\server\share",
            r"\Device\Mup\;WebDavRedirector\server",
            r"\Device\VeraCryptVolumeS",
        ] {
            assert!(!could_be_winfsp(other), "{other}");
        }
        assert!(is_lockwell_volume("Lockwell", "FUSE-NIO-FS"));
        assert!(!is_lockwell_volume("Personal vault", "FUSE-NIO-FS"), "a Cryptomator app mount");
        assert!(!is_lockwell_volume("Lockwell", "NTFS"), "a disk someone named Lockwell");
    }

    #[test]
    fn the_scan_never_lists_a_skipped_mount_point_and_ends_in_time() {
        let started = std::time::Instant::now();
        let all = lockwell_mounts(&[]);
        let without = lockwell_mounts(&all);
        assert!(without.is_empty(), "{without:?}");
        assert!(started.elapsed() < ANSWER_WAIT * 2 * 26);
    }
}
