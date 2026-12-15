//! Unix implementation on `libc` (Linux and macOS, other Unix systems get the portable
//! subset). The test suite runs on macOS and Linux.
//!
//! Removal uses directory file descriptors and the `*at` calls (`openat`, `fstatat`,
//! `unlinkat`) with `O_NOFOLLOW` and `AT_SYMLINK_NOFOLLOW`, so a directory swapped for a
//! symlink mid-way is never followed. A directory on another device, or (Linux) on another
//! mount or with a mount ID that can't be read, is never entered.

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::fs::{self, DirEntry, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, UNIX_EPOCH};

use super::{DeleteBlocker, ExtraData, FileCheck, Observed, Others, Persistent, RemoveFail, ScanFacts};
use crate::fsx::{EntryInfo, EntryType, changed_error, unsafe_path_error};

/// macOS `SF_DATALESS`: an iCloud or File Provider file whose content isn't on disk.
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;
/// macOS `SF_RESTRICTED`: System Integrity Protection. Not in the `libc` crate.
#[cfg(target_os = "macos")]
const SF_RESTRICTED: u32 = 0x0008_0000;
/// macOS `SF_NOUNLINK` (`sunlnk`): the item may not be removed or renamed. Not in `libc`.
#[cfg(target_os = "macos")]
const SF_NOUNLINK: u32 = 0x0010_0000;
/// The sticky bit (`S_ISVTX`) of a mode.
const STICKY: u32 = 0o1000;

pub(crate) fn is_sharing_violation(_err: &io::Error) -> bool {
    false
}

fn cpath(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

fn cname(name: &str) -> io::Result<CString> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a single path component"));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains a NUL byte"))
}

fn errno_is(err: &io::Error, codes: &[i32]) -> bool {
    err.raw_os_error().is_some_and(|c| codes.contains(&c))
}

/// Unix paths need no conversion.
pub(crate) fn verbatim(path: &Path) -> io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

// ---------------------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn is_dataless(md: &fs::Metadata) -> bool {
    std::os::macos::fs::MetadataExt::st_flags(md) & SF_DATALESS != 0
}

#[cfg(not(target_os = "macos"))]
fn is_dataless(_md: &fs::Metadata) -> bool {
    false
}

fn is_dot_name(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n.as_bytes().first() == Some(&b'.'))
}

fn info_from_metadata(md: &fs::Metadata, path: &Path) -> EntryInfo {
    let ft = md.file_type();
    let entry_type = if ft.is_symlink() {
        EntryType::Symlink
    } else if ft.is_dir() {
        EntryType::Dir
    } else if ft.is_file() {
        EntryType::File
    } else {
        EntryType::Other
    };
    EntryInfo {
        entry_type,
        len: if entry_type == EntryType::File {
            md.len()
        } else {
            0
        },
        modified: md.modified().ok(),
        changed: metadata_ctime(md),
        created: md.created().ok(),
        readonly: md.permissions().readonly(),
        hidden: is_dot_name(path),
        nlink: Some(md.nlink()),
        file_id: Some((md.dev(), u128::from(md.ino()))),
        cloud_placeholder: is_dataless(md),
    }
}

/// What [`lstat`] and the scan read about one entry, without following a link.
struct Meta {
    info: EntryInfo,
    dev: u64,
    uid: u32,
    mode: u32,
    /// macOS: the file flags (`st_flags`).
    #[cfg(target_os = "macos")]
    flags: u32,
    /// Linux: the `statx` result the rest came from. `None` where `statx` can't be used.
    #[cfg(target_os = "linux")]
    statx: Option<libc::statx>,
}

impl Meta {
    fn from_metadata(md: &fs::Metadata, path: &Path) -> Meta {
        Meta {
            info: info_from_metadata(md, path),
            dev: md.dev(),
            uid: md.uid(),
            mode: md.mode(),
            #[cfg(target_os = "macos")]
            flags: std::os::macos::fs::MetadataExt::st_flags(md),
            #[cfg(target_os = "linux")]
            statx: None,
        }
    }

    /// Built field by field as std builds `Metadata` from `statx`, so every value compares
    /// exactly with one std (or the delete walk) reads.
    #[cfg(target_os = "linux")]
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn from_statx(st: libc::statx, path: &Path) -> Meta {
        let mode = u32::from(st.stx_mode);
        let entry_type = match mode & libc::S_IFMT {
            libc::S_IFLNK => EntryType::Symlink,
            libc::S_IFDIR => EntryType::Dir,
            libc::S_IFREG => EntryType::File,
            _ => EntryType::Other,
        };
        let dev = libc::makedev(st.stx_dev_major, st.stx_dev_minor) as u64;
        let info = EntryInfo {
            entry_type,
            len: if entry_type == EntryType::File {
                st.stx_size
            } else {
                0
            },
            modified: statx_time(&st.stx_mtime),
            changed: statx_time(&st.stx_ctime),
            created: statx_btime(&st),
            readonly: mode & 0o222 == 0,
            hidden: is_dot_name(path),
            nlink: Some(u64::from(st.stx_nlink)),
            file_id: Some((dev, u128::from(st.stx_ino))),
            cloud_placeholder: false,
        };
        Meta { info, dev, uid: st.stx_uid, mode, statx: Some(st) }
    }
}

/// Linux: the entry's metadata from `statx` with `AT_NO_AUTOMOUNT`, so looking at an
/// automount point never mounts something there. std's `symlink_metadata` calls `statx`
/// without it. Where `statx` can't be used (a kernel before 4.11, a sandbox that refuses
/// it), std falls back to `lstat`, which never triggers an automount.
#[cfg(target_os = "linux")]
fn metadata_nofollow(path: &Path) -> io::Result<Meta> {
    let c = cpath(path)?;
    match statx(libc::AT_FDCWD, &c, libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT) {
        Ok(st) => Ok(Meta::from_statx(st, path)),
        Err(e) if errno_is(&e, &[libc::ENOSYS, libc::EPERM]) => {
            Ok(Meta::from_metadata(&fs::symlink_metadata(path)?, path))
        }
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
fn metadata_nofollow(path: &Path) -> io::Result<Meta> {
    Ok(Meta::from_metadata(&fs::symlink_metadata(path)?, path))
}

pub(crate) fn lstat(path: &Path) -> io::Result<EntryInfo> {
    metadata_nofollow(path).map(|meta| meta.info)
}

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments, can't fail and has no side effects.
    unsafe { libc::geteuid() }
}

/// [`lstat`] plus what the scan needs to know about cleanup and mounts.
pub(crate) fn lstat_for_scan(path: &Path, _selection_root: bool) -> io::Result<(EntryInfo, ScanFacts)> {
    scan_facts(path, true)
}

/// [`lstat_for_scan`] without the permission check, for walks that only need to stay on 1
/// file system (the app-owned removal).
pub(crate) fn mount_facts(path: &Path) -> io::Result<(EntryInfo, ScanFacts)> {
    scan_facts(path, false)
}

fn scan_facts(path: &Path, check_permission: bool) -> io::Result<(EntryInfo, ScanFacts)> {
    let meta = metadata_nofollow(path)?;
    let mut facts = ScanFacts {
        device: Some(meta.dev),
        mount_id: None,
        mount_root: false,
        flag: None,
        denied: None,
        has_eas: false,
        hidden_or_system: false,
        own_permissions: false,
        owned: meta.uid == euid(),
        sticky: meta.info.entry_type == EntryType::Dir && meta.mode & STICKY != 0,
    };
    add_platform_facts(path, &meta, &mut facts);
    #[cfg(target_os = "macos")]
    if check_permission && acl_denies_delete(path) {
        facts.denied = Some(DeleteBlocker::AclDeniesDelete);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = check_permission;
    Ok((meta.info, facts))
}

/// The facts of the folder that holds `dir` (its `..`, which crosses a mount the way the
/// kernel does, whatever links led to `dir`).
pub(crate) fn parent_facts(dir: &Path) -> io::Result<ScanFacts> {
    mount_facts(&dir.join("..")).map(|(_, facts)| facts)
}

/// True when this account may create and delete entries in the folder at `path`: write
/// and search permission, as the kernel decides it (ACLs and read-only file systems
/// included).
pub(crate) fn can_change_dir(path: &Path) -> io::Result<bool> {
    let c = cpath(path)?;
    // SAFETY: `c` is NUL-terminated and AT_FDCWD resolves it against the working directory.
    if unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::W_OK | libc::X_OK, libc::AT_EACCESS) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if errno_is(&e, &[libc::EACCES, libc::EPERM, libc::EROFS]) {
        Ok(false)
    } else {
        Err(e)
    }
}

/// macOS: true when the kernel won't let this account delete the entry and an access
/// control list entry is why: a deny `delete` on the entry, or a deny `delete_child` on its
/// folder (Apple puts "everyone deny delete" on Desktop, Documents and the other folders in
/// the home folder).
///
/// The kernel decides first, with the same check `unlink` and `rmdir` make (`faccessat`
/// with Apple's `_DELETE_OK` mode, which evaluates the entry's and the folder's ACLs in
/// order, allow entries included). A refusal without a matching deny entry has another
/// cause the scan handles on its own: a folder without write permission, which cleanup
/// gives itself when this account owns the folder (or which `FolderNotWritable` reports
/// when it doesn't), the sticky bit, or a flag (`EPERM`).
#[cfg(target_os = "macos")]
fn acl_denies_delete(path: &Path) -> bool {
    /// `_DELETE_OK` from `<sys/unistd.h>`.
    const DELETE_OK: libc::c_int = 1 << 12;
    let Ok(c) = cpath(path) else { return false };
    // SAFETY: `c` is NUL-terminated and AT_FDCWD resolves it against the working directory.
    let r =
        unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), DELETE_OK, libc::AT_EACCESS | libc::AT_SYMLINK_NOFOLLOW) };
    if r == 0 || !errno_is(&io::Error::last_os_error(), &[libc::EACCES]) {
        return false;
    }
    if macos_acl::denies(&c, macos_acl::ACL_DELETE) {
        return true;
    }
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .and_then(|parent| cpath(parent).ok())
        .is_some_and(|parent| macos_acl::denies(&parent, macos_acl::ACL_DELETE_CHILD))
}

/// The macOS ACL calls the scan needs, from `<sys/acl.h>` in the system library. The
/// `libc` crate doesn't declare them.
#[cfg(target_os = "macos")]
mod macos_acl {
    use std::ffi::{CStr, c_char, c_int, c_void};

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;
    type AclPermset = *mut c_void;
    /// `ACL_TYPE_EXTENDED`: macOS's own ACL type (`acl_type_t` is a C enum).
    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    /// `acl_entry_id_t` values.
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    /// `ACL_EXTENDED_DENY` (`acl_tag_t`).
    const ACL_EXTENDED_DENY: c_int = 2;
    /// `acl_perm_t` values.
    pub(super) const ACL_DELETE: c_int = 1 << 4;
    pub(super) const ACL_DELETE_CHILD: c_int = 1 << 6;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const c_char, acl_type: c_int) -> Acl;
        fn acl_free(obj: *mut c_void) -> c_int;
        fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut AclEntry) -> c_int;
        fn acl_get_tag_type(entry: AclEntry, tag: *mut c_int) -> c_int;
        fn acl_get_permset(entry: AclEntry, permset: *mut AclPermset) -> c_int;
        fn acl_get_perm_np(permset: AclPermset, perm: c_int) -> c_int;
    }

    /// True when the item at `path` (a link itself, never its target) has an extended ACL
    /// entry that denies `perm` to someone. No ACL, or one that can't be read, gives false.
    pub(super) fn denies(path: &CStr, perm: c_int) -> bool {
        // SAFETY: `path` is NUL-terminated. The result is null or an ACL freed below.
        let acl = unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            return false;
        }
        let mut found = false;
        let mut which = ACL_FIRST_ENTRY;
        loop {
            let mut entry: AclEntry = std::ptr::null_mut();
            // SAFETY: `acl` is a valid ACL and `entry` a writable entry pointer.
            if unsafe { acl_get_entry(acl, which, &mut entry) } != 0 {
                break;
            }
            which = ACL_NEXT_ENTRY;
            let mut tag: c_int = 0;
            // SAFETY: `entry` belongs to `acl`, which is alive, and `tag` is writable.
            if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != ACL_EXTENDED_DENY {
                continue;
            }
            let mut permset: AclPermset = std::ptr::null_mut();
            // SAFETY: as above, `permset` is writable and points into `acl`.
            if unsafe { acl_get_permset(entry, &mut permset) } != 0 {
                continue;
            }
            // SAFETY: `permset` belongs to the live `acl`.
            if unsafe { acl_get_perm_np(permset, perm) } == 1 {
                found = true;
                break;
            }
        }
        // SAFETY: `acl` came from acl_get_link_np and is freed exactly once.
        unsafe { acl_free(acl) };
        found
    }
}

/// macOS: the file flags that stop a deletion.
#[cfg(target_os = "macos")]
fn add_platform_facts(_path: &Path, meta: &Meta, facts: &mut ScanFacts) {
    let flags = meta.flags;
    facts.flag = if flags & (libc::SF_IMMUTABLE | libc::SF_APPEND | SF_NOUNLINK | SF_RESTRICTED) != 0 {
        Some(DeleteBlocker::SystemFlag)
    } else if flags & libc::UF_IMMUTABLE != 0 {
        Some(DeleteBlocker::Locked)
    } else if flags & libc::UF_APPEND != 0 {
        Some(DeleteBlocker::UserAppendOnly)
    } else {
        None
    };
}

/// Linux: the immutable and append-only attributes and the mount, from the `statx` result
/// [`metadata_nofollow`] read (`AT_NO_AUTOMOUNT`, so an automount point isn't triggered,
/// and counts as a mount). Where `statx` doesn't report the mount ID (a kernel before 5.8)
/// or isn't there at all (a kernel before 4.11, or a sandbox that refuses the call), the
/// mount ID comes from `/proc/self/fdinfo` ([`path_mount_id`]). Without `statx` the
/// attributes come from the `FS_IOC_GETFLAGS` ioctl on regular files and folders. A mount ID
/// that can't be read at all stays `None`, and then the scan and the delete walk refuse
/// ([`super::MOUNT_IDS_REQUIRED`]) instead of comparing devices, which can't tell a bind
/// mount of the same file system from a folder.
#[cfg(target_os = "linux")]
fn add_platform_facts(path: &Path, meta: &Meta, facts: &mut ScanFacts) {
    let Ok(c) = cpath(path) else { return };
    match &meta.statx {
        Some(st) => {
            let (flag, mount_root, mount_id) = statx_facts(st);
            facts.flag = flag;
            facts.mount_root = mount_root;
            facts.mount_id = mount_id.or_else(|| path_mount_id(&c));
        }
        None => {
            let handle = open_path_nofollow(&c);
            facts.mount_id = handle.as_ref().and_then(fd_mount_id);
            match meta.info.entry_type {
                EntryType::Dir => facts.flag = handle.as_ref().and_then(dir_ioctl_flags),
                EntryType::File => facts.flag = file_ioctl_flags(&c),
                _ => {}
            }
        }
    }
}

/// Linux: an `O_PATH` descriptor of the entry itself (a link is never followed, and an
/// automount point isn't triggered). `None` when it can't be opened.
#[cfg(target_os = "linux")]
fn open_path_nofollow(path: &CStr) -> Option<OwnedFd> {
    // SAFETY: `path` is NUL-terminated. O_PATH opens nothing but the name: no read, no
    // side effects on a device or FIFO.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Linux: the mount ID of the entry at `path`, from `/proc/self/fdinfo` (Linux 3.15).
#[cfg(target_os = "linux")]
fn path_mount_id(path: &CStr) -> Option<u64> {
    open_path_nofollow(path).as_ref().and_then(fd_mount_id)
}

/// Linux: the mount ID of an open descriptor, from the `mnt_id:` line of
/// `/proc/self/fdinfo/<fd>`. `None` without `/proc`.
#[cfg(target_os = "linux")]
fn fd_mount_id(fd: &OwnedFd) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    parse_fdinfo_mount_id(&text)
}

/// The value of the `mnt_id:` line of a `/proc/<pid>/fdinfo/<fd>` file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_fdinfo_mount_id(text: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix("mnt_id:")).and_then(|value| value.trim().parse().ok())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn add_platform_facts(_path: &Path, _meta: &Meta, _facts: &mut ScanFacts) {}

/// `statx` through the raw system call, which works with any glibc (the wrapper needs 2.28).
/// Asks for what std asks for (the basic fields and the creation time) and the mount ID.
#[cfg(target_os = "linux")]
fn statx(dirfd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<libc::statx> {
    let mask = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
    let mut st = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: `name` is NUL-terminated, `dirfd` is an open descriptor or AT_FDCWD, and `st`
    // is a writable statx buffer.
    let r = unsafe { libc::syscall(libc::SYS_statx, dirfd, name.as_ptr(), flags, mask, st.as_mut_ptr()) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statx succeeded and the buffer started zeroed, so every field is initialised.
    Ok(unsafe { st.assume_init() })
}

/// A `statx` time as std builds it.
#[cfg(target_os = "linux")]
fn statx_time(t: &libc::statx_timestamp) -> Option<SystemTime> {
    unix_time(t.tv_sec, i64::from(t.tv_nsec))
}

/// The creation time, where the file system reports one.
#[cfg(target_os = "linux")]
fn statx_btime(st: &libc::statx) -> Option<SystemTime> {
    if st.stx_mask & libc::STATX_BTIME == 0 {
        return None;
    }
    statx_time(&st.stx_btime)
}

/// The delete flag, whether it's a mount root, and the mount ID, from a `statx` result.
/// Attributes count only when the file system reports them (`stx_attributes_mask`), apart
/// from the automount bit: an automount point that isn't mounted yet counts as a mount
/// root, because entering it would mount something there. Kernels before 5.8 set that bit
/// without its mask bit.
#[cfg(target_os = "linux")]
fn statx_facts(st: &libc::statx) -> (Option<DeleteBlocker>, bool, Option<u64>) {
    #[allow(clippy::unnecessary_cast)]
    let has = |attr: libc::c_int| {
        let bit = attr as u64;
        st.stx_attributes_mask & bit != 0 && st.stx_attributes & bit != 0
    };
    let flag = if has(libc::STATX_ATTR_IMMUTABLE) {
        Some(DeleteBlocker::Immutable)
    } else if has(libc::STATX_ATTR_APPEND) {
        Some(DeleteBlocker::AppendOnly)
    } else {
        None
    };
    #[allow(clippy::unnecessary_cast)]
    let automount = st.stx_attributes & (libc::STATX_ATTR_AUTOMOUNT as u64) != 0;
    let mount_id = (st.stx_mask & libc::STATX_MNT_ID != 0).then_some(st.stx_mnt_id);
    (flag, has(libc::STATX_ATTR_MOUNT_ROOT) || automount, mount_id)
}

/// The immutable and append-only attributes of a folder from `FS_IOC_GETFLAGS`, opened as
/// `.` of its `O_PATH` descriptor, so an automount point isn't triggered.
#[cfg(target_os = "linux")]
fn dir_ioctl_flags(dir: &OwnedFd) -> Option<DeleteBlocker> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dir` is an open O_PATH descriptor, which openat accepts as its directory.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), flags) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    fd_ioctl_flags(&unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The immutable and append-only attributes of a regular file from `FS_IOC_GETFLAGS`.
/// `None` when they can't be read (no permission to open it, or a file system without them).
#[cfg(target_os = "linux")]
fn file_ioctl_flags(path: &CStr) -> Option<DeleteBlocker> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `path` is NUL-terminated. O_NONBLOCK keeps a swapped-in FIFO from blocking.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    fd_ioctl_flags(&unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn fd_ioctl_flags(fd: &OwnedFd) -> Option<DeleteBlocker> {
    const FS_IMMUTABLE_FL: libc::c_long = 0x10;
    const FS_APPEND_FL: libc::c_long = 0x20;
    let mut attrs: libc::c_long = 0;
    // SAFETY: FS_IOC_GETFLAGS writes at most a long to the pointer, which is valid.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut attrs) } != 0 {
        return None;
    }
    if attrs & FS_IMMUTABLE_FL != 0 {
        Some(DeleteBlocker::Immutable)
    } else if attrs & FS_APPEND_FL != 0 {
        Some(DeleteBlocker::AppendOnly)
    } else {
        None
    }
}

pub(crate) fn dir_entry_offline_hint(_entry: &DirEntry) -> bool {
    false
}

// ---------------------------------------------------------------------------------------
// Opening, creating and renaming
// ---------------------------------------------------------------------------------------

fn refuse_non_file(md: &fs::Metadata) -> io::Result<()> {
    let ft = md.file_type();
    if ft.is_symlink() {
        Err(unsafe_path_error("is a symbolic link"))
    } else if ft.is_dir() {
        Err(io::Error::new(io::ErrorKind::IsADirectory, "is a directory, not a file"))
    } else if !ft.is_file() {
        Err(unsafe_path_error("isn't a regular file"))
    } else {
        Ok(())
    }
}

pub(crate) fn open_read_nofollow(path: &Path) -> io::Result<File> {
    // Look first, so a FIFO or device is never opened (opening one can have side effects).
    let before = fs::symlink_metadata(path)?;
    refuse_non_file(&before)?;
    // O_NOFOLLOW refuses a symlink swapped in since the check. O_NONBLOCK keeps a swapped-in
    // FIFO from blocking the open. Neither changes how a regular file reads.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if errno_is(&e, &[libc::ELOOP]) {
                unsafe_path_error("is a symbolic link")
            } else {
                e
            }
        })?;
    let md = file.metadata()?;
    refuse_non_file(&md)?;
    if (md.dev(), md.ino()) != (before.dev(), before.ino()) {
        return Err(changed_error("was replaced while it was being opened"));
    }
    Ok(file)
}

/// [`open_read_nofollow`]. macOS and Linux don't say who else has a file open, so a change
/// is only found by comparing contents and times.
pub(crate) fn open_read_alone(path: &Path, _others: Others) -> io::Result<File> {
    open_read_nofollow(path)
}

/// Never: macOS and Linux rename a folder whoever has it open.
pub(crate) fn folder_in_use(_path: &Path, _selection_root: bool) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn create_dir_exclusive(path: &Path) -> io::Result<()> {
    // mkdir(2) fails with EEXIST for anything at `path`, including a dangling symlink.
    fs::create_dir(path)
}

pub(crate) fn create_new_file(path: &Path) -> io::Result<File> {
    // O_CREAT | O_EXCL never follows a symlink at the final component.
    OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW).open(path)
}

#[cfg(target_os = "linux")]
fn native_rename_noreplace(from: &CStr, to: &CStr) -> io::Result<()> {
    // The raw syscall works with any glibc, unlike the renameat2 wrapper (glibc 2.28+).
    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call,
    // AT_FDCWD resolves relative paths against the working directory.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn native_unsupported(err: &io::Error) -> bool {
    // EINVAL: the file system doesn't support RENAME_NOREPLACE. ENOSYS: kernel before 3.15.
    errno_is(err, &[libc::EINVAL, libc::ENOSYS])
}

#[cfg(target_os = "macos")]
fn native_rename_noreplace(from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
    let r = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn native_unsupported(err: &io::Error) -> bool {
    errno_is(err, &[libc::ENOTSUP, libc::EOPNOTSUPP, libc::EINVAL])
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn native_rename_noreplace(_from: &CStr, _to: &CStr) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn native_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
}

fn unsupported(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, msg)
}

/// Files only: `link(from, to)` is an atomic no-replace create of `to`, then `from` is
/// unlinked. Directories can't be hard linked, so they get `Unsupported`.
fn link_unlink_fallback(from: &Path, to: &Path) -> io::Result<()> {
    link_unlink_with(from, to, |path| fs::remove_file(path))
}

/// [`link_unlink_fallback`] with the unlink of the old name passed in, so a test can make
/// it report an error after it happened.
///
/// When that unlink fails, the old name is checked before anything is undone. An unlink
/// can report an error although it worked: NFS repeats a request whose answer got lost, and
/// the repeat finds nothing (`ENOENT`). Then the new name is the only one left, and
/// removing it would delete the file.
///
/// * The old name is still the same file (device and inode): the unlink didn't happen, so
///   the new name is removed if it's still our hard link, and the error is returned.
/// * The old name is gone and the new name is our file: the rename happened. `Ok`.
/// * Anything else (the old name now holds another file, or can't be checked): both names
///   are left as they are and the error is returned.
fn link_unlink_with(from: &Path, to: &Path, unlink: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    let md = fs::symlink_metadata(from)?;
    if md.is_dir() {
        return Err(unsupported("this file system can't rename a directory without replacing"));
    }
    if let Err(e) = fs::hard_link(from, to) {
        if e.kind() == io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        if errno_is(&e, &[libc::EPERM, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS]) {
            return Err(unsupported("this file system can't rename a file without replacing"));
        }
        return Err(e);
    }
    if let Err(e) = unlink(from) {
        let ours = |m: &fs::Metadata| m.dev() == md.dev() && m.ino() == md.ino();
        let new_name_is_ours = || fs::symlink_metadata(to).is_ok_and(|t| ours(&t));
        return match fs::symlink_metadata(from) {
            Ok(old) if ours(&old) => {
                if new_name_is_ours() {
                    let _ = fs::remove_file(to);
                }
                Err(e)
            }
            Err(gone) if gone.kind() == io::ErrorKind::NotFound && new_name_is_ours() => Ok(()),
            _ => Err(e),
        };
    }
    Ok(())
}

pub(crate) fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let cfrom = cpath(from)?;
    let cto = cpath(to)?;
    match native_rename_noreplace(&cfrom, &cto) {
        Ok(()) => Ok(()),
        Err(e) if native_unsupported(&e) => link_unlink_fallback(from, to),
        Err(e) => Err(e),
    }
}

pub(crate) fn rename_replace_file(from: &Path, to: &Path) -> io::Result<()> {
    let md = fs::symlink_metadata(from)?;
    if !md.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "source isn't a regular file"));
    }
    fs::rename(from, to)
}

/// Flush a file's data and metadata to storage.
///
/// macOS: `fsync` only reaches the drive's cache, so `F_FULLFSYNC` is tried first (as
/// `File::sync_all` does). SMB and some other mounts refuse `F_FULLFSYNC` with `ENOTSUP`
/// or `ENOTTY`. Then `fsync` is the strongest flush the file system offers, so it is used
/// instead of failing every durable write on those shares.
#[cfg(target_os = "macos")]
pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is open for the lifetime of `file`. F_FULLFSYNC takes no argument.
        if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } != -1 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if errno_is(&e, &[libc::EINTR]) {
            continue;
        }
        if errno_is(&e, &[libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOTTY, libc::EINVAL]) {
            break;
        }
        return Err(e);
    }
    loop {
        // SAFETY: `fd` is open for the lifetime of `file`.
        if unsafe { libc::fsync(fd) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if !errno_is(&e, &[libc::EINTR]) {
            return Err(e);
        }
    }
}

/// Flush a file's data and metadata to storage (`fsync`).
#[cfg(not(target_os = "macos"))]
pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// Flush the regular file at `path` to storage without following a link. A read-only
/// descriptor is enough for `fsync` and `F_FULLFSYNC`.
pub(crate) fn sync_file_nofollow(path: &Path) -> io::Result<()> {
    let file = open_read_nofollow(path)?;
    sync_file(&file)
}

pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(path)?;
    match sync_file(&dir) {
        Ok(()) => Ok(()),
        // Some file systems can't flush a directory. That isn't a failure of the write.
        Err(e) if errno_is(&e, &[libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP]) => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn set_hidden(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub(crate) fn clear_readonly(_path: &Path) -> io::Result<()> {
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Volumes
// ---------------------------------------------------------------------------------------

/// Linux `statfs` magic numbers (`f_type`).
#[cfg(target_os = "linux")]
mod magic {
    pub(super) const CIFS: u32 = 0xFF53_4D42;
    pub(super) const SMB2: u32 = 0xFE53_4D42;
    pub(super) const SMB: u32 = 0x0000_517B;
    pub(super) const NFS: u32 = 0x0000_6969;
    pub(super) const AFS: u32 = 0x5346_414F;
    pub(super) const NCP: u32 = 0x0000_564C;
    pub(super) const CEPH: u32 = 0x00C3_6400;
    /// `vfat` and `msdos`.
    pub(super) const FAT: u32 = 0x0000_4D44;
    pub(super) const EXFAT: u32 = 0x2011_BAB0;
}

/// Linux: the `statfs` magic number of the file system that holds `path`.
#[cfg(target_os = "linux")]
fn fs_magic(path: &CStr) -> io::Result<u32> {
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as u32)
}

/// Linux: [`fs_magic`] of the file system an open descriptor is on.
#[cfg(target_os = "linux")]
fn fd_fs_magic(fd: &OwnedFd) -> io::Result<u32> {
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fd` is an open descriptor and `st` is a valid out pointer for fstatfs.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as u32)
}

#[cfg(target_os = "linux")]
pub(crate) fn is_network_path(path: &Path) -> io::Result<bool> {
    use magic::*;
    let magic = fs_magic(&cpath(path)?)?;
    Ok([CIFS, SMB2, SMB, NFS, AFS, NCP, CEPH].contains(&magic))
}

/// Linux: what the file system that holds `path` keeps of an item's identity
/// ([`super::Persistent`]). `ALL` when that can't be told.
#[cfg(target_os = "linux")]
pub(crate) fn persistent_facts(path: &Path) -> io::Result<Persistent> {
    let c = cpath(path)?;
    let magic = fs_magic(&c)?;
    Ok(persistent_by_magic(magic, || mount_id_of(&c)))
}

/// Linux: [`persistent_facts`] for the folder open at `fd`, whose mount ID is `mount_id`.
#[cfg(target_os = "linux")]
fn fd_persistent_facts(fd: &OwnedFd, mount_id: Option<u64>) -> Persistent {
    fd_fs_magic(fd).map_or(Persistent::ALL, |magic| persistent_by_magic(magic, || mount_id))
}

/// Linux: what a file system with the `statfs` magic `magic` keeps. FAT and exFAT keep
/// neither file IDs nor change times. The CIFS client ([`cifs_uses_server_inodes`]) keeps
/// file IDs only while it uses the server's inode numbers. Anything that can't be read keeps
/// all.
#[cfg(target_os = "linux")]
fn persistent_by_magic(magic: u32, mount_id: impl FnOnce() -> Option<u64>) -> Persistent {
    match magic {
        magic::FAT | magic::EXFAT => Persistent { file_ids: false, change_times: false },
        magic::CIFS | magic::SMB2 => {
            let mountinfo = || fs::read_to_string("/proc/self/mountinfo").ok();
            let options = mount_id().zip(mountinfo()).and_then(|(id, text)| mount_options(&text, id));
            Persistent { file_ids: options.as_deref().is_none_or(cifs_uses_server_inodes), change_times: true }
        }
        _ => Persistent::ALL,
    }
}

/// Whether a CIFS mount with these options uses the server's inode numbers. The client
/// shows `serverino` while it does. Mounted with `noserverino`, or once it stopped using
/// the server's numbers because they were unusable, it numbers inodes itself, anew each time
/// it loads one. Linux 7.0 then shows neither option, older kernels show `noserverino`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cifs_uses_server_inodes(options: &[String]) -> bool {
    options.iter().any(|o| o == "serverino") && !options.iter().any(|o| o == "noserverino")
}

/// Linux: the mount ID of the entry at `path`, from `statx` or `/proc/self/fdinfo`.
#[cfg(target_os = "linux")]
fn mount_id_of(path: &CStr) -> Option<u64> {
    statx(libc::AT_FDCWD, path, libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT)
        .ok()
        .and_then(|st| statx_facts(&st).2)
        .or_else(|| path_mount_id(path))
}

/// The mount and file system options of the mount with the ID `mount_id` in `mountinfo`
/// (the text of `/proc/self/mountinfo`), or `None` when it isn't there. A line is
/// `ID PARENT MAJOR:MINOR ROOT MOUNTPOINT OPTIONS [TAGS...] - TYPE SOURCE FS-OPTIONS`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mount_options(mountinfo: &str, mount_id: u64) -> Option<Vec<String>> {
    mountinfo.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first().and_then(|id| id.parse::<u64>().ok()) != Some(mount_id) {
            return None;
        }
        let mount_options = fields.get(5).copied().unwrap_or_default();
        let fs_options = match fields.iter().position(|f| *f == "-") {
            Some(dash) => fields.get(dash + 3).copied().unwrap_or_default(),
            None => "",
        };
        Some([mount_options, fs_options].iter().flat_map(|options| options.split(',')).map(String::from).collect())
    })
}

/// macOS and other Unix systems: file IDs and change times are kept. macOS FAT and exFAT
/// keep an item's ID while it stays in its folder, and an SMB share without the server's IDs
/// gets IDs made from the path, which stay the same too.
#[cfg(not(target_os = "linux"))]
pub(crate) fn persistent_facts(_path: &Path) -> io::Result<Persistent> {
    Ok(Persistent::ALL)
}

#[cfg(target_os = "macos")]
pub(crate) fn is_network_path(path: &Path) -> io::Result<bool> {
    let c = cpath(path)?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    Ok(st.f_flags & (libc::MNT_LOCAL as u32) == 0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn is_network_path(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Lockwell mounts on macOS and Linux are folders under its own mount root, never volumes
/// with a label of their own, so there is nothing to read here.
pub(crate) fn volume_label(_path: &Path) -> io::Result<Option<String>> {
    Ok(None)
}

#[cfg(target_os = "macos")]
pub(crate) fn available_bytes(path: &Path) -> io::Result<u64> {
    // statfs, not statvfs: macOS statvfs has 32-bit block counts.
    let c = cpath(path)?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    Ok(st.f_bavail.saturating_mul(u64::from(st.f_bsize)))
}

/// The allocation unit of the volume that holds `path`: the cluster size on FAT and exFAT,
/// the block size elsewhere (`statfs` `f_bsize`, the fundamental block size on macOS).
/// `None` on NFS, which reports a transfer size there, not what a file takes on the server.
#[cfg(target_os = "macos")]
pub(crate) fn allocation_unit(path: &Path) -> io::Result<Option<u64>> {
    let c = cpath(path)?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    // SAFETY: statfs NUL-terminates the type name inside the array.
    let fs_type = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
    Ok((fs_type != c"nfs").then_some(u64::from(st.f_bsize)))
}

/// The allocation unit of the volume that holds `path` (`statvfs` `f_frsize`, or `f_bsize`
/// where that's 0). `None` where that's no allocation unit: Linux NFS reports its write size
/// (usually 1 MiB) and Ceph its object size (4 MiB), whatever a file takes on the server.
#[cfg(not(target_os = "macos"))]
pub(crate) fn allocation_unit(path: &Path) -> io::Result<Option<u64>> {
    let c = cpath(path)?;
    #[cfg(target_os = "linux")]
    if matches!(fs_magic(&c)?, magic::NFS | magic::CEPH) {
        return Ok(None);
    }
    let mut st = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let (frsize, bsize) = (st.f_frsize as u64, st.f_bsize as u64);
    Ok(Some(if frsize != 0 { frsize } else { bsize }))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn available_bytes(path: &Path) -> io::Result<u64> {
    let c = cpath(path)?;
    let mut st = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let (avail, frsize, bsize) = (st.f_bavail as u64, st.f_frsize as u64, st.f_bsize as u64);
    let unit = if frsize != 0 { frsize } else { bsize };
    Ok(avail.saturating_mul(unit))
}

// ---------------------------------------------------------------------------------------
// Extended attributes
// ---------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn list_xattr_raw(path: &CStr, buf: *mut libc::c_char, size: usize) -> isize {
    // SAFETY: `path` is NUL-terminated, `buf` is null with size 0 or writable for `size` bytes.
    unsafe { libc::llistxattr(path.as_ptr(), buf, size) }
}

#[cfg(target_os = "macos")]
fn list_xattr_raw(path: &CStr, buf: *mut libc::c_char, size: usize) -> isize {
    // SAFETY: `path` is NUL-terminated, `buf` is null with size 0 or writable for `size` bytes.
    unsafe { libc::listxattr(path.as_ptr(), buf, size, libc::XATTR_NOFOLLOW) }
}

/// Extended attribute names of an entry, read without following a symlink. `_has_eas` is
/// for Windows only.
///
/// macOS keeps the extended attributes of a file on a volume without native support for
/// them (FAT, exFAT, an SMB share without streams) in a `._` file next to it, and refuses
/// to list attributes of that `._` file itself (`EPERM`). It can't have any there, so
/// that refusal is an empty list ([`emulated_xattrs_companion`]).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn extra_metadata(path: &Path, _has_eas: bool) -> io::Result<Vec<ExtraData>> {
    let c = cpath(path)?;
    for _ in 0..8 {
        let need = list_xattr_raw(&c, std::ptr::null_mut(), 0);
        if need < 0 {
            let e = io::Error::last_os_error();
            if errno_is(&e, &[libc::ENOTSUP, libc::EOPNOTSUPP])
                || errno_is(&e, &[libc::EPERM]) && emulated_xattrs_companion(path)
            {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        if need == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; need.unsigned_abs()];
        let got = list_xattr_raw(&c, buf.as_mut_ptr().cast::<libc::c_char>(), buf.len());
        if got < 0 {
            let e = io::Error::last_os_error();
            if errno_is(&e, &[libc::ERANGE]) {
                continue; // The list grew between the two calls.
            }
            if errno_is(&e, &[libc::EPERM]) && emulated_xattrs_companion(path) {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        buf.truncate(got.unsigned_abs());
        return Ok(buf
            .split(|&b| b == 0)
            .filter(|n| !n.is_empty())
            .map(|n| ExtraData::Xattr(String::from_utf8_lossy(n).into_owned()))
            .collect());
    }
    Err(io::Error::other("extended attribute list kept changing"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn extra_metadata(_path: &Path, _has_eas: bool) -> io::Result<Vec<ExtraData>> {
    Ok(Vec::new())
}

/// macOS: true when `path` is a `._` (AppleDouble) file on a volume without native
/// extended attributes, where macOS itself keeps another file's attributes in it.
#[cfg(target_os = "macos")]
fn emulated_xattrs_companion(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name.as_bytes().starts_with(b"._")) && native_xattrs(path) == Some(false)
}

#[cfg(not(target_os = "macos"))]
fn emulated_xattrs_companion(_path: &Path) -> bool {
    false
}

/// macOS: whether the volume that holds `path` stores extended attributes itself
/// (`VOL_CAP_INT_EXTENDED_ATTR`). `None` when that can't be read.
#[cfg(target_os = "macos")]
fn native_xattrs(path: &Path) -> Option<bool> {
    /// What `getattrlist` writes for `ATTR_VOL_CAPABILITIES` alone: the length, then the
    /// capabilities.
    #[repr(C)]
    struct VolCaps {
        length: u32,
        caps: libc::vol_capabilities_attr_t,
    }
    let c = cpath(path).ok()?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    // Volume attributes are read from the volume's root, which statfs names.
    let mut request = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_CAPABILITIES,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut out = MaybeUninit::<VolCaps>::zeroed();
    // SAFETY: `f_mntonname` is NUL-terminated by statfs, `request` asks only for the
    // capabilities, and `out` is a writable buffer of the size passed.
    let r = unsafe {
        libc::getattrlist(
            st.f_mntonname.as_ptr(),
            (&raw mut request).cast(),
            out.as_mut_ptr().cast(),
            std::mem::size_of::<VolCaps>(),
            0,
        )
    };
    if r != 0 {
        return None;
    }
    // SAFETY: the buffer started zeroed and getattrlist filled at most its size.
    let out = unsafe { out.assume_init() };
    let (set, bit) = (libc::VOL_CAPABILITIES_INTERFACES, libc::VOL_CAP_INT_EXTENDED_ATTR);
    (out.caps.valid[set] & bit != 0).then_some(out.caps.capabilities[set] & bit != 0)
}

// ---------------------------------------------------------------------------------------
// Removal
// ---------------------------------------------------------------------------------------

fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is an open descriptor and `st` is a valid out pointer.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded, so `st` is initialised.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dirfd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dirfd` is an open directory, `name` is NUL-terminated, `st` is a valid out pointer.
    if unsafe { libc::fstatat(dirfd, name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded, so `st` is initialised.
    Ok(unsafe { st.assume_init() })
}

#[allow(clippy::unnecessary_cast)]
fn stat_id(st: &libc::stat) -> (u64, u128) {
    (st.st_dev as u64, st.st_ino as u128)
}

fn stat_kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

fn check_stat(st: &libc::stat, want: libc::mode_t) -> io::Result<()> {
    check_kind(stat_kind(st), want)
}

fn check_kind(kind: libc::mode_t, want: libc::mode_t) -> io::Result<()> {
    if kind == want {
        Ok(())
    } else if kind == libc::S_IFLNK {
        Err(unsafe_path_error("is a symbolic link"))
    } else if kind == libc::S_IFDIR {
        Err(changed_error("is a directory, not a file"))
    } else if kind == libc::S_IFREG {
        Err(changed_error("is a file, not a directory"))
    } else {
        Err(unsafe_path_error("is a special file"))
    }
}

fn open_dir_fd(dirfd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dirfd` is an open directory or AT_FDCWD, `name` is NUL-terminated.
    let fd = unsafe { libc::openat(dirfd, name.as_ptr(), flags) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if errno_is(&e, &[libc::ELOOP]) {
            return Err(unsafe_path_error("is a symbolic link"));
        }
        if errno_is(&e, &[libc::ENOTDIR]) {
            return Err(changed_error("isn't a directory"));
        }
        return Err(e);
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_parent(path: &Path) -> io::Result<(OwnedFd, CString)> {
    let name =
        path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no final component"))?;
    let cname = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains a NUL byte"))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // The parent is outside the tree being removed, so it may be reached through links.
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(parent)?;
    Ok((OwnedFd::from(dir), cname))
}

fn unlink_at(dirfd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: `dirfd` is an open directory and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dirfd, name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A failed `unlinkat`. Only a refusal counts as nothing deleted: no permission, a busy
/// entry, a directory that isn't empty (`ENOTEMPTY`, or `EEXIST` on some systems) or a
/// read-only file system. Any other error may come after the file system or SMB server
/// acted on the request (`ENOENT` too, for a request repeated after a reconnect), so the
/// entry may be gone: that counts as an issued delete (fail closed).
fn delete_request_failed(err: io::Error) -> RemoveFail {
    if errno_is(&err, &[libc::EACCES, libc::EPERM, libc::EBUSY, libc::ENOTEMPTY, libc::EEXIST, libc::EROFS]) {
        RemoveFail::before(err)
    } else {
        RemoveFail::during(err)
    }
}

/// A time from seconds and nanoseconds as std builds it (`SystemTime::new`, behind
/// `Metadata::modified` and `Metadata::created`), so times read here and by the scan compare
/// exactly. `None` where std would fail too (out-of-range nanoseconds).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_time(secs: i64, nanos: i64) -> Option<SystemTime> {
    if !(0..1_000_000_000).contains(&nanos) {
        return None;
    }
    let nanos = Duration::from_nanos(nanos.unsigned_abs());
    let base = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    base.and_then(|b| b.checked_add(nanos))
}

/// The change time the scan records ([`EntryInfo::changed`]), built like [`stat_ctime`].
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn metadata_ctime(md: &fs::Metadata) -> Option<SystemTime> {
    unix_time(md.ctime(), md.ctime_nsec())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn metadata_ctime(_md: &fs::Metadata) -> Option<SystemTime> {
    None
}

/// The modification time of `st` as the `SystemTime` std builds from the same fields
/// (`Metadata::modified`, used by the scan), so the two compare exactly. `None` inside
/// means std would have failed too (out-of-range nanoseconds).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_mtime(st: &libc::stat) -> Option<Option<SystemTime>> {
    Some(unix_time(st.st_mtime as i64, st.st_mtime_nsec as i64))
}

/// Other Unix systems: the time isn't compared, size and file ID still are.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stat_mtime(_st: &libc::stat) -> Option<Option<SystemTime>> {
    None
}

/// The change time of `st`, as [`metadata_ctime`] builds it for the scan.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_ctime(st: &libc::stat) -> Option<SystemTime> {
    unix_time(st.st_ctime as i64, st.st_ctime_nsec as i64)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stat_ctime(_st: &libc::stat) -> Option<SystemTime> {
    None
}

/// macOS: the creation time of `st`, as std builds it for `Metadata::created`. Linux keeps
/// it only in `statx`, so it isn't compared there: the change time already catches a file
/// that replaced another one with a reused inode number.
#[cfg(target_os = "macos")]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_birthtime(st: &libc::stat) -> Option<SystemTime> {
    unix_time(st.st_birthtime as i64, st.st_birthtime_nsec as i64)
}

#[cfg(not(target_os = "macos"))]
fn stat_birthtime(_st: &libc::stat) -> Option<SystemTime> {
    None
}

/// What the file `name` in `dirfd` is now: its kind and what [`FileCheck::verify`] compares.
fn observe_at(dirfd: RawFd, name: &CStr) -> io::Result<(libc::mode_t, Observed)> {
    #[cfg(target_os = "linux")]
    {
        match statx(dirfd, name, libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT) {
            Ok(st) => return Ok(observed_from_statx(&st)),
            Err(e) if errno_is(&e, &[libc::ENOSYS, libc::EPERM]) => {}
            Err(e) => return Err(e),
        }
    }
    let st = fstatat_nofollow(dirfd, name)?;
    let now = Observed {
        size: u64::try_from(st.st_size).unwrap_or(u64::MAX),
        id: Some(stat_id(&st)),
        modified: stat_mtime(&st),
        changed: stat_ctime(&st),
        created: stat_birthtime(&st),
    };
    Ok((stat_kind(&st), now))
}

/// Linux: [`observe_at`] from `statx`, which also gives the creation time, as the scan read
/// it. On FAT and exFAT, where neither the file ID nor the change time is kept, that's what
/// tells a file put in another one's place apart.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn observed_from_statx(st: &libc::statx) -> (libc::mode_t, Observed) {
    let dev = libc::makedev(st.stx_dev_major, st.stx_dev_minor) as u64;
    let now = Observed {
        size: st.stx_size,
        id: Some((dev, u128::from(st.stx_ino))),
        modified: Some(statx_time(&st.stx_mtime)),
        changed: statx_time(&st.stx_ctime),
        created: statx_btime(st),
    };
    (libc::mode_t::from(st.stx_mode) & libc::S_IFMT, now)
}

fn remove_file_at(dirfd: RawFd, name: &CStr, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
    let (kind, now) = observe_at(dirfd, name).map_err(RemoveFail::before)?;
    check_kind(kind, libc::S_IFREG).map_err(RemoveFail::before)?;
    if let Some(check) = check {
        check.verify(&now).map_err(RemoveFail::before)?;
    }
    unlink_at(dirfd, name, 0).map_err(delete_request_failed)
}

fn remove_dir_at(dirfd: RawFd, name: &CStr, expected_id: Option<(u64, u128)>) -> Result<(), RemoveFail> {
    let st = fstatat_nofollow(dirfd, name).map_err(RemoveFail::before)?;
    check_stat(&st, libc::S_IFDIR).map_err(RemoveFail::before)?;
    if let Some(want) = expected_id
        && want != stat_id(&st)
    {
        return Err(RemoveFail::before(changed_error("was replaced by another directory")));
    }
    unlink_at(dirfd, name, libc::AT_REMOVEDIR).map_err(delete_request_failed)
}

/// Delete one regular file without following links.
pub(crate) fn remove_file_nofollow(path: &Path, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
    let (dir, name) = open_parent(path).map_err(RemoveFail::before)?;
    remove_file_at(dir.as_raw_fd(), &name, check)
}

/// Delete one empty, real directory without following links.
pub(crate) fn remove_dir_nofollow(path: &Path, expected_id: Option<(u64, u128)>) -> Result<(), RemoveFail> {
    let (dir, name) = open_parent(path).map_err(RemoveFail::before)?;
    remove_dir_at(dir.as_raw_fd(), &name, expected_id)
}

/// An open directory descriptor. Children are reached with the `*at` calls relative to
/// it, so renaming or replacing any path component above it changes nothing.
pub(crate) struct PinnedDir {
    fd: OwnedFd,
    id: (u64, u128),
    /// Linux: the mount ID, and whether the directory is the root of a mount. Always
    /// `(None, false)` elsewhere.
    mount: ScanFacts,
    /// The file system keeps file IDs ([`persistent_facts`]). Without that [`PinnedDir::id`]
    /// is `None`.
    ids_kept: bool,
    /// The permissions [`PinnedDir::make_writable`] replaced, put back when this value is
    /// dropped, so a removal that stops leaves the folder's permissions as they were.
    restore_mode: Cell<Option<libc::mode_t>>,
}

impl PinnedDir {
    /// `ids_kept` is the parent's answer for a child on the same file system, or `None` to
    /// ask the file system.
    fn from_fd(fd: OwnedFd, ids_kept: Option<bool>) -> io::Result<PinnedDir> {
        let st = fstat(fd.as_raw_fd())?;
        check_stat(&st, libc::S_IFDIR)?;
        let (mount_id, mount_root) = fd_mount(&fd);
        let ids_kept = ids_kept.unwrap_or_else(|| fd_ids_kept(&fd, mount_id));
        #[allow(clippy::unnecessary_cast)]
        let mount = ScanFacts { device: Some(st.st_dev as u64), mount_id, mount_root, ..ScanFacts::PLAIN };
        Ok(PinnedDir { id: stat_id(&st), fd, mount, ids_kept, restore_mode: Cell::new(None) })
    }

    pub(crate) fn open(path: &Path) -> io::Result<PinnedDir> {
        let c = cpath(path)?;
        PinnedDir::from_fd(open_dir_fd(libc::AT_FDCWD, &c)?, None)
    }

    /// Open the subdirectory `name`. A directory on another mount is refused with an
    /// error for which `is_unsafe_path_error` is true:
    /// deleting what's in it would delete another file system's files. On Linux so is a
    /// directory whose mount ID can't be read, because a bind mount of the same file system
    /// can't be ruled out without it.
    pub(crate) fn open_child(&self, name: &str) -> io::Result<PinnedDir> {
        let c = cname(name)?;
        // Only a child on this file system is kept, so it keeps file IDs as this one does.
        let child = PinnedDir::from_fd(open_dir_fd(self.fd.as_raw_fd(), &c)?, Some(self.ids_kept))?;
        match self.mount.folder_boundary(&child.mount) {
            Some(false) => Ok(child),
            Some(true) => Err(unsafe_path_error("is a separate file system mounted inside the folder")),
            None => Err(unsafe_path_error(
                "may be a separate file system mounted inside the folder (this system doesn't report mount IDs)",
            )),
        }
    }

    /// The directory's file ID, or `None` where the file system doesn't keep file IDs (Linux
    /// FAT, exFAT, CIFS with `noserverino`). There the number changes when the kernel loads
    /// the folder again, so comparing it would refuse a folder that never changed. Nothing in
    /// a folder is deleted on the strength of its ID alone: each file is still checked, and
    /// only an empty folder can be removed.
    pub(crate) fn id(&self) -> Option<(u64, u128)> {
        self.ids_kept.then_some(self.id)
    }

    /// Add owner write permission when it is missing, so the entries inside can be
    /// unlinked. Works on the descriptor, never on a path. The old permissions come back
    /// when this value is dropped: before the emptied folder is deleted (which needs only
    /// its parent's permission), or when the removal stops.
    pub(crate) fn make_writable(&self) -> io::Result<()> {
        let st = fstat(self.fd.as_raw_fd())?;
        if st.st_mode & libc::S_IWUSR != 0 {
            return Ok(());
        }
        let old = st.st_mode & 0o7777;
        // SAFETY: the descriptor is open and the mode is a valid permission set.
        if unsafe { libc::fchmod(self.fd.as_raw_fd(), old | libc::S_IWUSR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if self.restore_mode.get().is_none() {
            self.restore_mode.set(Some(old));
        }
        Ok(())
    }

    pub(crate) fn remove_child_file(&self, name: &str, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
        let c = cname(name).map_err(RemoveFail::before)?;
        remove_file_at(self.fd.as_raw_fd(), &c, check)
    }

    pub(crate) fn remove_child_dir(&self, name: &str, expected_id: Option<(u64, u128)>) -> Result<(), RemoveFail> {
        let c = cname(name).map_err(RemoveFail::before)?;
        remove_dir_at(self.fd.as_raw_fd(), &c, expected_id)
    }
}

impl Drop for PinnedDir {
    fn drop(&mut self) {
        if let Some(mode) = self.restore_mode.take() {
            // SAFETY: the descriptor is still open and `mode` is the folder's own earlier
            // permission set. Best effort: a failure leaves the folder writable for its owner.
            unsafe { libc::fchmod(self.fd.as_raw_fd(), mode) };
        }
    }
}

/// Linux: the mount ID of the open directory, and whether it's the root of a mount. The
/// mount ID comes from `/proc/self/fdinfo` when `statx` can't give it.
#[cfg(target_os = "linux")]
fn fd_mount(fd: &OwnedFd) -> (Option<u64>, bool) {
    let (id, root) = match statx(fd.as_raw_fd(), c"", libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT) {
        Ok(st) => {
            let (_, root, id) = statx_facts(&st);
            (id, root)
        }
        Err(_) => (None, false),
    };
    (id.or_else(|| fd_mount_id(fd)), root)
}

#[cfg(not(target_os = "linux"))]
fn fd_mount(_fd: &OwnedFd) -> (Option<u64>, bool) {
    (None, false)
}

/// Whether the file system of the open folder keeps file IDs ([`persistent_facts`]).
#[cfg(target_os = "linux")]
fn fd_ids_kept(fd: &OwnedFd, mount_id: Option<u64>) -> bool {
    fd_persistent_facts(fd, mount_id).file_ids
}

#[cfg(not(target_os = "linux"))]
fn fd_ids_kept(_fd: &OwnedFd, _mount_id: Option<u64>) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Durable writes flush files and their folders through `sync_file`. A local temp
    /// folder takes the `F_FULLFSYNC` path on macOS. The `fsync` fallback needs an SMB
    /// mount, which these tests don't have.
    #[test]
    fn sync_file_flushes_files_and_directories() {
        let t = tempfile::tempdir().unwrap();
        let f = File::create(t.path().join("f")).unwrap();
        sync_file(&f).unwrap();
        sync_dir(t.path()).unwrap();
    }

    /// NFS can report `ENOENT` for an unlink that worked: the answer to the first request got
    /// lost and the repeat found nothing. The new name is then the only one, and the undo
    /// must not remove it.
    #[test]
    fn rename_fallback_keeps_the_only_name_after_an_unlink_that_worked() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("a.txt"), t.path().join("b.txt"));
        fs::write(&from, b"only copy").unwrap();
        let worked_then_failed = |path: &Path| {
            fs::remove_file(path).unwrap();
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        };
        link_unlink_with(&from, &to, worked_then_failed).unwrap();
        assert!(fs::symlink_metadata(&from).is_err());
        assert_eq!(fs::read(&to).unwrap(), b"only copy");
    }

    /// An unlink that really failed leaves the old name, so the new one is undone.
    #[test]
    fn rename_fallback_undoes_the_new_name_when_the_unlink_failed() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("a.txt"), t.path().join("b.txt"));
        fs::write(&from, b"data").unwrap();
        let err = link_unlink_with(&from, &to, |_| Err(io::Error::from_raw_os_error(libc::EIO))).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(fs::read(&from).unwrap(), b"data");
        assert!(fs::symlink_metadata(&to).is_err());
    }

    /// The old name holds another file now: both names stay and the error is returned.
    #[test]
    fn rename_fallback_leaves_both_names_when_it_cant_tell() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("a.txt"), t.path().join("b.txt"));
        fs::write(&from, b"original").unwrap();
        let replaced = |path: &Path| {
            fs::remove_file(path).unwrap();
            fs::write(path, b"someone else's").unwrap();
            Err(io::Error::from_raw_os_error(libc::EIO))
        };
        link_unlink_with(&from, &to, replaced).unwrap_err();
        assert_eq!(fs::read(&from).unwrap(), b"someone else's");
        assert_eq!(fs::read(&to).unwrap(), b"original");
    }

    /// The delete walk never enters a separate file system: a folder with another device,
    /// and on Linux a bind mount from the same file system (same device, another mount).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn open_child_refuses_a_mounted_file_system() {
        crate::test_mounts::with_mounts("sys::unix::tests::open_child_refuses_a_mounted_file_system", |mounter| {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("root");
            for dir in ["plain", "nas", "bound"] {
                fs::create_dir_all(root.join(dir)).unwrap();
            }
            let _nas = mounter.new_fs(&root.join("nas"));
            let pinned = PinnedDir::open(&root).unwrap();
            pinned.open_child("plain").unwrap();
            let err = pinned.open_child("nas").err().expect("a mount must be refused");
            assert!(crate::fsx::is_unsafe_path_error(&err), "{err}");
            if let Some(_bound) = mounter.bind(&root.join("plain"), &root.join("bound")) {
                let err = pinned.open_child("bound").err().expect("a bind mount must be refused");
                assert!(crate::fsx::is_unsafe_path_error(&err), "{err}");
            }
        });
    }

    /// macOS: the kernel's delete check plus a matching deny entry. An owned folder without
    /// write permission (which cleanup fixes itself) and a flag don't count, and Apple's own
    /// entry on the home folder's Documents does.
    #[cfg(target_os = "macos")]
    #[test]
    fn acl_entries_that_deny_deleting_are_found_on_macos() {
        use std::process::Command;
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        for dir in ["plain", "denyself", "denychild", "readonly"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        for file in ["plain/f", "denychild/f", "readonly/f", "denyfile", "locked"] {
            fs::write(root.join(file), b"x").unwrap();
        }
        let run = |args: &[&str], path: &Path| {
            let out = Command::new(args[0]).args(&args[1..]).arg(path).output().unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
        };
        run(&["/bin/chmod", "+a", "everyone deny delete"], &root.join("denyself"));
        run(&["/bin/chmod", "+a", "everyone deny delete_child"], &root.join("denychild"));
        run(&["/bin/chmod", "+a", "everyone deny delete"], &root.join("denyfile"));
        run(&["/bin/chmod", "555"], &root.join("readonly"));
        run(&["/usr/bin/chflags", "uchg"], &root.join("locked"));
        let denied = |rel: &str| lstat_for_scan(&root.join(rel), false).unwrap().1.denied;
        let results: Vec<_> =
            ["plain/f", "denyself", "denychild", "denychild/f", "denyfile", "readonly/f", "locked"].map(denied).into();
        run(&["/usr/bin/chflags", "nouchg"], &root.join("locked"));
        run(&["/bin/chmod", "755"], &root.join("readonly"));
        run(&["/bin/chmod", "-N"], &root.join("denyself"));
        run(&["/bin/chmod", "-N"], &root.join("denychild"));
        run(&["/bin/chmod", "-N"], &root.join("denyfile"));
        let acl = Some(DeleteBlocker::AclDeniesDelete);
        assert_eq!(results, [None, acl, None, acl, acl, None, None]);
        assert_eq!(mount_facts(&root.join("denyfile")).unwrap().1.denied, None, "mount facts skip the check");
        if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
            let documents = home.join("Documents");
            let apple_entry = cpath(&documents).is_ok_and(|c| macos_acl::denies(&c, macos_acl::ACL_DELETE));
            if apple_entry {
                assert_eq!(lstat_for_scan(&documents, true).unwrap().1.denied, acl, "Apple's deny delete on Documents");
            }
        }
    }

    /// The CIFS client shows `serverino` among the file system options of its mount in
    /// `/proc/self/mountinfo` while it uses the server's inode numbers. Linux 7.0 shows
    /// nothing for `noserverino` (lines 41 and 45 are copied from it), older kernels show
    /// `noserverino`. Only the mount with that ID counts, and only whole options.
    #[test]
    fn cifs_server_inode_numbers_are_read_from_mountinfo() {
        let text = "\
            29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
            41 212 0:69 / /mnt/fruitno rw,relatime - cifs //172.17.0.2/lockwelltest rw,vers=3.1.1,cache=strict,\
            upcall_target=app,username=lockwelltest,uid=0,noforceuid,gid=0,noforcegid,addr=172.17.0.2,file_mode=0755,\
            dir_mode=0755,soft,nounix,mapposix,reparse=nfs,nativesocket,symlink=native,rsize=4194304,wsize=4194304,\
            bsize=1048576,echo_interval=60,nosharesock,actimeo=1,closetimeo=1\n\
            42 29 0:38 / /mnt/other rw,relatime - cifs //nas/other rw,vers=3.1.1,serverino,mapposix\n\
            43 29 0:39 / /mnt/odd\\040name rw,relatime - cifs //nas/odd rw,vers=3.0,noserverino\n\
            44 29 0:40 / /mnt/x rw - cifs //nas/x rw,serverinox\n\
            45 212 0:70 / /mnt/fruit rw,relatime - cifs //172.17.0.2/lockwelltest rw,vers=3.1.1,cache=strict,\
            username=lockwelltest,uid=0,noforceuid,gid=0,noforcegid,addr=172.17.0.2,file_mode=0755,dir_mode=0755,soft,\
            nounix,serverino,mapposix,reparse=nfs,nativesocket,symlink=native,rsize=4194304,wsize=4194304\n";
        let uses = |id| mount_options(text, id).as_deref().map(cifs_uses_server_inodes);
        assert_eq!(uses(41), Some(false), "noserverino on Linux 7.0");
        assert_eq!(uses(42), Some(true));
        assert_eq!(uses(43), Some(false), "noserverino on older kernels");
        assert_eq!(uses(44), Some(false), "only the whole option counts");
        assert_eq!(uses(45), Some(true));
        assert_eq!(uses(99), None, "a mount that isn't listed can't be told");
        assert_eq!(mount_options("", 41), None);
        let root = mount_options(text, 29).unwrap();
        assert_eq!(root, ["rw", "relatime", "rw"]);
    }

    /// Linux FAT and exFAT number an inode anew each time it's loaded and don't keep change
    /// times. CIFS keeps the server's numbers unless the mount says otherwise. Everything
    /// else keeps both.
    #[cfg(target_os = "linux")]
    #[test]
    fn file_systems_that_renumber_inodes_are_known() {
        let neither = Persistent { file_ids: false, change_times: false };
        assert_eq!(persistent_by_magic(magic::FAT, || None), neither);
        assert_eq!(persistent_by_magic(magic::EXFAT, || None), neither);
        // A mount ID that isn't in mountinfo, or none at all: can't tell, so everything is kept.
        assert_eq!(persistent_by_magic(magic::CIFS, || None), Persistent::ALL);
        assert_eq!(persistent_by_magic(magic::SMB2, || Some(u64::MAX)), Persistent::ALL);
        assert_eq!(persistent_by_magic(0xEF53, || None), Persistent::ALL, "ext4");
        let t = tempfile::tempdir().unwrap();
        assert_eq!(
            persistent_facts(t.path()).unwrap().file_ids,
            fs_magic(&cpath(t.path()).unwrap()).unwrap() != magic::FAT
        );
    }

    /// Linux: the scan's metadata comes from `statx` with `AT_NO_AUTOMOUNT`, std's from
    /// `statx` without it. Both must give the same values, or the delete walk and earlier
    /// inventories would see every item as changed.
    #[cfg(target_os = "linux")]
    #[test]
    fn statx_metadata_matches_std() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let (file, dir, link, ro) = (t.path().join("f"), t.path().join("d"), t.path().join("l"), t.path().join(".ro"));
        fs::write(&file, b"12345").unwrap();
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        fs::write(&ro, b"x").unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).unwrap();
        for path in [&file, &dir, &link, &ro, &t.path().to_path_buf()] {
            let meta = metadata_nofollow(path).unwrap();
            assert!(meta.statx.is_some(), "statx is used where it's there");
            let md = fs::symlink_metadata(path).unwrap();
            assert_eq!(meta.info, info_from_metadata(&md, path), "{}", path.display());
            assert_eq!((meta.dev, meta.uid, meta.mode), (md.dev(), md.uid(), md.mode()));
            assert_eq!(lstat(path).unwrap(), meta.info);
        }
        // The delete walk reads the same times, the creation time included.
        let dirfd = PinnedDir::open(t.path()).unwrap();
        let (kind, now) = observe_at(dirfd.fd.as_raw_fd(), c"f").unwrap();
        let info = lstat(&file).unwrap();
        assert_eq!(kind, libc::S_IFREG);
        assert_eq!(
            (now.size, now.id, now.modified, now.changed, now.created),
            (5, info.file_id, Some(info.modified), info.changed, info.created)
        );
    }

    /// An automount point that isn't mounted yet counts as the root of a mount, with or
    /// without its mask bit (kernels before 5.8 don't set that), so the scan never lists it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_automount_point_counts_as_a_mount() {
        #[allow(clippy::unnecessary_cast)]
        let (automount, mount_root) = (libc::STATX_ATTR_AUTOMOUNT as u64, libc::STATX_ATTR_MOUNT_ROOT as u64);
        let with = |attributes: u64, mask: u64| {
            // SAFETY: statx is plain data, and all zeroes is a valid value.
            let mut st: libc::statx = unsafe { std::mem::zeroed() };
            st.stx_attributes = attributes;
            st.stx_attributes_mask = mask;
            statx_facts(&st).1
        };
        assert!(!with(0, 0));
        assert!(!with(0, automount | mount_root));
        assert!(with(automount, 0));
        assert!(with(automount, automount));
        assert!(with(mount_root, mount_root));
    }

    #[test]
    fn mount_ids_parse_from_fdinfo() {
        let text = "pos:\t0\nflags:\t02100000\nmnt_id:\t29\nino:\t1234\n";
        assert_eq!(parse_fdinfo_mount_id(text), Some(29));
        assert_eq!(parse_fdinfo_mount_id("pos:\t0\nflags:\t02100000\n"), None);
        assert_eq!(parse_fdinfo_mount_id("mnt_id:\tx\n"), None);
    }

    /// Linux: the mount ID from `/proc/self/fdinfo`, used where `statx` doesn't give one, is
    /// the same ID `statx` gives, for an entry and for an open folder.
    #[cfg(target_os = "linux")]
    #[test]
    fn fdinfo_mount_ids_match_statx() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("f");
        fs::write(&file, b"x").unwrap();
        for path in [t.path(), file.as_path()] {
            let c = cpath(path).unwrap();
            let from_proc = path_mount_id(&c).expect("a mount ID from /proc");
            match statx(libc::AT_FDCWD, &c, libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT) {
                Ok(st) if st.stx_mask & libc::STATX_MNT_ID != 0 => assert_eq!(from_proc, st.stx_mnt_id),
                _ => println!("statx gives no mount ID here, so only /proc was read"),
            }
        }
        let dir = PinnedDir::open(t.path()).unwrap();
        assert_eq!(dir.mount.mount_id, path_mount_id(&cpath(t.path()).unwrap()));
    }

    /// macOS: an APFS folder keeps extended attributes itself, so a `._` file there is an
    /// ordinary file whose own attributes are listed (and any error reading them counts).
    #[cfg(target_os = "macos")]
    #[test]
    fn appledouble_files_on_native_volumes_are_ordinary() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(native_xattrs(t.path()), Some(true));
        let companion = t.path().join("._a");
        fs::write(&companion, b"x").unwrap();
        assert!(!emulated_xattrs_companion(&companion));
        assert!(extra_metadata(&companion, false).is_ok());
    }

    /// The scan facts see a Finder lock and an append-only flag, and tell who owns an entry.
    #[cfg(target_os = "macos")]
    #[test]
    fn scan_facts_read_macos_flags() {
        let t = tempfile::tempdir().unwrap();
        let (locked, append, plain) = (t.path().join("locked"), t.path().join("append"), t.path().join("plain"));
        for f in [&locked, &append, &plain] {
            fs::write(f, b"x").unwrap();
        }
        let chflags = |flags: &str, path: &Path| {
            assert!(std::process::Command::new("/usr/bin/chflags").arg(flags).arg(path).status().unwrap().success());
        };
        chflags("uchg", &locked);
        chflags("uappnd", &append);
        let facts = |p: &Path| lstat_for_scan(p, false).unwrap().1;
        let (l, a, p) = (facts(&locked), facts(&append), facts(&plain));
        chflags("nouchg", &locked);
        chflags("nouappnd", &append);
        assert_eq!(l.flag, Some(DeleteBlocker::Locked));
        assert_eq!(a.flag, Some(DeleteBlocker::UserAppendOnly));
        assert_eq!(p.flag, None);
        assert!(p.owned && !p.sticky && !p.mount_root);
        assert_eq!(p.device, Some(fs::metadata(&plain).unwrap().dev()));
    }
}
