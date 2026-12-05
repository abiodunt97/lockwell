//! Unix implementation on `libc` (Linux and macOS, other Unix systems get the portable
//! subset). Compile-checked for Linux and macOS. Runtime tests run on Windows only.
//!
//! Removal uses directory file descriptors and the `*at` calls (`openat`, `fstatat`,
//! `unlinkat`) with `O_NOFOLLOW` and `AT_SYMLINK_NOFOLLOW`, so a directory swapped for a
//! symlink mid-way is never followed.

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

use super::{ExtraData, FileCheck, RemoveFail};
use crate::fsx::{EntryInfo, EntryType, changed_error, unsafe_path_error};

/// macOS `SF_DATALESS`: an iCloud or File Provider file whose content isn't on disk.
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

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
        readonly: md.permissions().readonly(),
        hidden: path.file_name().is_some_and(|n| n.as_bytes().first() == Some(&b'.')),
        nlink: Some(md.nlink()),
        file_id: Some((md.dev(), u128::from(md.ino()))),
        cloud_placeholder: is_dataless(md),
    }
}

pub(crate) fn lstat(path: &Path) -> io::Result<EntryInfo> {
    let md = fs::symlink_metadata(path)?;
    Ok(info_from_metadata(&md, path))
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
    if let Err(e) = fs::remove_file(from) {
        // Undo: drop the new name if it is still our hard link, so nothing changed.
        if let Ok(t) = fs::symlink_metadata(to)
            && t.dev() == md.dev()
            && t.ino() == md.ino()
        {
            let _ = fs::remove_file(to);
        }
        return Err(e);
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

#[cfg(target_os = "linux")]
pub(crate) fn is_network_path(path: &Path) -> io::Result<bool> {
    const NETWORK_MAGICS: [u32; 7] = [
        0xFF53_4D42, // CIFS
        0xFE53_4D42, // SMB2
        0x0000_517B, // SMB
        0x0000_6969, // NFS
        0x5346_414F, // AFS
        0x0000_564C, // NCP
        0x00C3_6400, // Ceph
    ];
    let c = cpath(path)?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer for statfs.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let magic = st.f_type as u32;
    Ok(NETWORK_MAGICS.contains(&magic))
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

/// Extended attribute names of an entry, read without following a symlink.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn extra_metadata(path: &Path) -> io::Result<Vec<ExtraData>> {
    let c = cpath(path)?;
    for _ in 0..8 {
        let need = list_xattr_raw(&c, std::ptr::null_mut(), 0);
        if need < 0 {
            let e = io::Error::last_os_error();
            if errno_is(&e, &[libc::ENOTSUP, libc::EOPNOTSUPP]) {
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
pub(crate) fn extra_metadata(_path: &Path) -> io::Result<Vec<ExtraData>> {
    Ok(Vec::new())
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
    let kind = stat_kind(st);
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

/// The modification time of `st` as the `SystemTime` std builds from the same fields
/// (`Metadata::modified`, used by the scan), so the two compare exactly. `None` inside
/// means std would have failed too (out-of-range nanoseconds).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_mtime(st: &libc::stat) -> Option<Option<SystemTime>> {
    let secs = st.st_mtime as i64;
    let nanos = st.st_mtime_nsec as i64;
    if !(0..1_000_000_000).contains(&nanos) {
        return Some(None);
    }
    let nanos = Duration::from_nanos(nanos.unsigned_abs());
    let base = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    Some(base.and_then(|b| b.checked_add(nanos)))
}

/// Other Unix systems: the time isn't compared, size and file ID still are.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stat_mtime(_st: &libc::stat) -> Option<Option<SystemTime>> {
    None
}

fn remove_file_at(dirfd: RawFd, name: &CStr, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
    let st = fstatat_nofollow(dirfd, name).map_err(RemoveFail::before)?;
    check_stat(&st, libc::S_IFREG).map_err(RemoveFail::before)?;
    if let Some(check) = check {
        let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        check.verify(size, Some(stat_id(&st)), stat_mtime(&st)).map_err(RemoveFail::before)?;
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
}

impl PinnedDir {
    fn from_fd(fd: OwnedFd) -> io::Result<PinnedDir> {
        let st = fstat(fd.as_raw_fd())?;
        check_stat(&st, libc::S_IFDIR)?;
        Ok(PinnedDir { id: stat_id(&st), fd })
    }

    pub(crate) fn open(path: &Path) -> io::Result<PinnedDir> {
        let c = cpath(path)?;
        PinnedDir::from_fd(open_dir_fd(libc::AT_FDCWD, &c)?)
    }

    pub(crate) fn open_child(&self, name: &str) -> io::Result<PinnedDir> {
        let c = cname(name)?;
        PinnedDir::from_fd(open_dir_fd(self.fd.as_raw_fd(), &c)?)
    }

    pub(crate) fn id(&self) -> Option<(u64, u128)> {
        Some(self.id)
    }

    /// Add owner write permission when it is missing, so the entries inside can be
    /// unlinked. Works on the descriptor, never on a path.
    pub(crate) fn make_writable(&self) -> io::Result<()> {
        let st = fstat(self.fd.as_raw_fd())?;
        if st.st_mode & libc::S_IWUSR != 0 {
            return Ok(());
        }
        let mode = (st.st_mode & 0o7777) | libc::S_IWUSR;
        // SAFETY: the descriptor is open and `mode` is a valid permission set.
        if unsafe { libc::fchmod(self.fd.as_raw_fd(), mode) } != 0 {
            return Err(io::Error::last_os_error());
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
}
