//! Windows implementation on `windows-sys`.
//!
//! Rules followed everywhere in this file:
//!
//! * Every path handed to a raw Win32 call goes through [`verbatim`] first, so long paths
//!   work and no Win32 path normalisation (trailing dot or space stripping) changes which
//!   object is addressed.
//! * Entries are opened with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, so
//!   the handle refers to the link or reparse point itself, never to its target. Checks are
//!   made on that handle, and deletions go through the same handle.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{DirEntry, File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_EA_INFORMATION, FileEaInformation, NtQueryEaFile, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, FILETIME, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_EAS_NOT_SUPPORTED, STATUS_NO_EAS_ON_FILE, STATUS_NO_MORE_EAS,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, CreatePrivateObjectSecurityEx, DACL_SECURITY_INFORMATION, DestroyPrivateObjectSecurity,
    GENERIC_MAPPING, GetAce, GetKernelObjectSecurity, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    INHERITED_ACE, SE_DACL_PROTECTED, SEF_DACL_AUTO_INHERIT, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_EA, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FileAttributeTagInfo, FileBasicInfo,
    FileDispositionInfo, FileDispositionInfoEx, FileIdInfo, FindClose, FindFirstStreamW, FindNextStreamW,
    FindStreamInfoStandard, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetDriveTypeW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFileType, GetVolumeInformationByHandleW, GetVolumeInformationW,
    GetVolumePathNameW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL,
    SYNCHRONIZE, SetFileInformationByHandle, WIN32_FIND_STREAM_DATA,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{DeleteBlocker, ExtraData, FileCheck, Observed, Others, Persistent, RemoveFail, ScanFacts};
use crate::fsx::{EntryInfo, EntryType, changed_error, unsafe_path_error};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Open the link or reparse point itself, and allow directories to be opened.
const NOFOLLOW_FLAGS: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;

const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// `IO_REPARSE_TAG_CLOUD` and its 15 variants `IO_REPARSE_TAG_CLOUD_1` to `_F`.
const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_VARIANT_MASK: u32 = 0x0000_F000;
const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;
const CLOUD_ATTRIBUTES: u32 =
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE;

/// `GetDriveTypeW` result for a remote (network) drive.
const DRIVE_REMOTE: u32 = 4;

const ERROR_INVALID_FUNCTION: i32 = 1;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_NOT_SUPPORTED: i32 = 50;
const ERROR_INVALID_PARAMETER: i32 = 87;

/// Windows error codes that mean another program holds the file open.
pub(crate) fn is_sharing_violation(err: &io::Error) -> bool {
    // ERROR_SHARING_VIOLATION 32, ERROR_LOCK_VIOLATION 33.
    matches!(err.raw_os_error(), Some(32 | 33))
}

// ---------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------

/// Convert `path` to the `\\?\` verbatim form used for raw Win32 calls.
///
/// Absolute drive and UNC paths are converted by prefixing, keeping every component
/// exactly as written (no trailing dot or space stripping). `..` is resolved lexically,
/// as Win32 does, and never climbs above the drive or share root. Relative paths are
/// joined to the working directory first. Only drive-relative (`C:x`) and root-relative
/// (`\x`) paths go through `GetFullPathNameW` (`std::path::absolute`), because they
/// depend on per-drive state. Paths that are already verbatim are returned unchanged.
/// Device paths (`\\.\C:\x`) become `\\?\C:\x` the same way: both forms name the same
/// object, but Win32 strips trailing dots and spaces from the `\\.\` form. A device path
/// with no name below the device (`\\.\C:`, the volume itself) is returned unchanged.
///
/// `GetFullPathNameW` isn't used for `..` or relative paths because it strips trailing
/// dots and spaces from every component, so `sub\..\x.` would address `x`.
pub(crate) fn verbatim(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    if let Some(v) = try_verbatim(path) {
        return Ok(v);
    }
    let relative = !matches!(path.components().next(), Some(Component::Prefix(_) | Component::RootDir));
    if relative && let Some(v) = try_verbatim(&std::env::current_dir()?.join(path)) {
        return Ok(v);
    }
    let abs = std::path::absolute(path)?;
    Ok(try_verbatim(&abs).unwrap_or(abs))
}

fn try_verbatim(path: &Path) -> Option<PathBuf> {
    let mut comps = path.components().peekable();
    let Some(Component::Prefix(prefix)) = comps.next() else {
        return None;
    };
    let mut out = match prefix.kind() {
        Prefix::Verbatim(_) | Prefix::VerbatimUNC(..) | Prefix::VerbatimDisk(_) => {
            return Some(path.to_path_buf());
        }
        Prefix::DeviceNS(device) => {
            // std reports a root after every `\\.\` prefix, so look for a name instead.
            if !path.components().any(|c| matches!(c, Component::Normal(_) | Component::CurDir | Component::ParentDir))
            {
                return Some(path.to_path_buf());
            }
            let mut s = OsString::from(r"\\?\");
            s.push(device);
            s
        }
        Prefix::Disk(letter) => {
            // A drive-relative path like `C:foo` depends on the per-drive current directory.
            if !matches!(comps.peek(), Some(Component::RootDir)) {
                return None;
            }
            let mut s = OsString::from(r"\\?\");
            s.push(format!("{}:", char::from(letter)));
            s
        }
        Prefix::UNC(server, share) => {
            let mut s = OsString::from(r"\\?\UNC\");
            s.push(server);
            s.push(r"\");
            s.push(share);
            s
        }
    };
    if matches!(comps.peek(), Some(Component::RootDir)) {
        comps.next();
    }
    out.push(r"\");
    let mut names: Vec<&OsStr> = Vec::new();
    for c in comps {
        match c {
            Component::Normal(name) => names.push(name),
            Component::CurDir => {}
            // Lexical, like Win32: drop the previous name, stop at the root.
            Component::ParentDir => {
                names.pop();
            }
            // A second prefix or root can't happen here.
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(r"\");
        }
        out.push(name);
    }
    Some(PathBuf::from(out))
}

fn to_wide(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    if v.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL character"));
    }
    v.push(0);
    Ok(v)
}

fn wide_verbatim(path: &Path) -> io::Result<Vec<u16>> {
    to_wide(verbatim(path)?.as_os_str())
}

// ---------------------------------------------------------------------------------------
// Handles and metadata
// ---------------------------------------------------------------------------------------

fn open_handle(path: &Path, access: u32, share: u32, flags: u32) -> io::Result<OwnedHandle> {
    let wide = wide_verbatim(path)?;
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call. A null
    // security attributes pointer and a null template handle are documented as valid.
    let h = unsafe {
        CreateFileW(wide.as_ptr(), access, share, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut())
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a valid handle that was just opened and isn't owned by anything else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle()
}

fn filetime_to_system(ft: FILETIME) -> Option<SystemTime> {
    ticks_to_system((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime))
}

/// A time in 100-nanosecond ticks since 1601, as `FILETIME` and `FILE_BASIC_INFO` hold it.
/// 0 means no time.
fn ticks_to_system(ticks: u64) -> Option<SystemTime> {
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    if ticks == 0 {
        return None;
    }
    let to_duration = |t: u64| {
        let nanos = u32::try_from((t % 10_000_000) * 100).unwrap_or(0);
        Duration::new(t / 10_000_000, nanos)
    };
    if ticks >= UNIX_EPOCH_TICKS {
        UNIX_EPOCH.checked_add(to_duration(ticks - UNIX_EPOCH_TICKS))
    } else {
        UNIX_EPOCH.checked_sub(to_duration(UNIX_EPOCH_TICKS - ticks))
    }
}

fn is_cloud_tag(tag: u32) -> bool {
    (tag & !IO_REPARSE_TAG_CLOUD_VARIANT_MASK) == IO_REPARSE_TAG_CLOUD || tag == IO_REPARSE_TAG_ONEDRIVE
}

fn reparse_tag(h: &OwnedHandle) -> io::Result<u32> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
    // SAFETY: `h` is open, `info` is a writable FILE_ATTRIBUTE_TAG_INFO and the size passed
    // matches it, as FileAttributeTagInfo requires.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw(h),
            FileAttributeTagInfo,
            (&raw mut info).cast::<c_void>(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.ReparseTag)
}

fn file_id_128(h: &OwnedHandle) -> Option<(u64, u128)> {
    // SAFETY: FILE_ID_INFO is a C struct for which all-zero bytes are valid.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is open, `info` is a writable FILE_ID_INFO of the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw(h),
            FileIdInfo,
            (&raw mut info).cast::<c_void>(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    (ok != 0).then(|| (info.VolumeSerialNumber, u128::from_le_bytes(info.FileId.Identifier)))
}

/// Raw attributes plus the portable [`EntryInfo`] for an open handle.
fn handle_info(h: &OwnedHandle) -> io::Result<(u32, EntryInfo)> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a C struct for which all-zero bytes are valid.
    let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is open and `bh` is a writable BY_HANDLE_FILE_INFORMATION.
    if unsafe { GetFileInformationByHandle(raw(h), &mut bh) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attrs = bh.dwFileAttributes;
    let has_reparse_point = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    // A failed tag query leaves 0, which classifies as a generic reparse point (fails closed).
    let tag = if has_reparse_point {
        reparse_tag(h).unwrap_or(0)
    } else {
        0
    };
    // Every file and folder in a OneDrive folder carries a cloud reparse point, downloaded ones
    // too. Windows hides it from most programs (RtlSetProcessPlaceholderCompatibilityMode), so
    // those look ordinary here. They're ordinary where it's shown as well: the tag isn't a
    // link. Only one whose content isn't on this computer is a placeholder, and the recall
    // attributes say so either way.
    let is_reparse = has_reparse_point && !(is_cloud_tag(tag) && attrs & CLOUD_ATTRIBUTES == 0);
    // SAFETY: `h` is an open handle.
    let file_type = unsafe { GetFileType(raw(h)) };

    let entry_type = if is_reparse {
        if tag == IO_REPARSE_TAG_SYMLINK {
            EntryType::Symlink
        } else {
            EntryType::ReparsePoint
        }
    } else if file_type != FILE_TYPE_DISK || attrs & FILE_ATTRIBUTE_DEVICE != 0 {
        EntryType::Other
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        EntryType::Dir
    } else {
        EntryType::File
    };
    let len = if entry_type == EntryType::File {
        (u64::from(bh.nFileSizeHigh) << 32) | u64::from(bh.nFileSizeLow)
    } else {
        0
    };
    let fallback_id =
        (u64::from(bh.dwVolumeSerialNumber), (u128::from(bh.nFileIndexHigh) << 32) | u128::from(bh.nFileIndexLow));
    // Only FILE_BASIC_INFO has the change time. A file system that can't answer leaves it
    // unknown, and then it isn't compared.
    let changed = basic_info(h).ok().and_then(|b| u64::try_from(b.ChangeTime).ok()).and_then(ticks_to_system);
    let info = EntryInfo {
        entry_type,
        len,
        modified: filetime_to_system(bh.ftLastWriteTime),
        changed,
        created: filetime_to_system(bh.ftCreationTime),
        readonly: attrs & FILE_ATTRIBUTE_READONLY != 0,
        hidden: attrs & FILE_ATTRIBUTE_HIDDEN != 0,
        nlink: Some(u64::from(bh.nNumberOfLinks)),
        file_id: Some(file_id_128(h).unwrap_or(fallback_id)),
        cloud_placeholder: attrs & CLOUD_ATTRIBUTES != 0,
    };
    Ok((attrs, info))
}

pub(crate) fn lstat(path: &Path) -> io::Result<EntryInfo> {
    let h = open_handle(path, FILE_READ_ATTRIBUTES, SHARE_ALL, NOFOLLOW_FLAGS)?;
    handle_info(&h).map(|(_, info)| info)
}

/// The access cleanup opens an entry with to delete it ([`open_for_delete`]).
const DELETE_OPEN_ACCESS: u32 = DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

/// [`lstat`] plus the scan's cleanup facts. Windows has none of the Unix flags or owners,
/// and a volume mounted in a folder is a reparse point, which the scan refuses anyway.
///
/// For the selection root and directories, delete permission comes from an open like cleanup's
/// (no link followed, `DELETE` plus attribute access, every kind of sharing allowed), so
/// the answer is the one cleanup would get:
///
/// * The access check for `DELETE` passes when the entry's own permissions grant it, or
///   when its folder grants "Delete subfolders and files" (`FILE_DELETE_CHILD`). NTFS, ReFS
///   and SMB servers (Windows and Samba) decide it at open time, so a deny entry on the file,
///   or a deny on its folder with no grant on the file, refuses the open with
///   `ERROR_ACCESS_DENIED`. Only that error counts, as [`DeleteBlocker::DeleteDenied`].
/// * The read-only attribute doesn't refuse this open: it only refuses the delete itself
///   (`STATUS_CANNOT_DELETE`), which cleanup gets past with
///   `FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE` or by clearing the attribute.
/// * A sharing violation (another program holds the entry without sharing deletion) isn't a
///   permission problem and is left to cleanup. A network error is reported immediately.
///
/// Nested files use a plain attribute open so scanning them doesn't ask other programs to
/// share deletion. Their delete permissions are checked by the actual cleanup open.
pub(crate) fn lstat_for_scan(path: &Path, selection_root: bool) -> io::Result<(EntryInfo, ScanFacts)> {
    // With the right to read the permissions too, where this account has it.
    let h = open_handle(path, FILE_READ_ATTRIBUTES | READ_CONTROL, SHARE_ALL, NOFOLLOW_FLAGS)
        .or_else(|_| open_handle(path, FILE_READ_ATTRIBUTES, SHARE_ALL, NOFOLLOW_FLAGS))?;
    let (attrs, info) = handle_info(&h)?;
    let denied = if info.entry_type == EntryType::Dir || selection_root && info.entry_type == EntryType::File {
        match open_handle(path, DELETE_OPEN_ACCESS, SHARE_ALL, NOFOLLOW_FLAGS) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => Some(DeleteBlocker::DeleteDenied),
            Err(e) if lockwell_core::error::is_network_error(&e) => return Err(e),
            _ => None,
        }
    } else {
        None
    };
    let device = volume_serial(&info);
    let hidden_or_system = attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) != 0;
    let own_permissions = has_own_permissions(path, info.entry_type == EntryType::Dir, &h);
    let has_eas = ea_size(&h) > 0;
    Ok((info, ScanFacts { device, denied, has_eas, hidden_or_system, own_permissions, ..ScanFacts::PLAIN }))
}

/// Whether the entry has permissions that were set on it: a list cut off from its folder's, or
/// one with an entry it didn't inherit, unless a new item in the same folder gets the same list
/// ([`is_what_a_new_item_gets`]). The others come back by themselves, because a restored item
/// gets its permissions from the folder it's put in. `false` when the list can't be read, and on
/// a volume that keeps none (FAT, exFAT).
fn has_own_permissions(path: &Path, is_dir: bool, h: &OwnedHandle) -> bool {
    let Some(mut descriptor) = permissions_of(h) else { return false };
    // SAFETY: `descriptor` was just filled in by Windows and outlives `list`.
    let Some(list) = (unsafe { AccessList::of(descriptor.as_mut_ptr().cast()) }) else { return false };
    let own = list.cut_off || list.any_not_inherited() && !is_what_a_new_item_gets(path, is_dir, &list);
    own && keeps_permissions(h)
}

/// The security descriptor of an open file or folder, with only its access list. `None` when it
/// can't be read.
fn permissions_of(h: &OwnedHandle) -> Option<Vec<u64>> {
    let mut needed = 0;
    // u64 for the alignment a security descriptor needs. 2 KiB hold almost every one.
    let mut buffer = vec![0u64; 256];
    loop {
        let size = (buffer.len() * size_of::<u64>()) as u32;
        // SAFETY: `h` is open, `buffer` is writable for `size` bytes, and `needed` is a valid
        // place for the size it would take.
        let ok = unsafe {
            GetKernelObjectSecurity(raw(h), DACL_SECURITY_INFORMATION, buffer.as_mut_ptr().cast(), size, &mut needed)
        };
        if ok != 0 {
            return Some(buffer);
        }
        if needed <= size || needed > 1024 * 1024 {
            return None;
        }
        buffer.resize((needed as usize).div_ceil(size_of::<u64>()), 0);
    }
}

/// The access list in a security descriptor that outlives it.
struct AccessList<'a> {
    /// The list takes nothing from the folder above ("inheritance disabled").
    cut_off: bool,
    /// Every entry: its header, then the rest of its bytes.
    entries: Vec<&'a [u8]>,
}

impl AccessList<'_> {
    /// `None` without a list, which grants everyone everything.
    ///
    /// # Safety
    ///
    /// `descriptor` points to a valid security descriptor that nothing changes or frees while
    /// the result is in use.
    unsafe fn of(descriptor: *mut c_void) -> Option<Self> {
        let (mut control, mut revision) = (0, 0);
        let (mut present, mut defaulted, mut list) = (0, 0, std::ptr::null_mut());
        // SAFETY: the caller vouches for `descriptor`, and every output is a valid local.
        let read = unsafe {
            GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) != 0
                && GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut defaulted) != 0
        };
        if !read || present == 0 || list.is_null() {
            return None;
        }
        // SAFETY: `list` points to the access list inside the descriptor.
        let count = unsafe { (*list).AceCount };
        let entries = (0..u32::from(count))
            .filter_map(|index| {
                let mut entry = std::ptr::null_mut();
                // SAFETY: `index` is below the list's own count. An access list entry starts with
                // its header, which holds the size of the whole entry.
                unsafe {
                    (GetAce(list, index, &mut entry) != 0).then(|| {
                        let size = (*entry.cast::<ACE_HEADER>()).AceSize;
                        std::slice::from_raw_parts(entry.cast::<u8>(), usize::from(size))
                    })
                }
            })
            .collect();
        Some(Self { cut_off: control & SE_DACL_PROTECTED != 0, entries })
    }

    fn any_not_inherited(&self) -> bool {
        self.entries.iter().any(|entry| u32::from(entry[ACE_FLAGS]) & INHERITED_ACE == 0)
    }

    /// The entries in a form that is the same for 2 items with the same permissions: without the
    /// inherited mark, and without the number of the sign-in. Windows lets the programs of the
    /// sign-in that made an item read it, and that number is another one after the next sign-in.
    fn comparable(&self) -> Vec<Vec<u8>> {
        /// Where the SID of an allow or deny entry starts: after the header and the rights.
        const SID: usize = size_of::<ACE_HEADER>() + size_of::<u32>();
        /// `S-1-5-5-`, which 2 more numbers follow.
        const SIGN_IN: [u8; 12] = [1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0];
        self.entries
            .iter()
            .map(|entry| {
                let mut entry = entry.to_vec();
                entry[ACE_FLAGS] &= !(INHERITED_ACE as u8);
                if entry.get(SID..).is_some_and(|sid| sid.starts_with(&SIGN_IN)) {
                    entry.truncate(SID + SIGN_IN.len());
                }
                entry
            })
            .collect()
    }
}

/// Where the flags are in an access list entry ([`ACE_HEADER`]).
const ACE_FLAGS: usize = 1;

/// Whether `list` is what Windows gives a new item in the folder of `path`. In a folder that has
/// nothing for its items to inherit, a new item gets the default list of the account that makes
/// it. None of those entries is marked as inherited, though nobody set them, and a restored item
/// gets them again. `false` when the folder's permissions can't be read.
fn is_what_a_new_item_gets(path: &Path, is_dir: bool, list: &AccessList) -> bool {
    let Some(folder) = path.parent() else { return false };
    let Ok(folder) = open_handle(folder, READ_CONTROL, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS) else { return false };
    let Some(mut folder) = permissions_of(&folder) else { return false };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the process handle is always valid, and `token` is a valid place for the result.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    // SAFETY: `token` was just opened and isn't owned by anything else.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let rights = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut made = std::ptr::null_mut();
    // SAFETY: `folder` holds a valid descriptor, `token` is open, and `rights` and `made` are
    // valid locals. No permissions of the maker's choice and no object type are documented as
    // null. Nothing is created but the descriptor.
    let ok = unsafe {
        CreatePrivateObjectSecurityEx(
            folder.as_mut_ptr().cast(),
            std::ptr::null_mut(),
            &mut made,
            std::ptr::null(),
            i32::from(is_dir),
            SEF_DACL_AUTO_INHERIT,
            raw(&token),
            &rights,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: `made` was just filled in by Windows and is freed below, after its last use.
    let same = unsafe { AccessList::of(made) }.is_some_and(|new| new.comparable() == list.comparable());
    // SAFETY: allocated by CreatePrivateObjectSecurityEx and freed once.
    unsafe { DestroyPrivateObjectSecurity(&made) };
    same
}

/// Whether the volume of `h` keeps access lists at all.
fn keeps_permissions(h: &OwnedHandle) -> bool {
    const FILE_PERSISTENT_ACLS: u32 = 0x8;
    let mut flags = 0;
    // SAFETY: `h` is open. Every output that isn't wanted is null, with a length of 0.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            raw(h),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    ok != 0 && flags & FILE_PERSISTENT_ACLS != 0
}

/// Whether a program has the folder `path` open in a way that stops the selection it belongs
/// to from being renamed (measured on NTFS):
///
/// * The selection itself (`selection_root`) can be renamed while others share its deletion, as
///   File Explorer does with the folder it shows. A command prompt in it doesn't share that.
/// * A folder inside it stops the rename while anyone has it open, File Explorer included.
///
/// A handle held for a moment (an indexer) is waited for. A folder that can't be opened for
/// another reason counts as free: the rename then says what's wrong.
pub(crate) fn folder_in_use(path: &Path, selection_root: bool) -> io::Result<bool> {
    let (access, share) = if selection_root {
        (DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
    } else {
        // The share mode only counts for a handle that could read or change something.
        (FILE_LIST_DIRECTORY | SYNCHRONIZE, 0)
    };
    match retry_sharing_violation(|| open_handle(path, access, share, NOFOLLOW_FLAGS)) {
        Ok(_) => Ok(false),
        Err(e) if is_sharing_violation(&e) => Ok(true),
        Err(e) if lockwell_core::error::is_network_error(&e) => Err(e),
        Err(_) => Ok(false),
    }
}

/// The volume serial number in an entry's file ID: what tells volumes apart on Windows.
fn volume_serial(info: &EntryInfo) -> Option<u64> {
    info.file_id.map(|(volume, _)| volume)
}

/// [`lstat`] with facts that never block, for walks that only need to stay on 1 file system:
/// only the volume serial number.
pub(crate) fn mount_facts(path: &Path) -> io::Result<(EntryInfo, ScanFacts)> {
    let info = lstat(path)?;
    let device = volume_serial(&info);
    Ok((info, ScanFacts { device, ..ScanFacts::PLAIN }))
}

/// The volume serial number of the folder that holds `dir`, its lexical parent (a verbatim
/// path can't hold a `..`), opened the way Windows resolves it. A folder redirected to
/// another volume without a reparse point (a Windows 11 bind link) has another volume's
/// serial number than the folder it's in. Plain facts, which compare with nothing, when
/// `dir` has no parent or the parent can't be opened (a network failure is still an error).
pub(crate) fn parent_facts(dir: &Path) -> io::Result<ScanFacts> {
    let dir = verbatim(dir)?;
    let Some(parent) = dir.parent() else {
        return Ok(ScanFacts::PLAIN);
    };
    let opened = open_handle(parent, FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS)
        .and_then(|h| handle_info(&h).map(|(_, info)| info));
    match opened {
        Ok(info) => Ok(ScanFacts { device: volume_serial(&info), ..ScanFacts::PLAIN }),
        Err(e) if lockwell_core::error::is_network_error(&e) => Err(e),
        Err(_) => Ok(ScanFacts::PLAIN),
    }
}

/// Always true: on Windows the deletion handles read-only attributes itself, and an ACL
/// that refuses deletion fails before anything is deleted.
pub(crate) fn can_change_dir(_path: &Path) -> io::Result<bool> {
    Ok(true)
}

/// True when the directory listing already says the entry is a cloud placeholder or
/// offline file. Lets the scanner avoid opening it (opening can start a download).
pub(crate) fn dir_entry_offline_hint(entry: &DirEntry) -> bool {
    entry.metadata().map(|m| m.file_attributes() & CLOUD_ATTRIBUTES != 0).unwrap_or(false)
}

fn check_kind(info: &EntryInfo, want: EntryType) -> io::Result<()> {
    match info.entry_type {
        t if t == want => Ok(()),
        EntryType::Symlink | EntryType::ReparsePoint => Err(unsafe_path_error("is a link or reparse point")),
        EntryType::Other => Err(unsafe_path_error("is a special file")),
        EntryType::Dir => Err(changed_error("is a directory, not a file")),
        EntryType::File => Err(changed_error("is a file, not a directory")),
    }
}

// ---------------------------------------------------------------------------------------
// Opening, creating and renaming
// ---------------------------------------------------------------------------------------

pub(crate) fn open_read_nofollow(path: &Path) -> io::Result<File> {
    // No FILE_SHARE_DELETE: the file can't be renamed or deleted while it is being read.
    open_read_sharing(path, FILE_SHARE_READ | FILE_SHARE_WRITE)
}

/// [`open_read_nofollow`] that also refuses a file another program can write to: one it has
/// open for writing, or mapped into its memory for writing, even with its handle closed. With
/// [`Others::Nobody`] it refuses a file another program has open at all. While the file is
/// open here, nobody else can open it that way either.
pub(crate) fn open_read_alone(path: &Path, others: Others) -> io::Result<File> {
    let share = match others {
        Others::Readers => FILE_SHARE_READ,
        Others::Nobody => 0,
    };
    retry_sharing_violation(|| open_read_sharing(path, share))
}

/// Virus scanners and indexers hold a file for a moment after it changed. So a sharing
/// violation is tried again for about a second before it counts.
fn retry_sharing_violation<T>(mut open: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 0;
    loop {
        match open() {
            Err(e) if is_sharing_violation(&e) && tries < 10 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            opened => return opened,
        }
    }
}

fn open_read_sharing(path: &Path, share: u32) -> io::Result<File> {
    let h = open_handle(path, FILE_GENERIC_READ, share, NOFOLLOW_FLAGS | FILE_FLAG_SEQUENTIAL_SCAN)?;
    let (_, info) = handle_info(&h)?;
    match info.entry_type {
        EntryType::File => Ok(File::from(h)),
        EntryType::Dir => Err(io::Error::new(io::ErrorKind::IsADirectory, "is a directory, not a file")),
        EntryType::Symlink | EntryType::ReparsePoint => Err(unsafe_path_error("is a link or reparse point")),
        EntryType::Other => Err(unsafe_path_error("isn't a regular file")),
    }
}

/// Names used with a pinned directory must be a single component. A `:` would address
/// an NTFS stream, a separator or `..` another directory.
fn child_path(dir: &Path, name: &str) -> io::Result<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':', '\0']) {
        return Err(unsafe_path_error("name isn't a single path component"));
    }
    Ok(dir.join(name))
}

pub(crate) fn create_dir_exclusive(path: &Path) -> io::Result<()> {
    let wide = wide_verbatim(path)?;
    // SAFETY: `wide` is NUL-terminated and outlives the call. Null security attributes are valid.
    if unsafe { CreateDirectoryW(wide.as_ptr(), std::ptr::null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn create_new_file(path: &Path) -> io::Result<File> {
    // CREATE_NEW fails if any entry exists at `path`, including a dangling link.
    OpenOptions::new().write(true).create_new(true).open(verbatim(path)?)
}

fn move_file(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
    let wfrom = wide_verbatim(from)?;
    let wto = wide_verbatim(to)?;
    // A virus scanner or an indexer can hold a file for a moment after it was written, and
    // Windows then refuses to rename it, or the folder it's in, with a sharing violation or
    // access denied. A journal or marker update that failed for that would turn a good
    // operation into one that needs recovery, so it's tried again for half a second.
    let mut tries = 0;
    loop {
        // SAFETY: both buffers are NUL-terminated UTF-16 strings that outlive the call.
        if unsafe { MoveFileExW(wfrom.as_ptr(), wto.as_ptr(), flags) } != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if tries == 5 || !(is_sharing_violation(&error) || error.raw_os_error() == Some(ERROR_ACCESS_DENIED)) {
            return Err(error);
        }
        tries += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub(crate) fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    // Without MOVEFILE_REPLACE_EXISTING the file system (or SMB server) refuses an existing
    // target, for files and directories alike. Without MOVEFILE_COPY_ALLOWED it never
    // degrades into a copy across volumes.
    move_file(from, to, MOVEFILE_WRITE_THROUGH)
}

pub(crate) fn rename_replace_file(from: &Path, to: &Path) -> io::Result<()> {
    let info = lstat(from)?;
    check_kind(&info, EntryType::File)?;
    move_file(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
}

/// Flush a file's data and metadata to storage (`FlushFileBuffers`).
pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// Flush the regular file at `path` to storage without following a link. `FlushFileBuffers`
/// needs write access, so the file is opened for writing, but nothing is written. A link,
/// reparse point, folder or special file at `path` is refused.
pub(crate) fn sync_file_nofollow(path: &Path) -> io::Result<()> {
    // A virus scanner may hold a file it was just told about without sharing writes.
    let h = retry_sharing_violation(|| {
        open_handle(path, FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES, SHARE_ALL, NOFOLLOW_FLAGS)
    })?;
    let (_, info) = handle_info(&h)?;
    check_kind(&info, EntryType::File)?;
    File::from(h).sync_all()
}

pub(crate) fn sync_dir(_path: &Path) -> io::Result<()> {
    // Windows has no directory flush. MOVEFILE_WRITE_THROUGH and FlushFileBuffers on files
    // are used instead.
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Attributes
// ---------------------------------------------------------------------------------------

fn basic_info(h: &OwnedHandle) -> io::Result<FILE_BASIC_INFO> {
    let mut info =
        FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: 0 };
    // SAFETY: `h` is open and `info` is a writable FILE_BASIC_INFO of the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw(h),
            FileBasicInfo,
            (&raw mut info).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// Replace the attributes of an open entry. Times are passed as 0, which means unchanged.
fn set_attributes(h: &OwnedHandle, attrs: u32) -> io::Result<()> {
    // FileAttributes 0 means "don't change", so an empty set must be sent as NORMAL.
    let attrs = if attrs == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        attrs
    };
    let info =
        FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: attrs };
    // SAFETY: `h` is open with FILE_WRITE_ATTRIBUTES and `info` is a FILE_BASIC_INFO of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw(h),
            FileBasicInfo,
            (&raw const info).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn update_attributes(path: &Path, change: impl Fn(u32) -> u32) -> io::Result<()> {
    let h = open_handle(path, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, SHARE_ALL, NOFOLLOW_FLAGS)?;
    let (_, info) = handle_info(&h)?;
    if matches!(info.entry_type, EntryType::Symlink | EntryType::ReparsePoint | EntryType::Other) {
        return Err(unsafe_path_error("is a link, reparse point or special file"));
    }
    let current = basic_info(&h)?.FileAttributes;
    let wanted = change(current);
    if wanted == current {
        return Ok(());
    }
    set_attributes(&h, wanted)
}

pub(crate) fn set_hidden(path: &Path) -> io::Result<()> {
    update_attributes(path, |a| a | FILE_ATTRIBUTE_HIDDEN)
}

pub(crate) fn clear_readonly(path: &Path) -> io::Result<()> {
    update_attributes(path, |a| a & !FILE_ATTRIBUTE_READONLY)
}

// ---------------------------------------------------------------------------------------
// Volumes
// ---------------------------------------------------------------------------------------

fn drive_type(root: &OsStr) -> io::Result<u32> {
    let wide = to_wide(root)?;
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    Ok(unsafe { GetDriveTypeW(wide.as_ptr()) })
}

pub(crate) fn is_network_path(path: &Path) -> io::Result<bool> {
    let v = verbatim(path)?;
    if let Some(Component::Prefix(p)) = v.components().next() {
        match p.kind() {
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return Ok(true),
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                let root = OsString::from(format!("{}:\\", char::from(d)));
                return Ok(drive_type(&root)? == DRIVE_REMOTE);
            }
            _ => {}
        }
    }
    // Volume GUID paths and similar: ask for the volume root first.
    let wide = to_wide(v.as_os_str())?;
    let mut buf = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated, `buf` is writable for the length passed.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Keep a terminating NUL even if the API filled the whole buffer.
    if let Some(last) = buf.last_mut() {
        *last = 0;
    }
    // SAFETY: `buf` holds a NUL-terminated root path written by GetVolumePathNameW.
    Ok(unsafe { GetDriveTypeW(buf.as_ptr()) } == DRIVE_REMOTE)
}

/// Windows file systems keep file IDs and change times for as long as an item exists.
pub(crate) fn persistent_facts(_path: &Path) -> io::Result<Persistent> {
    Ok(Persistent::ALL)
}

/// The label of the volume that holds `path`. A drive letter or a share is asked by its
/// root in the usual form (`W:\`, `\\server\share\`): a WinFsp drive answers
/// `ERROR_INVALID_NAME` (123) for the `\\?\W:\` form. Anything else (a volume GUID path)
/// asks `GetVolumePathNameW` for its root first.
pub(crate) fn volume_label(path: &Path) -> io::Result<Option<String>> {
    let root = volume_root(path)?;
    let mut label = [0u16; 261];
    // SAFETY: `root` holds a NUL-terminated volume root, `label` is writable for the length
    // passed, and every other output is optional and null.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = label.iter().position(|&c| c == 0).unwrap_or(label.len());
    Ok(Some(String::from_utf16_lossy(&label[..end])))
}

/// The NUL-terminated root of the volume that holds `path`, as the volume queries want it
/// (see [`volume_label`]).
fn volume_root(path: &Path) -> io::Result<Vec<u16>> {
    let v = verbatim(path)?;
    match v.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => to_wide(OsStr::new(&format!("{}:\\", char::from(d)))),
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                let mut root = OsString::from(r"\\");
                root.push(server);
                root.push(r"\");
                root.push(share);
                root.push(r"\");
                to_wide(&root)
            }
            _ => volume_path_name(&v),
        },
        _ => volume_path_name(&v),
    }
}

/// The allocation unit (cluster size) of the volume that holds `path`, from
/// `GetDiskFreeSpaceW` on its root, which works for shares too. Never `None` on Windows.
pub(crate) fn allocation_unit(path: &Path) -> io::Result<Option<u64>> {
    let mut failed = None;
    for root in cluster_size_roots(path)? {
        let (mut sectors_per_cluster, mut bytes_per_sector, mut free, mut total) = (0u32, 0u32, 0u32, 0u32);
        // SAFETY: `root` is a NUL-terminated volume root and every output is a writable u32.
        let ok = unsafe {
            GetDiskFreeSpaceW(root.as_ptr(), &mut sectors_per_cluster, &mut bytes_per_sector, &mut free, &mut total)
        };
        if ok != 0 {
            return Ok(Some(u64::from(sectors_per_cluster) * u64::from(bytes_per_sector)));
        }
        failed = Some(io::Error::last_os_error());
    }
    Err(failed.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no volume root")))
}

/// The NUL-terminated roots to ask for the cluster size of the volume that holds `path`, best
/// first. A volume mounted in a folder (`C:\Data\Disk2`) has clusters of its own, so on a
/// drive the root is the folder `GetVolumePathNameW` gives, not the drive letter's root. Its
/// usual form comes first, because a WinFsp drive refuses the `\\?\` form ([`volume_label`]),
/// then the form `GetVolumePathNameW` gave, for a path too long for the usual form. A share
/// is asked by its root ([`volume_root`]).
fn cluster_size_roots(path: &Path) -> io::Result<Vec<Vec<u16>>> {
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let v = verbatim(path)?;
    let on_drive = matches!(
        v.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    if !on_drive {
        return Ok(vec![volume_root(path)?]);
    }
    let Ok(mounted) = volume_path_name(&v) else {
        return Ok(vec![volume_root(path)?]);
    };
    let end = mounted.iter().position(|&c| c == 0).unwrap_or(mounted.len());
    let root = &mounted[..end];
    let mut roots = Vec::new();
    if let Some(rest) = root.strip_prefix(&VERBATIM[..])
        && rest.get(1) == Some(&u16::from(b':'))
    {
        roots.push(rest.iter().copied().chain([0]).collect());
    }
    roots.push(root.iter().copied().chain([0]).collect());
    Ok(roots)
}

/// The NUL-terminated volume root `GetVolumePathNameW` gives for `path`.
fn volume_path_name(path: &Path) -> io::Result<Vec<u16>> {
    let wide = to_wide(path.as_os_str())?;
    let mut root = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated, `root` is writable for the length passed.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Keep a terminating NUL even if the API filled the whole buffer.
    if let Some(last) = root.last_mut() {
        *last = 0;
    }
    Ok(root)
}

pub(crate) fn available_bytes(path: &Path) -> io::Result<u64> {
    let info = lstat(path)?;
    let dir = if info.entry_type == EntryType::File {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory"))?
    } else {
        path.to_path_buf()
    };
    // GetDiskFreeSpaceExW wants a trailing backslash on UNC and verbatim paths.
    let mut s = verbatim(&dir)?.into_os_string();
    if !s.encode_wide().last().is_some_and(|c| c == u16::from(b'\\')) {
        s.push(r"\");
    }
    let wide = to_wide(&s)?;
    let mut avail: u64 = 0;
    // SAFETY: `wide` is NUL-terminated, `avail` is a writable u64, the other outputs are
    // optional and passed as null.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(avail)
}

// ---------------------------------------------------------------------------------------
// Alternate data streams
// ---------------------------------------------------------------------------------------

struct FindGuard(HANDLE);

impl Drop for FindGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful FindFirstStreamW and is closed once.
        unsafe { FindClose(self.0) };
    }
}

/// `":name:$DATA"` gives `Some("name")`. The default stream `"::$DATA"` gives `None`.
fn stream_name(buf: &[u16]) -> Option<String> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let full = String::from_utf16_lossy(&buf[..len]);
    let rest = full.strip_prefix(':')?;
    let name = rest.rsplit_once(':').map_or(rest, |(n, _)| n);
    (!name.is_empty()).then(|| name.to_string())
}

/// Named alternate data streams of a file or directory, then, when `has_eas` (from
/// [`lstat_for_scan`]) says it has any, its NTFS extended attributes
/// ([`extended_attributes`]). A file system without streams or EAs reports none.
pub(crate) fn extra_metadata(path: &Path, has_eas: bool) -> io::Result<Vec<ExtraData>> {
    let mut out = streams(path)?;
    if has_eas {
        out.extend(extended_attributes(path)?.into_iter().map(ExtraData::Xattr));
    }
    Ok(out)
}

fn streams(path: &Path) -> io::Result<Vec<ExtraData>> {
    let wide = wide_verbatim(path)?;
    // SAFETY: WIN32_FIND_STREAM_DATA is a C struct for which all-zero bytes are valid.
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: `wide` is NUL-terminated, `data` is the WIN32_FIND_STREAM_DATA that
    // FindStreamInfoStandard requires, and flags must be 0.
    let h = unsafe { FindFirstStreamW(wide.as_ptr(), FindStreamInfoStandard, (&raw mut data).cast::<c_void>(), 0) };
    if h == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(c) if c == ERROR_HANDLE_EOF as i32 => Ok(Vec::new()),
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) => Ok(Vec::new()),
            _ => Err(err),
        };
    }
    let guard = FindGuard(h);
    let mut out = Vec::new();
    loop {
        if let Some(name) = stream_name(&data.cStreamName) {
            out.push(ExtraData::Stream(name));
        }
        // SAFETY: `guard.0` is a live find handle and `data` is writable.
        if unsafe { FindNextStreamW(guard.0, (&raw mut data).cast::<c_void>()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
                break;
            }
            return Err(err);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// Extended attributes
// ---------------------------------------------------------------------------------------

/// EA names Windows keeps for itself, compared without case. `$KERNEL.` EAs can only be
/// set from kernel mode (Smart App Control's origin claim, code integrity caches), `$CI.`
/// holds code integrity hints, and the `$LX` names are the Linux owner, group, mode and
/// device that WSL stores, which Lockwell wouldn't keep anyway (owners and permission bits
/// aren't preserved).
const IGNORED_EA_PREFIXES: [&str; 2] = ["$KERNEL.", "$CI."];
const IGNORED_EAS: [&str; 4] = ["$LXUID", "$LXGID", "$LXMOD", "$LXDEV"];

fn ignored_ea(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    IGNORED_EA_PREFIXES.iter().any(|p| upper.starts_with(p)) || IGNORED_EAS.contains(&upper.as_str())
}

/// The size of the NTFS extended attributes (EAs) of an open entry
/// (`FileEaInformation`, which needs no particular access). 0 when there are none, or when
/// the file system can't say.
fn ea_size(h: &OwnedHandle) -> u32 {
    // SAFETY: IO_STATUS_BLOCK is a C struct for which all-zero bytes are valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut info = FILE_EA_INFORMATION { EaSize: 0 };
    // SAFETY: `h` is open, `iosb` and `info` are writable and the length passed is the size
    // of `info`, as FileEaInformation requires.
    let status = unsafe {
        NtQueryInformationFile(
            raw(h),
            &mut iosb,
            (&raw mut info).cast::<c_void>(),
            size_of::<FILE_EA_INFORMATION>() as u32,
            FileEaInformation,
        )
    };
    if status < 0 { 0 } else { info.EaSize }
}

/// The names of the NTFS extended attributes (EAs) of a file or directory that has some
/// ([`ea_size`]), except the ones in [`ignored_ea`].
fn extended_attributes(path: &Path) -> io::Result<Vec<String>> {
    let h = open_handle(path, FILE_READ_EA | SYNCHRONIZE, SHARE_ALL, NOFOLLOW_FLAGS)?;
    let size = ea_size(&h);
    if size == 0 {
        return Ok(Vec::new());
    }
    // u32 elements keep the buffer aligned for FILE_FULL_EA_INFORMATION.
    let mut buf = vec![0u32; (size as usize).div_ceil(4) + 64];
    for _ in 0..4 {
        // SAFETY: as above.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        let len = u32::try_from(buf.len() * 4).unwrap_or(u32::MAX);
        // SAFETY: `h` is open with FILE_READ_EA, `buf` is writable for `len` bytes, no EA
        // list or index is passed, and the scan restarts from the first EA.
        let status = unsafe {
            NtQueryEaFile(
                raw(&h),
                &mut iosb,
                buf.as_mut_ptr().cast::<c_void>(),
                len,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                1,
            )
        };
        match status {
            STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL => {
                let bigger = buf.len() * 2;
                buf.resize(bigger, 0);
            }
            STATUS_NO_EAS_ON_FILE | STATUS_EAS_NOT_SUPPORTED | STATUS_NO_MORE_EAS => return Ok(Vec::new()),
            s if s >= 0 => {
                let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
                return Ok(parse_ea_names(&bytes).into_iter().filter(|n| !ignored_ea(n)).collect());
            }
            other => return Err(nt_error(other)),
        }
    }
    Err(io::Error::other("the extended attribute list kept growing"))
}

/// The names in a chain of `FILE_FULL_EA_INFORMATION` records: next-entry offset (u32),
/// flags (u8), name length (u8), value length (u16), then the name, a NUL and the value.
/// A record that runs past the buffer ends the list.
fn parse_ea_names(buf: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut offset = 0usize;
    while let Some(head) = buf.get(offset..offset + 8) {
        let next = u32::from_ne_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let name_len = usize::from(head[5]);
        let Some(name) = buf.get(offset + 8..offset + 8 + name_len) else { break };
        names.push(String::from_utf8_lossy(name).into_owned());
        if next == 0 {
            break;
        }
        offset += next;
    }
    names
}

/// An `io::Error` for a failed NT call. Access denied keeps its Win32 meaning, so the scan
/// reports it as a permission problem.
fn nt_error(status: NTSTATUS) -> io::Error {
    const ERROR_ACCESS_DENIED: i32 = 5;
    if status == STATUS_ACCESS_DENIED {
        io::Error::from_raw_os_error(ERROR_ACCESS_DENIED)
    } else {
        io::Error::other(format!("reading extended attributes failed with status 0x{:08X}", status as u32))
    }
}

// ---------------------------------------------------------------------------------------
// Removal
// ---------------------------------------------------------------------------------------

/// Mark an open entry for deletion. Tries POSIX semantics (the name goes away at once,
/// read-only ignored) and falls back to the classic disposition after clearing the
/// read-only attribute, for file systems and SMB servers without the extended class.
fn mark_delete(h: &OwnedHandle, attrs: u32) -> io::Result<()> {
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `h` is open with DELETE access, `ex` is a FILE_DISPOSITION_INFO_EX of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw(h),
            FileDispositionInfoEx,
            (&raw const ex).cast::<c_void>(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)) {
        return Err(err);
    }
    let cleared_readonly = attrs & FILE_ATTRIBUTE_READONLY != 0;
    if cleared_readonly {
        set_attributes(h, attrs & !FILE_ATTRIBUTE_READONLY)?;
    }
    let classic = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `h` is open with DELETE access, `classic` is a FILE_DISPOSITION_INFO of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw(h),
            FileDispositionInfo,
            (&raw const classic).cast::<c_void>(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if cleared_readonly && is_refused_delete(&err) {
            // Nothing was deleted, so put the attribute back. Best effort: the deletion
            // error is what the caller needs.
            let _ = set_attributes(h, attrs);
        }
        return Err(err);
    }
    Ok(())
}

/// True for Windows errors that mean the file system or SMB server refused a delete
/// request, so nothing was deleted: access denied (also `STATUS_CANNOT_DELETE`, for example
/// for a running program), write protection, sharing and lock violations, a directory that
/// isn't empty, and a request the file system doesn't support.
fn is_refused_delete(err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_WRITE_PROTECT: i32 = 19;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_DIR_NOT_EMPTY: i32 = 145;
    matches!(
        err.raw_os_error(),
        Some(
            ERROR_INVALID_FUNCTION
                | ERROR_ACCESS_DENIED
                | ERROR_WRITE_PROTECT
                | ERROR_SHARING_VIOLATION
                | ERROR_LOCK_VIOLATION
                | ERROR_NOT_SUPPORTED
                | ERROR_INVALID_PARAMETER
                | ERROR_DIR_NOT_EMPTY
        )
    )
}

/// A failed delete request. Only a refusal ([`is_refused_delete`]) counts as nothing
/// deleted. Any other error, a lost network connection for example, may come after the
/// file system or server acted on the request, so the entry may be gone: that counts as an
/// issued delete (fail closed).
fn delete_request_failed(err: io::Error) -> RemoveFail {
    if is_refused_delete(&err) {
        RemoveFail::before(err)
    } else {
        RemoveFail::during(err)
    }
}

fn open_for_delete(path: &Path, share: u32) -> Result<(OwnedHandle, u32, EntryInfo), RemoveFail> {
    let h = retry_sharing_violation(|| open_handle(path, DELETE_OPEN_ACCESS, share, NOFOLLOW_FLAGS))
        .map_err(RemoveFail::before)?;
    let (attrs, info) = handle_info(&h).map_err(RemoveFail::before)?;
    Ok((h, attrs, info))
}

/// Delete one regular file without following links. The checks and the deletion use the
/// same handle, so nothing can be swapped in between. With a `check`, the file is a user's
/// verified original: one that another program can still write to (open for writing, or mapped
/// into its memory) is refused with a sharing violation. A write through a mapping changes no
/// time, and a program that keeps a deleted file open would go on saving into nothing.
pub(crate) fn remove_file_nofollow(path: &Path, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
    let share = if check.is_some() {
        FILE_SHARE_READ | FILE_SHARE_DELETE
    } else {
        SHARE_ALL
    };
    let (h, attrs, info) = open_for_delete(path, share)?;
    check_kind(&info, EntryType::File).map_err(RemoveFail::before)?;
    if info.cloud_placeholder {
        return Err(RemoveFail::before(unsafe_path_error("is a cloud placeholder")));
    }
    if let Some(check) = check {
        // Same handle_info as the scan's lstat, so the values compare exactly.
        let now = Observed {
            size: info.len,
            id: info.file_id,
            modified: Some(info.modified),
            changed: info.changed,
            created: info.created,
        };
        check.verify(&now).map_err(RemoveFail::before)?;
    }
    mark_delete(&h, attrs).map_err(delete_request_failed)?;
    drop(h);
    Ok(())
}

/// Delete one empty, real directory without following links. With `expected_id`, the
/// directory must still be the one that was emptied.
pub(crate) fn remove_dir_nofollow(path: &Path, expected_id: Option<(u64, u128)>) -> Result<(), RemoveFail> {
    let (h, attrs, info) = open_for_delete(path, SHARE_ALL)?;
    check_kind(&info, EntryType::Dir).map_err(RemoveFail::before)?;
    if let (Some(want), Some(got)) = (expected_id, info.file_id)
        && want != got
    {
        return Err(RemoveFail::before(changed_error("was replaced by another directory")));
    }
    mark_delete(&h, attrs).map_err(delete_request_failed)?;
    drop(h);
    Ok(())
}

/// An open directory that can't be renamed, moved or replaced while this value lives.
///
/// The handle has `FILE_LIST_DIRECTORY` access (so its share mode is enforced) and shares
/// only read and write, never delete. Any attempt by another program to rename the
/// directory, or to swap it for a junction, fails with a sharing violation. NTFS also
/// refuses to rename an ancestor while a descendant is open, so a chain of pins from the
/// root down makes the paths of everything below them stable.
pub(crate) struct PinnedDir {
    path: PathBuf,
    id: Option<(u64, u128)>,
    _handle: OwnedHandle,
}

impl PinnedDir {
    pub(crate) fn open(path: &Path) -> io::Result<PinnedDir> {
        let path = verbatim(path)?;
        let h = open_handle(
            &path,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NOFOLLOW_FLAGS,
        )?;
        let (_, info) = handle_info(&h)?;
        check_kind(&info, EntryType::Dir)?;
        Ok(PinnedDir { path, id: info.file_id, _handle: h })
    }

    /// Open the subdirectory `name`. A directory on another volume (a different volume
    /// serial number, as for a folder that a Windows 11 bind link redirects there) is refused
    /// with an error for which `is_unsafe_path_error` is true: deleting what's in it would
    /// delete another volume's files.
    pub(crate) fn open_child(&self, name: &str) -> io::Result<PinnedDir> {
        let child = PinnedDir::open(&child_path(&self.path, name)?)?;
        if let (Some((parent, _)), Some((volume, _))) = (self.id, child.id)
            && parent != volume
        {
            return Err(unsafe_path_error("is on another volume than the folder it's in"));
        }
        Ok(child)
    }

    pub(crate) fn id(&self) -> Option<(u64, u128)> {
        self.id
    }

    /// No-op on Windows: read-only attributes are ignored or cleared per entry.
    pub(crate) fn make_writable(&self) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn remove_child_file(&self, name: &str, check: Option<&FileCheck>) -> Result<(), RemoveFail> {
        remove_file_nofollow(&child_path(&self.path, name).map_err(RemoveFail::before)?, check)
    }

    pub(crate) fn remove_child_dir(&self, name: &str, expected_id: Option<(u64, u128)>) -> Result<(), RemoveFail> {
        remove_dir_nofollow(&child_path(&self.path, name).map_err(RemoveFail::before)?, expected_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_forms() {
        let cases = [
            (r"C:\Users\a\file.txt", r"\\?\C:\Users\a\file.txt"),
            (r"C:\Users\a\.\b", r"\\?\C:\Users\a\b"),
            (r"C:/Users/a/b", r"\\?\C:\Users\a\b"),
            (r"C:\", r"\\?\C:\"),
            (r"\\server\share\dir\f", r"\\?\UNC\server\share\dir\f"),
            (r"\\server\share", r"\\?\UNC\server\share\"),
            (r"\\?\C:\x\y.", r"\\?\C:\x\y."),
            (r"\\?\UNC\s\sh\x", r"\\?\UNC\s\sh\x"),
            (r"C:\x\name. ", r"\\?\C:\x\name. "),
            // Device paths keep trailing dots and spaces too. A bare device stays as it is.
            (r"\\.\C:\x\y.", r"\\?\C:\x\y."),
            (r"\\.\C:\x\sub\..\y. ", r"\\?\C:\x\y. "),
            (r"\\.\UNC\srv\sh\d.", r"\\?\UNC\srv\sh\d."),
            (r"\\.\C:\..", r"\\?\C:\"),
            (r"\\.\C:\", r"\\.\C:\"),
            (r"\\.\C:", r"\\.\C:"),
            (r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive0"),
        ];
        for (input, want) in cases {
            assert_eq!(verbatim(Path::new(input)).unwrap(), PathBuf::from(want), "{input}");
        }
        // `..` is resolved, relative paths become absolute.
        assert_eq!(verbatim(Path::new(r"C:\a\b\..\c")).unwrap(), PathBuf::from(r"\\?\C:\a\c"));
        let rel = verbatim(Path::new("relative")).unwrap();
        assert!(rel.to_string_lossy().starts_with(r"\\?\"), "{rel:?}");
    }

    #[test]
    fn verbatim_resolves_dotdot_without_renaming_components() {
        // Trailing dots and spaces survive `..` resolution.
        assert_eq!(verbatim(Path::new(r"C:\a\b.\..\c. ")).unwrap(), PathBuf::from(r"\\?\C:\a\c. "));
        assert_eq!(verbatim(Path::new(r"C:\a. \b\..\c")).unwrap(), PathBuf::from(r"\\?\C:\a. \c"));
        // `..` can't climb above the root, as in Win32.
        assert_eq!(verbatim(Path::new(r"C:\..\..\x")).unwrap(), PathBuf::from(r"\\?\C:\x"));
        assert_eq!(verbatim(Path::new(r"\\srv\sh\..\x")).unwrap(), PathBuf::from(r"\\?\UNC\srv\sh\x"));
        assert_eq!(verbatim(Path::new(r"C:\a\..")).unwrap(), PathBuf::from(r"\\?\C:\"));
        // A relative path keeps its trailing dot or space too.
        let cwd = verbatim(&std::env::current_dir().unwrap()).unwrap();
        assert_eq!(verbatim(Path::new("name. ")).unwrap(), cwd.join("name. "));
        assert_eq!(verbatim(Path::new(r"sub\..\name.")).unwrap(), cwd.join("name."));
    }

    #[test]
    fn stream_names_parse() {
        let enc = |s: &str| {
            let mut v: Vec<u16> = s.encode_utf16().collect();
            v.push(0);
            v
        };
        assert_eq!(stream_name(&enc("::$DATA")), None);
        assert_eq!(stream_name(&enc(":Zone.Identifier:$DATA")), Some("Zone.Identifier".to_string()));
        assert_eq!(stream_name(&enc(":secret:$DATA")), Some("secret".to_string()));
    }

    #[test]
    fn only_refused_delete_requests_count_as_nothing_deleted() {
        // Access denied (also STATUS_CANNOT_DELETE), write protected, sharing and lock
        // violations, directory not empty, and requests the file system doesn't support.
        for code in [5, 19, 32, 33, 145, 1, 50, 87] {
            let fail = delete_request_failed(io::Error::from_raw_os_error(code));
            assert!(!fail.delete_issued, "os error {code}");
        }
        // Network failures may come after the server acted on the request: fail closed.
        // ERROR_BAD_NETPATH, ERROR_UNEXP_NET_ERR, ERROR_NETNAME_DELETED, ERROR_SEM_TIMEOUT,
        // ERROR_INVALID_HANDLE, ERROR_CONNECTION_ABORTED.
        for code in [53, 59, 64, 121, 6, 1236] {
            let fail = delete_request_failed(io::Error::from_raw_os_error(code));
            assert!(fail.delete_issued, "os error {code}");
        }
        assert!(delete_request_failed(io::Error::other("unknown")).delete_issued);
    }

    #[test]
    fn extended_attribute_names_parse_and_windows_own_ones_are_ignored() {
        // 2 records: "USER.TAG" (value "x") at offset 0, then "$KERNEL.PURGE.ESBCACHE".
        let mut buf = Vec::new();
        let first_name = b"USER.TAG";
        let first_len = 8 + first_name.len() + 1 + 1;
        let first_next = first_len.div_ceil(4) * 4;
        buf.extend_from_slice(&(first_next as u32).to_ne_bytes());
        buf.extend_from_slice(&[0, first_name.len() as u8]);
        buf.extend_from_slice(&1u16.to_ne_bytes());
        buf.extend_from_slice(first_name);
        buf.extend_from_slice(b"\0x");
        buf.resize(first_next, 0);
        let second = b"$KERNEL.PURGE.ESBCACHE";
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[0, second.len() as u8]);
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(second);
        buf.push(0);
        let names = parse_ea_names(&buf);
        assert_eq!(names, ["USER.TAG", "$KERNEL.PURGE.ESBCACHE"]);
        assert!(!ignored_ea("USER.TAG"));
        for name in ["$KERNEL.PURGE.ESBCACHE", "$kernel.smartlocker.originclaim", "$CI.CATALOGHINT", "$LXUID", "$lxmod"]
        {
            assert!(ignored_ea(name), "{name}");
        }
        for name in ["$LXUIDX", "KERNEL.X", "$KERNEL", "LXUID"] {
            assert!(!ignored_ea(name), "{name}");
        }
        // A record that runs past the end stops the list instead of reading beyond it.
        assert_eq!(parse_ea_names(&buf[..first_next + 10]), ["USER.TAG"]);
        assert!(parse_ea_names(&[]).is_empty());
    }

    /// A file this account may not delete (a deny entry for Delete on it, and one for
    /// Delete subfolders and files on its folder, so neither grants it) is found by opening
    /// it as cleanup would. A read-only file isn't: the attribute only stops the delete
    /// itself, which cleanup gets past.
    #[test]
    fn delete_permission_comes_from_the_cleanup_open() {
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, ImpersonateSelf, RevertToSelf, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        // Use the well-known Everyone SID on the disposable fixture. The runner's
        // environment variables don't identify the access token doing the open.
        const EVERYONE: &str = "*S-1-1-0";
        /// Takes back the deny entries, also when the test fails, so the folder can go.
        struct Undeny([PathBuf; 2]);
        impl Drop for Undeny {
            fn drop(&mut self) {
                for path in &self.0 {
                    let _ = std::process::Command::new("icacls.exe").arg(path).args(["/remove:d", EVERYONE]).output();
                }
            }
        }
        let t = tempfile::tempdir().unwrap();
        let folder = t.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        let (denied, readonly) = (folder.join("denied.txt"), folder.join("readonly.txt"));
        std::fs::write(&denied, b"x").unwrap();
        std::fs::write(&readonly, b"x").unwrap();
        let mut perms = std::fs::metadata(&readonly).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&readonly, perms).unwrap();
        assert_eq!(lstat_for_scan(&readonly, true).unwrap().1.denied, None);
        assert_eq!(lstat_for_scan(&denied, true).unwrap().1.denied, None);

        let _undeny = Undeny([denied.clone(), folder.clone()]);
        let deny = |path: &Path, right: &str| {
            std::process::Command::new("icacls.exe")
                .arg(path)
                .args(["/deny", &format!("{EVERYONE}:({right})")])
                .output()
        };
        let (on_file, on_folder) = (deny(&denied, "DE"), deny(&folder, "DC"));
        if ![&on_file, &on_folder].iter().all(|out| matches!(out, Ok(o) if o.status.success())) {
            println!("SKIPPED: can't add deny entries here ({on_file:?} {on_folder:?})");
            return;
        }

        // The cleanup open uses backup semantics so it can open directories too. An elevated
        // test runner can have restore privileges that override the fixture's ACL. Disable
        // privileges in this thread's token for these checks, leaving the process token alone.
        struct RevertThreadToken;
        impl Drop for RevertThreadToken {
            fn drop(&mut self) {
                // SAFETY: this guard is dropped on the thread that installed the token.
                assert_ne!(unsafe { RevertToSelf() }, 0, "reverting the test token: {}", io::Error::last_os_error());
            }
        }
        // SAFETY: impersonate the process itself on the calling thread only.
        assert_ne!(
            unsafe { ImpersonateSelf(SecurityImpersonation) },
            0,
            "creating the test token: {}",
            io::Error::last_os_error()
        );
        let _revert = RevertThreadToken;
        let mut token = std::ptr::null_mut();
        // SAFETY: token is a valid output slot for the owned handle returned on success.
        assert_ne!(
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, 1, &mut token) },
            0,
            "opening the test token: {}",
            io::Error::last_os_error()
        );
        // SAFETY: OpenThreadToken succeeded, so token is a valid, owned handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        // SAFETY: the handle is live. Disabling all privileges takes no new state, and the
        // optional previous-state buffer and size are omitted.
        let disabled = unsafe {
            AdjustTokenPrivileges(raw(&token), 1, std::ptr::null(), 0, std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_ne!(disabled, 0, "disabling privileges in the test token: {}", io::Error::last_os_error());
        let error = open_handle(&denied, DELETE_OPEN_ACCESS, SHARE_ALL, NOFOLLOW_FLAGS)
            .expect_err("the fixture must refuse delete access");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let (info, facts) = lstat_for_scan(&denied, true).unwrap();
        assert_eq!(info.entry_type, EntryType::File, "the entry is still read");
        assert_eq!(facts.denied, Some(DeleteBlocker::DeleteDenied));
        // The other file still grants Delete itself (inherited Full control), and either grant
        // is enough, so the deny on the folder doesn't stop it.
        assert_eq!(lstat_for_scan(&readonly, true).unwrap().1.denied, None);
        assert_eq!(lstat_for_scan(&denied, false).unwrap().1.denied, None, "nested files skip the deletion open");
    }

    #[test]
    fn cloud_tags() {
        assert!(is_cloud_tag(0x9000_001A));
        assert!(is_cloud_tag(0x9000_F01A));
        assert!(is_cloud_tag(IO_REPARSE_TAG_ONEDRIVE));
        assert!(!is_cloud_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(!is_cloud_tag(0xA000_0003));
    }

    #[test]
    fn filetime_epoch() {
        let ft = FILETIME { dwLowDateTime: 0xD53E_8000, dwHighDateTime: 0x019D_B1DE };
        assert_eq!(filetime_to_system(ft), Some(UNIX_EPOCH));
        assert_eq!(filetime_to_system(FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }), None);
    }

    /// The cluster size is asked of the volume's own root, which `GetVolumePathNameW` gives
    /// (the folder a volume is mounted in, else the drive root), in the usual form first.
    #[test]
    fn the_cluster_size_comes_from_the_volume_root() {
        let t = tempfile::tempdir().unwrap();
        let text = |root: &[u16]| String::from_utf16_lossy(&root[..root.len() - 1]);
        let roots = cluster_size_roots(t.path()).unwrap();
        assert!(roots.iter().all(|root| root.last() == Some(&0)));
        let first = text(&roots[0]);
        assert!(first.ends_with('\\') && !first.starts_with(r"\\?\"), "{first}");
        let drive = t.path().to_string_lossy()[..3].to_ascii_uppercase();
        assert!(first.to_ascii_uppercase().starts_with(&drive), "{first} on {drive}");
        let unit = allocation_unit(t.path()).unwrap().unwrap();
        assert!(unit >= 512 && unit.is_power_of_two(), "{unit}");
    }
}
