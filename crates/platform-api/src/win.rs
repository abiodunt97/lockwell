//! Small Windows helpers shared by the modules of this crate.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::Metadata;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use lockwell_core::{ErrorCode, LwError, LwResult};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetLongPathNameW};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
use windows_sys::core::{GUID, PWSTR};

/// NUL-terminated UTF-16 copy of `s`. Fails with `PATH_UNSAFE` if `s` holds a NUL unit,
/// because the API would silently cut the string there.
pub(crate) fn to_wide(s: &OsStr) -> LwResult<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "path contains a NUL character"));
    }
    wide.push(0);
    Ok(wide)
}

/// NUL-terminated UTF-16 copy of a string constant built by this crate.
pub(crate) fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy a NUL-terminated UTF-16 string. Returns an empty string for a null pointer.
///
/// # Safety
/// `p` must be null or point to a readable NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide_ptr(p: *const u16) -> OsString {
    if p.is_null() {
        return OsString::new();
    }
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL-terminated string, so every unit up to and
    // including the terminator is readable, and `len` units before it form one slice.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        OsString::from_wide(std::slice::from_raw_parts(p, len))
    }
}

/// Path of a known folder, without checking that it exists (`KF_FLAG_DONT_VERIFY`, so
/// redirected folders on a network don't cause a blocking network call).
pub(crate) fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut raw: PWSTR = ptr::null_mut();
    // SAFETY: `id` points to a valid GUID, a null token means the current user, and `raw`
    // receives a CoTaskMemAlloc buffer that is freed below on every path.
    let hr = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as u32, ptr::null_mut(), &mut raw) };
    let result = if hr >= 0 && !raw.is_null() {
        // SAFETY: on success `raw` is a NUL-terminated path string owned by this function.
        let path = PathBuf::from(unsafe { from_wide_ptr(raw) });
        if path.is_absolute() { Some(path) } else { None }
    } else {
        None
    };
    if !raw.is_null() {
        // SAFETY: `raw` was allocated by SHGetKnownFolderPath and is freed exactly once.
        unsafe { CoTaskMemFree(raw as *const c_void) };
    }
    result
}

/// Replace 8.3 short names (`PROGRA~1`) in an absolute path with long names, so that
/// comparisons can't be dodged with an alias. Only runs when a `~` appears, so ordinary
/// paths cause no I/O. The longest existing ancestor is expanded and the rest is kept.
/// `None` when nothing could be expanded.
pub(crate) fn expand_short_names(abs: &Path) -> Option<PathBuf> {
    if !abs.as_os_str().to_string_lossy().contains('~') {
        return None;
    }
    let mut existing = abs.to_path_buf();
    let mut rest: Vec<OsString> = Vec::new();
    loop {
        if let Some(mut long) = long_path_name(&existing) {
            for name in rest.iter().rev() {
                long.push(name);
            }
            return Some(long);
        }
        rest.push(existing.file_name()?.to_os_string());
        if !existing.pop() {
            return None;
        }
    }
}

/// `GetLongPathNameW` for an existing path: every short name in it replaced by the long
/// name. `None` when it fails (a part doesn't exist, or a folder can't be listed).
pub(crate) fn long_path_name(path: &Path) -> Option<PathBuf> {
    let wide = to_wide(path.as_os_str()).ok()?;
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `wide` is NUL-terminated and `buf` is writable for its full length.
        let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            buf.truncate(n);
            return Some(PathBuf::from(OsString::from_wide(&buf)));
        }
        if n > 65536 {
            return None;
        }
        buf.resize(n, 0);
    }
}

/// True when metadata read with `symlink_metadata` describes a symbolic link, junction or
/// any other reparse point.
pub(crate) fn is_link_or_reparse(md: &Metadata) -> bool {
    md.file_type().is_symlink() || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Volume serial number and file ID of the file or folder `path` leads to, links and
/// junctions followed, so 2 spellings of 1 folder give the same value. The 128-bit ID where
/// the file system has one (ReFS), else the 64-bit file index. `None` when it can't be
/// opened or read.
pub(crate) fn file_id(path: &Path) -> Option<(u64, u128)> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx, OPEN_EXISTING,
    };

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    let wide = to_wide(path.as_os_str()).ok()?;
    // SAFETY: `wide` is NUL-terminated. No security attributes or template. Backup
    // semantics let a folder be opened. The handle is owned by the guard.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    let handle = Handle(raw);
    // SAFETY: FILE_ID_INFO is a C struct for which all-zero bytes are valid.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `handle.0` is open, `info` is a writable FILE_ID_INFO of the size passed, as
    // FileIdInfo requires.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileIdInfo,
            (&raw mut info).cast::<c_void>(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Some((info.VolumeSerialNumber, u128::from_le_bytes(info.FileId.Identifier)));
    }
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a C struct for which all-zero bytes are valid.
    let mut by_handle: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle.0` is open and `by_handle` is writable.
    if unsafe { GetFileInformationByHandle(handle.0, &mut by_handle) } == 0 {
        return None;
    }
    let index = (u128::from(by_handle.nFileIndexHigh) << 32) | u128::from(by_handle.nFileIndexLow);
    Some((u64::from(by_handle.dwVolumeSerialNumber), index))
}

/// Volume serial number and file index of the folder `path` leads to, links followed, always
/// the 32-bit and 64-bit numbers of `GetFileInformationByHandle`. Unlike [`file_id`]'s, they're
/// the same for a folder opened on its own disk and through a share of this computer. `None`
/// when it can't be opened or read, or the file system has no index for it.
pub(crate) fn folder_index(path: &Path) -> Option<(u32, u64)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };

    let wide = to_wide(path.as_os_str()).ok()?;
    // SAFETY: `wide` is NUL-terminated. No security attributes or template. Backup
    // semantics let a folder be opened. The handle is closed below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a C struct for which all-zero bytes are valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open and `info` is writable.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    // SAFETY: `handle` came from CreateFileW and is closed exactly once.
    unsafe { CloseHandle(handle) };
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    (ok != 0 && index != 0).then_some((info.dwVolumeSerialNumber, index))
}

/// Give the directory at `path` a protected DACL that allows only the current user and
/// SYSTEM, inherited by everything created inside it. The Windows counterpart of mode
/// `0700`: the parent's ACL no longer applies, whatever it grants.
///
/// The directory is opened without following a reparse point, and the handle must be a
/// plain directory (`PATH_UNSAFE` otherwise), so a swapped junction can't redirect the
/// change. Through the same handle its owner must be the current user, SYSTEM or the
/// Administrators group (`PATH_UNSAFE` otherwise): the owner of a folder can always change
/// its ACL again, so a folder another user made first would never be private. A volume
/// without ACLs (FAT, exFAT) gives `PERMISSION_DENIED`.
pub(crate) fn restrict_dir_to_user(path: &Path) -> LwResult<()> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SUCCESS, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };

    struct LocalBuf(PSECURITY_DESCRIPTOR);
    impl Drop for LocalBuf {
        fn drop(&mut self) {
            // SAFETY: the buffer came from ConvertStringSecurityDescriptorToSecurityDescriptorW
            // and is freed exactly once.
            unsafe { LocalFree(self.0) };
        }
    }
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    let sid = crate::identity::user_identity()?;
    let sddl = wide_str(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"));
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated. `sd` receives a LocalAlloc buffer owned by the guard.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut())
    };
    if ok == 0 || sd.is_null() {
        return Err(LwError::internal("couldn't build the private folder ACL"));
    }
    let sd = LocalBuf(sd);
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd.0` is a valid self-relative descriptor. `dacl` points into it and is only
    // used while the guard lives.
    let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 || present == 0 || dacl.is_null() {
        return Err(LwError::internal("the private folder ACL has no DACL"));
    }

    let wide = to_wide(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated. No security attributes or template. The handle is
    // owned by the guard.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let e = std::io::Error::last_os_error();
        return Err(LwError::from_io(ErrorCode::PermissionDenied, "open private directory", &e));
    }
    let handle = Handle(raw);
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is valid. It's filled in below.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle.0` is open and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        let e = std::io::Error::last_os_error();
        return Err(LwError::from_io(ErrorCode::PermissionDenied, "read private directory", &e));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(LwError::new(ErrorCode::PathUnsafe, "private directory is a link or not a directory"));
    }

    let mut owner: PSID = ptr::null_mut();
    let mut owner_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle.0` is open with READ_CONTROL. `owner` points into `owner_sd`, a
    // LocalAlloc buffer owned by the guard below. The other outputs aren't asked for.
    let rc = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut owner_sd,
        )
    };
    if rc != ERROR_SUCCESS || owner_sd.is_null() || owner.is_null() {
        let e = std::io::Error::from_raw_os_error(rc as i32);
        return Err(LwError::from_io(ErrorCode::PermissionDenied, "read the private directory's owner", &e));
    }
    let owner_sd = LocalBuf(owner_sd);
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `owner` is a valid SID inside `owner_sd`, which is still alive. `text`
    // receives a LocalAlloc string freed right after it's copied.
    if unsafe { ConvertSidToStringSidW(owner, &mut text) } == 0 || text.is_null() {
        return Err(LwError::internal("couldn't convert the private directory's owner to text"));
    }
    // SAFETY: on success `text` is a NUL-terminated string owned by this function.
    let owner_text = unsafe { from_wide_ptr(text) }.to_string_lossy().into_owned();
    // SAFETY: `text` was allocated by ConvertSidToStringSidW and is freed exactly once.
    unsafe { LocalFree(text as *mut c_void) };
    drop(owner_sd);
    if !crate::appdirs::owner_may_hold_private_dir(&owner_text, &sid) {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            format!("private directory {} belongs to another account ({owner_text})", path.display()),
        ));
    }
    // SAFETY: `handle.0` is open with WRITE_DAC and `dacl` is valid while `sd` lives. Owner,
    // group and SACL aren't changed.
    let rc = unsafe {
        SetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        let e = std::io::Error::from_raw_os_error(rc as i32);
        return Err(LwError::from_io(ErrorCode::PermissionDenied, "make the directory private to this user", &e));
    }
    Ok(())
}
