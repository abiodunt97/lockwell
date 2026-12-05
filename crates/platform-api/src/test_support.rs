//! Test helpers (Windows only).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// The DACL of `path`: whether it's protected from inheritance, and the SID (as text) of
/// every ACE in it, in order.
pub(crate) fn dacl_summary(path: &Path) -> (bool, Vec<String>) {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated. `dacl` points into `sd`, a LocalAlloc buffer freed
    // at the end of this function.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(rc, ERROR_SUCCESS, "GetNamedSecurityInfoW failed");
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd` is the valid descriptor returned above.
    assert_ne!(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) }, 0);
    let mut sids = Vec::new();
    assert!(!dacl.is_null(), "no DACL means everyone has access");
    // SAFETY: `dacl` is a valid ACL inside `sd`.
    let count = unsafe { (*dacl).AceCount };
    for i in 0..u32::from(count) {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `i` is below the ACE count of this valid ACL.
        assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
        // SAFETY: allowed and denied ACEs share this layout: header, mask, then the SID.
        let sid = unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as *mut c_void };
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` points to the SID inside the ACE. `text` is freed with LocalFree.
        assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
        // SAFETY: `text` is a NUL-terminated string from ConvertSidToStringSidW.
        sids.push(unsafe { crate::win::from_wide_ptr(text) }.to_string_lossy().into_owned());
        // SAFETY: `text` was allocated by ConvertSidToStringSidW and is freed once.
        unsafe { LocalFree(text as *mut c_void) };
    }
    // SAFETY: `sd` was allocated by GetNamedSecurityInfoW and is freed once.
    unsafe { LocalFree(sd) };
    (control & SE_DACL_PROTECTED != 0, sids)
}

const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// Create an NTFS junction at `link` (which must not exist) pointing to the existing
/// directory `target`. Needs no admin rights, unlike symbolic links.
pub(crate) fn create_junction(link: &Path, target: &Path) {
    std::fs::create_dir(link).unwrap();
    let target = std::fs::canonicalize(target).unwrap();
    let t = target.to_str().unwrap();
    let t = t.strip_prefix(r"\\?\").unwrap_or(t);
    let substitute: Vec<u16> = format!(r"\??\{t}").encode_utf16().collect();
    let print: Vec<u16> = t.encode_utf16().collect();
    let sub_bytes = substitute.len() * 2;
    let print_bytes = print.len() * 2;
    // 4 u16 header fields, then substitute name, NUL, print name, NUL.
    let data_len = 8 + sub_bytes + 2 + print_bytes + 2;

    let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&(data_len as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(sub_bytes as u16).to_le_bytes());
    buf.extend_from_slice(&((sub_bytes + 2) as u16).to_le_bytes());
    buf.extend_from_slice(&(print_bytes as u16).to_le_bytes());
    for unit in substitute.iter().chain(&[0u16]).chain(print.iter()).chain(&[0u16]) {
        buf.extend_from_slice(&unit.to_le_bytes());
    }

    let wide: Vec<u16> = link.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated. The handle is closed below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "open junction directory: {}", std::io::Error::last_os_error());
    let mut returned = 0u32;
    // SAFETY: `buf` holds a complete mount point reparse buffer of the stated length. No
    // output buffer and no overlapped structure are used.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: `handle` is the valid handle opened above, closed exactly once.
    unsafe { CloseHandle(handle) };
    assert!(ok != 0, "FSCTL_SET_REPARSE_POINT failed: {err}");
}
