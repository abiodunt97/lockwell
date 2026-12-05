//! Identity of the current user, for naming per-user IPC endpoints and checking peers
//! (plan section 4.4).
//!
//! * Windows: the user SID of the current process token, for example `S-1-5-21-...-1001`.
//! * Unix: the effective user ID in decimal, for example `1000`.
//!
//! The result only contains characters that are safe in a pipe or socket name: ASCII
//! digits, `S` and `-` on Windows, ASCII digits on Unix.

use lockwell_core::LwResult;

/// The current user's identity string. Stable for the lifetime of the logon.
pub fn user_identity() -> LwResult<String> {
    platform_identity()
}

#[cfg(unix)]
fn platform_identity() -> LwResult<String> {
    Ok(crate::unix::euid().to_string())
}

#[cfg(windows)]
fn platform_identity() -> LwResult<String> {
    use std::ffi::c_void;
    use std::ptr;

    use lockwell_core::LwError;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenProcessToken and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing. `raw`
    // receives a new token handle owned by the `Token` guard.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(LwError::internal(format!("couldn't open the process token: {}", std::io::Error::last_os_error())));
    }
    let token = Token(raw);

    let mut needed: u32 = 0;
    // SAFETY: a size query with a null buffer of length 0. Only `needed` is written.
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
    // SAFETY: reads the calling thread's last error code.
    if ok != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(LwError::internal("couldn't size the token user information"));
    }
    // u64 elements keep the buffer aligned for TOKEN_USER and the SID that follows it.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` is writable and at least `needed` bytes long.
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr() as *mut c_void, needed, &mut needed) };
    if ok == 0 {
        return Err(LwError::internal(format!("couldn't read the token user: {}", std::io::Error::last_os_error())));
    }
    // SAFETY: on success the buffer starts with an initialised, suitably aligned TOKEN_USER
    // whose SID pointer points into the same buffer, which stays alive below.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };

    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID from the token. `text` receives a LocalAlloc string that
    // is freed below on every path.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return Err(LwError::internal("couldn't convert the user SID to text"));
    }
    // SAFETY: on success `text` is a NUL-terminated string owned by this function.
    let os = unsafe { crate::win::from_wide_ptr(text) };
    // SAFETY: `text` was allocated by ConvertSidToStringSidW and is freed exactly once.
    unsafe { LocalFree(text as *mut c_void) };
    drop(token);

    let sid = os.into_string().map_err(|_| LwError::internal("user SID isn't valid text"))?;
    if !is_sid_string(&sid) {
        return Err(LwError::internal("user SID has an unexpected format"));
    }
    Ok(sid)
}

/// `S-1-` followed by decimal numbers separated by single hyphens.
#[cfg(any(windows, test))]
fn is_sid_string(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty() && rest.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_stable_and_safe_for_endpoint_names() {
        let a = user_identity().unwrap();
        let b = user_identity().unwrap();
        assert_eq!(a, b);
        assert!(!a.is_empty());
        assert!(a.bytes().all(|c| c.is_ascii_digit() || c == b'S' || c == b'-'), "{a}");
        #[cfg(windows)]
        assert!(is_sid_string(&a), "{a}");
        #[cfg(unix)]
        assert!(a.parse::<u32>().is_ok());
    }

    #[test]
    fn sid_grammar() {
        assert!(is_sid_string("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(is_sid_string("S-1-5-18"));
        assert!(!is_sid_string("S-1-"));
        assert!(!is_sid_string("S-1-5--1"));
        assert!(!is_sid_string("S-1-5-x"));
        assert!(!is_sid_string("..\\pipe"));
    }
}
