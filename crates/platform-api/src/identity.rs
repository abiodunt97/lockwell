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

/// True when this program runs with administrator rights: on Unix as root, on Windows with an
/// elevated token, with the Administrators group turned on, or as SYSTEM. Lockwell refuses to
/// run like that (plan section 4.4, "no elevated controller"): the drives would land in the
/// administrator's session, a controller started that way would start the worker and take
/// passwords for normal programs of the same user, and a flaw in the worker, which reads
/// data from shares, would hand over the whole computer.
///
/// On Windows that includes an account with User Account Control turned off and the
/// built-in Administrator account: every program there runs with full rights, so Lockwell
/// can't run at all and asks for a standard account ([`ADMINISTRATOR_REFUSAL`]).
///
/// Debug builds honour [`ALLOW_ADMINISTRATOR_FOR_TESTS_ENV`], for test machines where every
/// program runs as administrator. Release builds ignore it.
pub fn started_as_administrator() -> bool {
    if cfg!(debug_assertions) && std::env::var_os(ALLOW_ADMINISTRATOR_FOR_TESTS_ENV).is_some_and(|v| v == "1") {
        return false;
    }
    platform_started_as_administrator()
}

/// Debug builds only: `1` lets Lockwell run with administrator rights, so the tests can run
/// on machines where every program has them, such as GitHub's Windows runners (User Account
/// Control is off there). Release builds ignore it.
pub const ALLOW_ADMINISTRATOR_FOR_TESTS_ENV: &str = "LOCKWELL_TEST_ALLOW_ADMINISTRATOR";

#[cfg(unix)]
fn platform_started_as_administrator() -> bool {
    crate::unix::euid() == 0
}

/// What Windows says about this process's token. `None` where a question couldn't be asked.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TokenRights {
    /// `TOKEN_ELEVATION_TYPE`: 1 default (no split token), 2 full, 3 limited.
    elevation_type: Option<i32>,
    /// `TokenIsElevated` from `TOKEN_ELEVATION`.
    elevated: Option<bool>,
    /// The Administrators group is in the token and turned on (not deny-only).
    administrators_enabled: Option<bool>,
    /// The token's user is SYSTEM (`S-1-5-18`).
    system: Option<bool>,
}

/// True when any answer says the token has administrator rights. `TokenElevationTypeFull`
/// is an elevated process of a split token. `TokenIsElevated` also covers the built-in
/// Administrator and accounts with User Account Control off, whose type is the default.
/// The Administrators group check covers those too, should `TokenIsElevated` not. SYSTEM
/// has every right, and its drives would land where the user can't see them. A question
/// that couldn't be asked counts as no, as before: the others still decide.
#[cfg(any(windows, test))]
fn refuses_token(rights: TokenRights) -> bool {
    /// `TokenElevationTypeFull`.
    const ELEVATION_TYPE_FULL: i32 = 2;
    rights.elevation_type == Some(ELEVATION_TYPE_FULL)
        || rights.elevated == Some(true)
        || rights.administrators_enabled == Some(true)
        || rights.system == Some(true)
}

#[cfg(windows)]
fn platform_started_as_administrator() -> bool {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION,
        TOKEN_QUERY, TokenElevation, TokenElevationType, WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut rights = TokenRights { system: user_identity().ok().map(|sid| sid == SYSTEM_SID), ..Default::default() };

    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing. `raw`
    // receives a new token handle, closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } != 0 && !raw.is_null() {
        let mut kind: i32 = 0;
        let mut written: u32 = 0;
        // SAFETY: `raw` is a valid token handle and `kind` is a writable i32, the size of
        // TOKEN_ELEVATION_TYPE.
        let ok = unsafe {
            GetTokenInformation(
                raw,
                TokenElevationType,
                (&mut kind as *mut i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
                &mut written,
            )
        };
        rights.elevation_type = (ok != 0).then_some(kind);
        let mut elevation = TOKEN_ELEVATION::default();
        // SAFETY: `raw` is a valid token handle and `elevation` a writable TOKEN_ELEVATION of
        // the size passed.
        let ok = unsafe {
            GetTokenInformation(
                raw,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut written,
            )
        };
        rights.elevated = (ok != 0).then_some(elevation.TokenIsElevated != 0);
        // SAFETY: the handle came from OpenProcessToken and is closed exactly once.
        unsafe { CloseHandle(raw) };
    }

    // u64 elements keep the buffer aligned for a SID.
    let mut sid = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` is writable for `size` bytes. No domain SID is needed for a builtin group.
    let made = unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, ptr::null_mut(), sid.as_mut_ptr().cast::<c_void>(), &mut size)
    };
    if made != 0 {
        let mut member = 0;
        // SAFETY: a null token checks the calling thread's token (or a copy of the process
        // token), `sid` holds the SID made above and `member` is writable.
        let ok = unsafe { CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr().cast::<c_void>(), &mut member) };
        rights.administrators_enabled = (ok != 0).then_some(member != 0);
    }
    refuses_token(rights)
}

/// The SID of the SYSTEM account.
#[cfg(any(windows, test))]
const SYSTEM_SID: &str = "S-1-5-18";

/// What to tell a user who started Lockwell as administrator.
#[cfg(windows)]
pub const ADMINISTRATOR_REFUSAL: &str = "Lockwell doesn't run as administrator. Close this window and start \
Lockwell from a normal window or from Explorer. If every program runs as administrator here (User Account Control \
is off, or this is the built-in Administrator account), use Lockwell from a standard account.";

/// What to tell a user who started Lockwell as root.
#[cfg(unix)]
pub const ADMINISTRATOR_REFUSAL: &str = "Lockwell doesn't run as root or with sudo. Close this window and start \
Lockwell as yourself.";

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
    fn tests_dont_run_as_administrator() {
        // The test runs as a normal user, like Lockwell itself. Where every program runs as
        // administrator (GitHub's Windows runners), the job sets the test variable.
        assert!(
            !started_as_administrator(),
            "run the tests as a normal user, or set {ALLOW_ADMINISTRATOR_FOR_TESTS_ENV}=1 where every program is elevated"
        );
        assert!(!ADMINISTRATOR_REFUSAL.contains(';'));
    }

    /// Windows: any sign of administrator rights refuses, not only an elevated split token.
    /// User Account Control off and the built-in Administrator give the default type with
    /// an elevated token, and SYSTEM has every right.
    #[test]
    fn every_kind_of_administrator_token_is_refused() {
        let normal = TokenRights {
            elevation_type: Some(3),
            elevated: Some(false),
            administrators_enabled: Some(false),
            system: Some(false),
        };
        assert!(!refuses_token(normal), "an administrator's filtered token");
        assert!(!refuses_token(TokenRights { elevation_type: Some(1), ..normal }), "a standard account");
        assert!(!refuses_token(TokenRights::default()), "nothing could be asked");
        for (what, rights) in [
            (
                "elevated through User Account Control",
                TokenRights { elevation_type: Some(2), elevated: Some(true), ..normal },
            ),
            ("User Account Control off", TokenRights { elevation_type: Some(1), elevated: Some(true), ..normal }),
            (
                "Administrators turned on",
                TokenRights { elevation_type: Some(1), administrators_enabled: Some(true), ..normal },
            ),
            ("SYSTEM", TokenRights { system: Some(true), ..normal }),
            ("only the type known", TokenRights { elevation_type: Some(2), ..TokenRights::default() }),
            ("only elevation known", TokenRights { elevated: Some(true), ..TokenRights::default() }),
        ] {
            assert!(refuses_token(rights), "{what}");
        }
        assert!(is_sid_string(SYSTEM_SID));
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
