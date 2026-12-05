//! Small Unix helpers shared by the modules of this crate.

use std::ffi::{CStr, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Effective user ID of this process.
pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments, can't fail and has no side effects.
    unsafe { libc::geteuid() }
}

/// The current user's home directory: `$HOME` when it is set and absolute, else the
/// password database entry for the effective user.
pub(crate) fn home_dir(lookup: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    lookup("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).filter(|h| h.is_absolute()).or_else(passwd_home)
}

fn passwd_home() -> Option<PathBuf> {
    let uid = euid();
    let mut buf: Vec<libc::c_char> = vec![0; 4096];
    loop {
        // SAFETY: `passwd` is a C struct of integers and pointers, so all zero bytes is a
        // valid value. getpwuid_r fills it in.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer refers to live, writable memory of the stated size. The
        // strings in `pwd` point into `buf`, which outlives their use below.
        let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc == libc::ERANGE && buf.len() < (1 << 20) {
            let bigger = buf.len() * 2;
            buf.resize(bigger, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        // SAFETY: on success `pw_dir` is a NUL-terminated string inside `buf`.
        let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
        let path = PathBuf::from(OsStr::from_bytes(dir.to_bytes()));
        return if path.is_absolute() { Some(path) } else { None };
    }
}
