//! Keep passwords out of crash dumps (threat model T7).
//!
//! The CLI and the controller hold passwords in memory. A crash that writes the process's
//! memory to disk would put them there, unencrypted, where Lockwell can't wipe them.

/// Turn off crash dumps of this process, as far as the platform lets a program do that for
/// itself. Call it first thing in `main`, before any password is read. A step that fails is
/// skipped and the rest still happens: Lockwell works without it. What failed is returned,
/// because logging doesn't run yet that early: log it with [`Hardening::log`] once it does.
///
/// * macOS and Linux: no core file (`RLIMIT_CORE` 0, also for the processes it starts, the
///   workers included).
/// * Linux: not dumpable either (`PR_SET_DUMPABLE` 0), because a `core_pattern` that pipes to
///   a crash collector such as systemd-coredump ignores the core size limit. It also keeps
///   other processes of the same user from attaching to it. It doesn't carry over to the
///   processes it starts.
/// * Windows: no Windows Error Reporting for a fault (`SEM_NOGPFAULTERRORBOX`), which would
///   collect a dump. An administrator's `LocalDumps` setting, or a fail-fast exit, can still
///   make Windows write one (docs/threat-model.md, T7).
pub fn keep_secrets_out_of_dumps() -> Hardening {
    let mut done = Hardening::default();
    platform::keep_secrets_out_of_dumps(&mut done);
    done
}

/// What [`keep_secrets_out_of_dumps`] couldn't do. Empty when everything worked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hardening {
    /// Each step that failed, with the OS error number.
    failed: Vec<(&'static str, Option<i32>)>,
}

impl Hardening {
    /// True when every step worked.
    pub fn complete(&self) -> bool {
        self.failed.is_empty()
    }

    /// Write a warning for each step that failed to the log. Call it once logging runs.
    pub fn log(&self) {
        for (step, os_error) in &self.failed {
            tracing::warn!(os_error = *os_error, "{step}");
        }
    }

    #[cfg_attr(windows, allow(dead_code))]
    fn failed(&mut self, step: &'static str) {
        self.failed.push((step, std::io::Error::last_os_error().raw_os_error()));
    }
}

#[cfg(unix)]
mod platform {
    pub(super) fn keep_secrets_out_of_dumps(done: &mut super::Hardening) {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: setrlimit reads the valid rlimit above. Lowering a limit needs no privilege.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
            done.failed("core files couldn't be turned off");
        }
        #[cfg(target_os = "linux")]
        {
            // The kernel reads every argument as an unsigned long.
            let zero: libc::c_ulong = 0;
            // SAFETY: PR_SET_DUMPABLE takes 1 integer argument. The rest are ignored.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) } != 0 {
                done.failed("the process couldn't be made non-dumpable");
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX, SetErrorMode};

    pub(super) fn keep_secrets_out_of_dumps(_done: &mut super::Hardening) {
        // SAFETY: both only read and set this process's error mode.
        unsafe { SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX) };
    }
}

#[cfg(test)]
mod tests {
    /// After the call no core file can be written: the limit is 0 and can't be raised again,
    /// and on Linux the process isn't dumpable.
    #[cfg(unix)]
    #[test]
    fn core_files_are_off_for_good() {
        assert!(super::keep_secrets_out_of_dumps().complete());
        let mut limit = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        // SAFETY: getrlimit writes into the valid rlimit above.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
        #[cfg(target_os = "linux")]
        {
            let zero: libc::c_ulong = 0;
            // SAFETY: PR_GET_DUMPABLE takes no argument and returns the flag.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, zero, zero, zero, zero) }, 0);
        }
        // Calling it again is harmless.
        super::keep_secrets_out_of_dumps();
    }

    /// Audit 2026-12-09: hardening runs before logging does, so what failed is kept and logged
    /// once the log is up.
    #[test]
    fn what_failed_is_logged_once_logging_runs() {
        use crate::logging::{LOG_FILE, LogFile, LogSubscriber, MAX_LOG_BYTES};
        let tmp = tempfile::tempdir().unwrap();
        let subscriber = LogSubscriber::new(LogFile::open(tmp.path(), MAX_LOG_BYTES).unwrap());
        let report = super::Hardening { failed: vec![("core files couldn't be turned off", Some(1))] };
        assert!(!report.complete());
        tracing::subscriber::with_default(subscriber, || report.log());
        let text = std::fs::read_to_string(tmp.path().join(LOG_FILE)).unwrap();
        assert!(text.contains(" WARN ") && text.contains("core files couldn't be turned off os_error=1"), "{text}");
    }
}
