//! Crash simulation for end-to-end tests. Debug builds only: this module and the variable
//! it reads don't exist in release builds.
//!
//! With `LOCKWELL_DEBUG_CRASH_AT=<fault point>` in the environment, every workflow this
//! process runs (in the controller and in local commands such as
//! `recover-password-change`) ends the whole process with exit code [`CRASH_EXIT_CODE`] the
//! moment it reaches that fault point. Nothing runs after it: no compensation, no journal
//! update, no destructors. That's a real process death, as from a power cut or a kill.
//!
//! Fault point names are `<kind>:before-<phase>` and `<kind>:after-<phase>` around every
//! journal phase, for example `protect:after-retired` or `changePassword:before-committed`,
//! plus extra points some workflows add (see `lockwell-operations`, module `tx`). The name
//! must match exactly. An unknown name never fires.
//!
//! The controller is a separate process. The CLI starts it with its own environment, so
//! the variable reaches it when the CLI starts it. A controller that's already running
//! keeps the environment it started with: shut it down first, or use a fresh
//! `LOCKWELL_HOME`.

use std::sync::Arc;

use lockwell_operations::context::Fault;
use lockwell_operations::{FaultInjector, NoFaults};

/// Environment variable naming the fault point to crash at.
pub const CRASH_AT_ENV: &str = "LOCKWELL_DEBUG_CRASH_AT";
/// Exit code of a simulated crash.
pub const CRASH_EXIT_CODE: i32 = 86;

/// Ends the process at 1 named fault point.
pub struct CrashAt {
    point: String,
}

impl CrashAt {
    pub fn new(point: impl Into<String>) -> Self {
        Self { point: point.into() }
    }

    /// True when `point` is the one to crash at.
    pub fn matches(&self, point: &str) -> bool {
        point == self.point
    }
}

impl FaultInjector for CrashAt {
    fn at(&self, point: &str) -> Option<Fault> {
        if self.matches(point) {
            std::process::exit(CRASH_EXIT_CODE);
        }
        None
    }
}

/// The injector for this process: [`CrashAt`] when the variable names a point, otherwise
/// none.
pub fn faults_from_env() -> Arc<dyn FaultInjector> {
    match std::env::var(CRASH_AT_ENV) {
        Ok(point) if !point.is_empty() => Arc::new(CrashAt::new(point)),
        _ => Arc::new(NoFaults),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_point_matches() {
        let crash = CrashAt::new("protect:after-retired");
        assert!(crash.matches("protect:after-retired"));
        for other in ["protect:before-retired", "protect:after-retired ", "PROTECT:after-retired", "", "protect"] {
            assert!(!crash.matches(other), "{other}");
            assert_eq!(crash.at(other), None);
        }
    }
}
