//! Per-user Lockwell controller and identity-checked local protocol.

mod awake;
pub mod backend;
pub mod catalogue;
pub mod client;
mod clocks;
pub mod framing;
pub mod hardening;
mod local;
pub mod logging;
pub mod mounts;
pub mod protocol;
pub mod server;
pub mod termination;
pub mod transport;

pub use local::LocalBackend;

/// `path` with every Windows 8.3 short name (`PERSON~1.LWF`) replaced by its long name, with
/// [`lockwell_platform::long_selection_path`]. Every place that takes a launcher path uses
/// it, so 1 launcher has 1 spelling for what's kept per path: the catalogue's rows, the
/// desktop app's windows and its delay after wrong passwords. A path that can't be expanded
/// (a share that doesn't let this account list a folder on the way, a launcher that isn't
/// there) is kept as it was given, and the request then fails or works as it would have.
/// Unchanged on macOS and Linux. Lists folders on Windows, so call it where blocking is fine.
pub fn long_launcher_path(path: &std::path::Path) -> std::path::PathBuf {
    lockwell_platform::long_selection_path(path).unwrap_or_else(|_| path.to_path_buf())
}
