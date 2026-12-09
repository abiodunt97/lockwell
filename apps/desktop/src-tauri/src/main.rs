#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod desktop;
#[cfg(target_os = "macos")]
mod macfuse;
#[cfg(any(target_os = "macos", windows))]
mod single_instance;
#[cfg(target_os = "macos")]
mod touch_id;

fn main() {
    // The app reads passwords into memory, as the CLI and the controller do, so a crash
    // mustn't write them to disk in a core file or crash report (threat model T7).
    lockwell_controller::hardening::keep_secrets_out_of_dumps();
    desktop::run();
}
