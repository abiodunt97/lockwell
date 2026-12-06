#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod desktop;
#[cfg(target_os = "macos")]
mod macfuse;
#[cfg(target_os = "macos")]
mod single_instance;
#[cfg(target_os = "macos")]
mod touch_id;

fn main() {
    desktop::run();
}
