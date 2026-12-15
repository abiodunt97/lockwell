/// The app's own Tauri commands. Listing them turns on access control for them: a window
/// can call a command only when `capabilities/desktop.json` grants its `allow-` permission
/// to that window.
const COMMANDS: &[&str] = &[
    "boot",
    "controller",
    "open_dialog",
    "open_recovery",
    "close_dialog",
    "choose_folder",
    "choose_file",
    "diagnostics",
    "show_locked",
    "touch_id_state",
    "unlock_with_touch_id",
    "macfuse_status",
    "install_macfuse",
    "open_macfuse_settings",
    "about",
    "open_web_page",
];

fn main() {
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    if let Err(error) = tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)) {
        panic!("{error:#}");
    }
}
