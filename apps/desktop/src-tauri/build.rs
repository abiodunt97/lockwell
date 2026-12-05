/// The app's own Tauri commands. Listing them turns on access control for them: a window
/// can call a command only when `capabilities/desktop.json` grants its `allow-` permission
/// to that window.
#[cfg(windows)]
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
];

fn main() {
    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os == "windows") {
        let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
        if let Err(error) = tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)) {
            panic!("{error:#}");
        }
    }
}
