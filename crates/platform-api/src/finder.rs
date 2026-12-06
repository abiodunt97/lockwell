//! Per-user registration on macOS (plan section 9.2), the counterpart of the Windows
//! `registry` module and the Linux `xdg` module. macOS keeps the file types, the URL scheme and
//! the Finder extension inside the app bundle, so this only tells the system about the bundle:
//!
//! - `lsregister -f <bundle>`: LaunchServices learns the `.lwfolder` and `.lwfile` types and the
//!   `lockwell://` scheme the Finder extension uses.
//! - `pluginkit -a <extension>` and `pluginkit -e use -i` [`FINDER_EXTENSION_ID`]: the Finder
//!   Sync extension (`native/macos-finder`) is added and turned on, so Finder shows Lockwell's
//!   right-click entries. The user can turn it off again in System Settings, General, Login
//!   Items & Extensions.
//!
//! Unregistering turns the extension off and removes both registrations. The tools are part of
//! macOS and are started with argument arrays.

use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

#[cfg(target_os = "macos")]
use lockwell_core::{ErrorCode, LwError, LwResult};

/// Bundle identifier of the Finder Sync extension (`scripts/bundle-macos.sh`).
pub const FINDER_EXTENSION_ID: &str = "app.lockwell.desktop.finder";
/// The extension inside the app bundle.
pub const FINDER_EXTENSION_PATH: &str = "Contents/PlugIns/LockwellFinder.appex";

#[cfg(target_os = "macos")]
const LSREGISTER: &str =
    "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
#[cfg(target_os = "macos")]
const PLUGINKIT: &str = "/usr/bin/pluginkit";

/// The app bundle that holds the program at `exe`, `<name>.app/Contents/MacOS/<program>`, or
/// `None` for a program outside a bundle.
pub fn app_bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_bundle = macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && bundle.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    is_bundle.then(|| bundle.to_path_buf())
}

/// Register the app bundle at `bundle` and turn its Finder extension on.
#[cfg(target_os = "macos")]
pub fn register(bundle: &Path) -> LwResult<()> {
    let extension = bundle.join(FINDER_EXTENSION_PATH);
    if !extension.is_dir() {
        return Err(LwError::new(
            ErrorCode::DependencyMissing,
            "the app has no Finder extension. Build it with scripts/bundle-macos.sh",
        ));
    }
    run(LSREGISTER, &["-f".as_ref(), bundle.as_os_str()], "registering the app")?;
    run(PLUGINKIT, &["-a".as_ref(), extension.as_os_str()], "adding the Finder extension")?;
    run(PLUGINKIT, &["-e", "use", "-i", FINDER_EXTENSION_ID].map(AsRef::as_ref), "turning the Finder extension on")
}

/// Turn the Finder extension off and remove the registrations of the bundle at `bundle`.
#[cfg(target_os = "macos")]
pub fn unregister(bundle: &Path) -> LwResult<()> {
    run(
        PLUGINKIT,
        &["-e", "ignore", "-i", FINDER_EXTENSION_ID].map(AsRef::as_ref),
        "turning the Finder extension off",
    )?;
    let extension = bundle.join(FINDER_EXTENSION_PATH);
    if extension.is_dir() {
        run(PLUGINKIT, &["-r".as_ref(), extension.as_os_str()], "removing the Finder extension")?;
    }
    run(LSREGISTER, &["-u".as_ref(), bundle.as_os_str()], "unregistering the app")
}

#[cfg(target_os = "macos")]
fn run(program: &str, args: &[&std::ffi::OsStr], what: &str) -> LwResult<()> {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, what, &e))?;
    if status.success() {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PermissionDenied, format!("{what} failed ({status})")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_program_inside_an_app_bundle_has_one() {
        assert_eq!(
            app_bundle_of(Path::new("/Applications/Lockwell.app/Contents/MacOS/lockwell")),
            Some(PathBuf::from("/Applications/Lockwell.app"))
        );
        for outside in [
            "/usr/local/bin/lockwell",
            "/Applications/Lockwell/Contents/MacOS/lockwell",
            "/Applications/Lockwell.app/Contents/Resources/lockwell",
            "/Applications/Lockwell.app/MacOS/lockwell",
            "lockwell",
        ] {
            assert_eq!(app_bundle_of(Path::new(outside)), None, "{outside}");
        }
    }

    /// The identifier and the path have to match what the bundle script builds.
    #[test]
    fn the_bundle_script_builds_this_extension() {
        let script =
            std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/bundle-macos.sh"))
                .unwrap();
        assert!(script.contains(&format!("<string>{FINDER_EXTENSION_ID}</string>")));
        assert!(script.contains(&format!("appex=\"$app/{FINDER_EXTENSION_PATH}\"")));
    }
}
