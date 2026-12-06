//! Per-user registration on Linux desktops (plan section 9.3), the counterpart of the
//! Windows `registry` module. Everything goes under the user's XDG data folder
//! (`$XDG_DATA_HOME`, default `~/.local/share`), so no root rights are needed and other
//! accounts aren't affected:
//!
//! | File | What it does |
//! | --- | --- |
//! | `applications/lockwell.desktop` | Opens `.lwfolder` and `.lwfile` items with the desktop app, and lists Lockwell in the app menu |
//! | `mime/packages/lockwell.xml` | The 2 MIME types and their `*.lwfolder` and `*.lwfile` globs |
//! | `icons/hicolor/256x256/apps/lockwell.png` | The icon the desktop entry names |
//! | `nautilus/scripts/Lock with Lockwell` | Right-click, Scripts, Lock with Lockwell in Nautilus (GNOME Files) |
//!
//! The data comes from [`crate::assoc`]. After writing, the MIME and desktop databases are
//! refreshed and Lockwell is made the default for its own 2 types, each with the usual
//! freedesktop tool when it's installed. A missing tool is reported, never an error.
//! Packages (deb) install the same files system-wide instead.

use std::io::Write as _;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use lockwell_core::{ErrorCode, LwError, LwResult};

#[cfg(target_os = "linux")]
use crate::assoc::DOCUMENT_TYPES;
use crate::assoc::{
    LINUX_DESKTOP_FILE_NAME, LINUX_ICON_NAME, LINUX_MIME_PACKAGE_FILE_NAME, NAUTILUS_SCRIPT_NAME,
    linux_desktop_entry_for, linux_mime_xml, nautilus_script,
};

/// The app icon, 256 by 256 pixels.
const ICON_PNG: &[u8] = include_bytes!("../../../apps/desktop/src-tauri/icons/icon.png");

/// Where the registration's files go under 1 XDG data folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XdgFiles {
    data_home: PathBuf,
}

impl XdgFiles {
    /// `$XDG_DATA_HOME` when it's an absolute path (the spec says to ignore anything else),
    /// otherwise `$HOME/.local/share`.
    pub(crate) fn resolve_with(lookup: impl Fn(&str) -> Option<std::ffi::OsString>) -> LwResult<Self> {
        if let Some(data) = lookup("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute()) {
            return Ok(Self { data_home: data });
        }
        let home = lookup("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| LwError::internal("the home folder couldn't be found"))?;
        Ok(Self { data_home: home.join(".local").join("share") })
    }

    fn applications(&self) -> PathBuf {
        self.data_home.join("applications")
    }

    fn mime(&self) -> PathBuf {
        self.data_home.join("mime")
    }

    fn desktop_file(&self) -> PathBuf {
        self.applications().join(LINUX_DESKTOP_FILE_NAME)
    }

    fn mime_package(&self) -> PathBuf {
        self.mime().join("packages").join(LINUX_MIME_PACKAGE_FILE_NAME)
    }

    fn icon(&self) -> PathBuf {
        self.data_home.join("icons").join("hicolor").join("256x256").join("apps").join(format!("{LINUX_ICON_NAME}.png"))
    }

    fn nautilus_script(&self) -> PathBuf {
        self.data_home.join("nautilus").join("scripts").join(NAUTILUS_SCRIPT_NAME)
    }
}

/// Register the desktop app at `desktop_exe` for the current user. Returns notes about
/// refresh steps that were skipped because their tool isn't installed.
#[cfg(target_os = "linux")]
pub fn register_for_current_user(desktop_exe: &Path) -> LwResult<Vec<String>> {
    let files = XdgFiles::resolve_with(|key| std::env::var_os(key))?;
    write_files(&files, desktop_exe)?;
    Ok(refresh(&files, true))
}

/// Remove the current user's registration. Files that aren't there are skipped.
#[cfg(target_os = "linux")]
pub fn unregister_for_current_user() -> LwResult<Vec<String>> {
    let files = XdgFiles::resolve_with(|key| std::env::var_os(key))?;
    remove_files(&files)?;
    Ok(refresh(&files, false))
}

/// Write every file. Each is written to a temporary name and renamed into place, so a reader
/// never sees half a file and a link at the final name is replaced, never followed.
pub(crate) fn write_files(files: &XdgFiles, desktop_exe: &Path) -> LwResult<()> {
    if !desktop_exe.is_absolute() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the desktop app's path must be absolute"));
    }
    let entry = linux_desktop_entry_for(desktop_exe)?;
    let script = nautilus_script(desktop_exe)?;
    replace_file(&files.desktop_file(), entry.as_bytes(), 0o644)?;
    replace_file(&files.mime_package(), linux_mime_xml().as_bytes(), 0o644)?;
    replace_file(&files.icon(), ICON_PNG, 0o644)?;
    replace_file(&files.nautilus_script(), script.as_bytes(), 0o755)?;
    Ok(())
}

pub(crate) fn remove_files(files: &XdgFiles) -> LwResult<()> {
    for path in [files.desktop_file(), files.mime_package(), files.icon(), files.nautilus_script()] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(LwError::from_io(ErrorCode::PermissionDenied, &format!("removing {}", path.display()), &e));
            }
        }
    }
    Ok(())
}

fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> LwResult<()> {
    let fail = |what: &str, e: &std::io::Error| {
        LwError::from_io(ErrorCode::PermissionDenied, &format!("{what} {}", path.display()), e)
    };
    let dir = path.parent().ok_or_else(|| LwError::internal("a registration file has no folder"))?;
    std::fs::create_dir_all(dir).map_err(|e| fail("creating the folder for", &e))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let temp = dir.join(format!(".{name}.lockwell-tmp-{}-{nanos}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&temp, path)) {
        let _ = std::fs::remove_file(&temp);
        return Err(fail("writing", &e));
    }
    Ok(())
}

/// Refresh the MIME and desktop databases, and on registration make Lockwell the default
/// for its own types. Each tool is optional: one that isn't installed adds a note.
#[cfg(target_os = "linux")]
fn refresh(files: &XdgFiles, register: bool) -> Vec<String> {
    let mut notes = Vec::new();
    let mut run = |program: &str, args: Vec<std::ffi::OsString>, what: &str| {
        let status =
            Command::new(program).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => notes.push(format!("{program} failed ({status}), so {what} may need a new login")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                notes.push(format!("{program} isn't installed, so {what} may need a new login"));
            }
            Err(e) => notes.push(format!("{program} couldn't start ({e}), so {what} may need a new login")),
        }
    };
    // A folder that doesn't exist has no database to refresh.
    if files.mime().is_dir() {
        run("update-mime-database", vec![files.mime().into_os_string()], "the file types");
    }
    if files.applications().is_dir() {
        run("update-desktop-database", vec![files.applications().into_os_string()], "the app list");
    }
    if register {
        let mut args: Vec<std::ffi::OsString> = vec!["default".into(), LINUX_DESKTOP_FILE_NAME.into()];
        args.extend(DOCUMENT_TYPES.iter().map(|d| d.mime_type.into()));
        run("xdg-mime", args, "opening items with Lockwell");
    }
    notes
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    fn lookup(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| OsString::from(v))
    }

    #[test]
    fn the_data_folder_follows_the_xdg_rules() {
        let files = XdgFiles::resolve_with(lookup(&[("XDG_DATA_HOME", "/data"), ("HOME", "/home/sam")])).unwrap();
        assert_eq!(files.desktop_file(), Path::new("/data/applications/lockwell.desktop"));
        // A relative XDG_DATA_HOME is ignored, as the spec says.
        let files = XdgFiles::resolve_with(lookup(&[("XDG_DATA_HOME", "data"), ("HOME", "/home/sam")])).unwrap();
        assert_eq!(files.mime_package(), Path::new("/home/sam/.local/share/mime/packages/lockwell.xml"));
        assert_eq!(files.icon(), Path::new("/home/sam/.local/share/icons/hicolor/256x256/apps/lockwell.png"));
        assert_eq!(files.nautilus_script(), Path::new("/home/sam/.local/share/nautilus/scripts/Lock with Lockwell"));
        assert!(XdgFiles::resolve_with(lookup(&[])).is_err());
    }

    #[test]
    fn registration_writes_every_file_and_removal_takes_them_away() {
        let tmp = tempfile::tempdir().unwrap();
        let files = XdgFiles { data_home: tmp.path().join("share") };
        let exe = Path::new("/opt/lockwell/lockwell-desktop");
        write_files(&files, exe).unwrap();
        let entry = std::fs::read_to_string(files.desktop_file()).unwrap();
        assert!(entry.contains("\nExec=\"/opt/lockwell/lockwell-desktop\" %f\n"), "{entry}");
        assert_eq!(std::fs::read_to_string(files.mime_package()).unwrap(), linux_mime_xml());
        assert_eq!(std::fs::read(files.icon()).unwrap(), ICON_PNG);
        assert!(std::fs::read_to_string(files.nautilus_script()).unwrap().starts_with("#!/bin/sh\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(files.nautilus_script()) & 0o111, 0o111, "the script runs");
            assert_eq!(mode(files.desktop_file()) & 0o022, 0, "nobody else may change the entry");
        }
        // Registering again replaces the files and leaves no temporary file behind.
        write_files(&files, exe).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(files.applications())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().contains("lockwell-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        remove_files(&files).unwrap();
        for path in [files.desktop_file(), files.mime_package(), files.icon(), files.nautilus_script()] {
            assert!(!path.exists(), "{}", path.display());
        }
        // Removing what isn't there is fine.
        remove_files(&files).unwrap();
    }

    #[test]
    fn a_link_at_a_registration_file_is_replaced_not_followed() {
        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let files = XdgFiles { data_home: tmp.path().join("share") };
            let target = tmp.path().join("elsewhere.txt");
            std::fs::write(&target, b"keep").unwrap();
            std::fs::create_dir_all(files.applications()).unwrap();
            std::os::unix::fs::symlink(&target, files.desktop_file()).unwrap();
            write_files(&files, Path::new("/opt/lockwell/lockwell-desktop")).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");
            assert!(std::fs::symlink_metadata(files.desktop_file()).unwrap().is_file());
        }
    }

    #[test]
    fn unsafe_program_paths_write_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let files = XdgFiles { data_home: tmp.path().join("share") };
        assert_eq!(
            write_files(&files, Path::new("/opt/$HOME/lockwell-desktop")).unwrap_err().code,
            ErrorCode::PathUnsafe
        );
        assert_eq!(write_files(&files, Path::new("lockwell-desktop")).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(!files.data_home.exists());
    }
}
