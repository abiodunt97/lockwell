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
//! | `lockwell/file-manager-action` | The script every file manager entry below runs ([`crate::assoc::file_manager_action_script`]) |
//! | `nautilus/scripts/…` | Nautilus (GNOME Files): right-click, Scripts, Lock with Lockwell, Unlock with Lockwell and Remove protection with Lockwell |
//! | `kio/servicemenus/lockwell-*.desktop` | Dolphin (KDE): Lock folder, Lock file, and Unlock, Lock and Remove protection on protected items, each with the app's icon |
//! | `nemo/actions/lockwell-*.nemo_action` | Nemo (Cinnamon): the same entries as Dolphin |
//!
//! These file managers can't show an entry on 1 file and not on another, so a protected item
//! gets both Unlock and Lock whether it's locked or not. Unlock on an unlocked item shows its
//! unlocked view.
//!
//! The data comes from [`crate::assoc`]. After writing, the MIME and desktop databases are
//! refreshed and Lockwell is made the default for its own 2 types, each with the usual
//! freedesktop tool when it's installed. A missing tool is reported, never an error.
//! Unregistering removes the files and takes `lockwell.desktop` out of the default and
//! added apps in `mimeapps.list`, leaving every other line as it was. Packages (deb) install
//! the same files system-wide instead.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use lockwell_core::{ErrorCode, LwError, LwResult};

#[cfg(target_os = "linux")]
use crate::assoc::DOCUMENT_TYPES;
use crate::assoc::{
    LEGACY_NAUTILUS_SCRIPTS, LINUX_DESKTOP_FILE_NAME, LINUX_ICON_NAME, LINUX_MIME_PACKAGE_FILE_NAME, NAUTILUS_SCRIPTS,
    dolphin_service_menus, file_manager_action_script, linux_desktop_entry_for, linux_mime_xml, nautilus_script,
    nemo_actions,
};

/// The app icon, 256 by 256 pixels.
const ICON_PNG: &[u8] = include_bytes!("../../../apps/desktop/src-tauri/icons/icon.png");

/// Dolphin's service menus and Nemo's actions, by file name. Kept in step with
/// [`dolphin_service_menus`] and [`nemo_actions`], so unregistering finds every one even
/// when the script's path can't be written into them.
const DOLPHIN_FILES: [&str; 3] = ["lockwell-folder.desktop", "lockwell-file.desktop", "lockwell-item.desktop"];
const NEMO_FILES: [&str; 5] = [
    "lockwell-lock-folder.nemo_action",
    "lockwell-lock-file.nemo_action",
    "lockwell-unlock.nemo_action",
    "lockwell-lock-now.nemo_action",
    "lockwell-remove-protection.nemo_action",
];
/// Nemo actions older builds wrote, removed on registration and unregistration.
const LEGACY_NEMO_FILES: [&str; 1] = ["lockwell-change-password.nemo_action"];

/// The name of the lists of default apps, which unregistering takes Lockwell out of.
const MIMEAPPS_FILE: &str = "mimeapps.list";
/// Most bytes of a `mimeapps.list` that unregistering reads. Real ones are a few KiB.
const MIMEAPPS_LIMIT: u64 = 1024 * 1024;

/// Where the registration's files go under 1 XDG data folder, and the config folder that
/// holds the user's `mimeapps.list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XdgFiles {
    data_home: PathBuf,
    config_home: Option<PathBuf>,
}

impl XdgFiles {
    /// `$XDG_DATA_HOME` and `$XDG_CONFIG_HOME` when they're absolute paths (the spec says to
    /// ignore anything else), otherwise `$HOME/.local/share` and `$HOME/.config`.
    pub(crate) fn resolve_with(lookup: impl Fn(&str) -> Option<std::ffi::OsString>) -> LwResult<Self> {
        let absolute = |key: &str| lookup(key).map(PathBuf::from).filter(|p| p.is_absolute());
        let home = absolute("HOME");
        let config_home = absolute("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
        if let Some(data) = absolute("XDG_DATA_HOME") {
            return Ok(Self { data_home: data, config_home });
        }
        let home = home.ok_or_else(|| LwError::internal("the home folder couldn't be found"))?;
        Ok(Self { data_home: home.join(".local").join("share"), config_home })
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

    /// Lockwell's own folder in the data folder, which holds only the action script.
    fn lockwell(&self) -> PathBuf {
        self.data_home.join("lockwell")
    }

    fn action_script(&self) -> PathBuf {
        self.lockwell().join("file-manager-action")
    }

    fn nautilus_scripts(&self) -> PathBuf {
        self.data_home.join("nautilus").join("scripts")
    }

    fn dolphin_menus(&self) -> PathBuf {
        self.data_home.join("kio").join("servicemenus")
    }

    fn nemo_actions(&self) -> PathBuf {
        self.data_home.join("nemo").join("actions")
    }

    /// Every file a registration may have written, older builds' included.
    fn every_file(&self) -> Vec<PathBuf> {
        let mut files = vec![self.desktop_file(), self.mime_package(), self.icon(), self.action_script()];
        let scripts = NAUTILUS_SCRIPTS.iter().map(|(name, _)| *name).chain(LEGACY_NAUTILUS_SCRIPTS);
        files.extend(scripts.map(|name| self.nautilus_scripts().join(name)));
        files.extend(DOLPHIN_FILES.iter().map(|name| self.dolphin_menus().join(name)));
        files.extend(NEMO_FILES.iter().chain(&LEGACY_NEMO_FILES).map(|name| self.nemo_actions().join(name)));
        files
    }

    /// The `mimeapps.list` files a default app may be set in: the config folder's, and the
    /// older one in the data folder that some tools still write.
    fn mimeapps_lists(&self) -> Vec<PathBuf> {
        self.config_home
            .iter()
            .map(|config| config.join(MIMEAPPS_FILE))
            .chain(std::iter::once(self.applications().join(MIMEAPPS_FILE)))
            .collect()
    }
}

/// Register the desktop app at `desktop_exe` for the current user. Returns notes about
/// what was skipped: refresh steps whose tool isn't installed, and file manager entries
/// that couldn't be written.
#[cfg(target_os = "linux")]
pub fn register_for_current_user(desktop_exe: &Path) -> LwResult<Vec<String>> {
    let files = XdgFiles::resolve_with(|key| std::env::var_os(key))?;
    let mut notes = write_files(&files, desktop_exe)?;
    notes.extend(refresh(&files, true));
    Ok(notes)
}

/// Remove the current user's registration. Files that aren't there are skipped.
#[cfg(target_os = "linux")]
pub fn unregister_for_current_user() -> LwResult<Vec<String>> {
    let files = XdgFiles::resolve_with(|key| std::env::var_os(key))?;
    remove_files(&files)?;
    let mut notes = forget_default_app(&files);
    notes.extend(refresh(&files, false));
    Ok(notes)
}

/// Write every file. Each is written to a temporary name and renamed into place, so a reader
/// never sees half a file and a link at the final name is replaced, never followed. Returns
/// notes about entries that were left out.
pub(crate) fn write_files(files: &XdgFiles, desktop_exe: &Path) -> LwResult<Vec<String>> {
    if !desktop_exe.is_absolute() {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the desktop app's path must be absolute"));
    }
    let entry = linux_desktop_entry_for(desktop_exe)?;
    let action = file_manager_action_script(desktop_exe)?;
    let helper = files.action_script();
    let scripts = NAUTILUS_SCRIPTS
        .iter()
        .map(|(name, verb)| Ok((files.nautilus_scripts().join(name), nautilus_script(name, &helper, verb)?)))
        .collect::<LwResult<Vec<_>>>()?;
    // Dolphin and Nemo run the script from an Exec line, which can't hold some characters a
    // data folder's path may have. They're left out then, and the rest still works.
    let mut notes = Vec::new();
    let menus = match (dolphin_service_menus(&helper), nemo_actions(&helper)) {
        (Ok(dolphin), Ok(nemo)) => Some((dolphin, nemo)),
        _ => {
            notes.push(format!(
                "the Dolphin and Nemo entries were left out: their menus can't run a program from {}",
                helper.display()
            ));
            None
        }
    };
    replace_file(&files.desktop_file(), entry.as_bytes(), 0o644)?;
    replace_file(&files.mime_package(), linux_mime_xml().as_bytes(), 0o644)?;
    replace_file(&files.icon(), ICON_PNG, 0o644)?;
    replace_file(&helper, action.as_bytes(), 0o755)?;
    for (path, script) in &scripts {
        replace_file(path, script.as_bytes(), 0o755)?;
    }
    for name in LEGACY_NAUTILUS_SCRIPTS {
        remove_file(&files.nautilus_scripts().join(name))?;
    }
    for name in LEGACY_NEMO_FILES {
        remove_file(&files.nemo_actions().join(name))?;
    }
    if let Some((dolphin, nemo)) = menus {
        // KIO only runs service menus in the user's folder that are executable.
        for (name, text) in dolphin {
            replace_file(&files.dolphin_menus().join(name), text.as_bytes(), 0o755)?;
        }
        for (name, text) in nemo {
            replace_file(&files.nemo_actions().join(name), text.as_bytes(), 0o644)?;
        }
    }
    Ok(notes)
}

pub(crate) fn remove_files(files: &XdgFiles) -> LwResult<()> {
    for path in files.every_file() {
        remove_file(&path)?;
    }
    // Lockwell's own folder goes too when nothing else is in it.
    match std::fs::remove_dir(files.lockwell()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            Ok(())
        }
        Err(e) => {
            Err(LwError::from_io(ErrorCode::PermissionDenied, &format!("removing {}", files.lockwell().display()), &e))
        }
    }
}

fn remove_file(path: &Path) -> LwResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, &format!("removing {}", path.display()), &e)),
    }
}

/// Take `lockwell.desktop` out of the default and added apps in each `mimeapps.list`
/// ([`without_lockwell`]). A list that's a link is changed where it leads, so a dotfiles
/// setup keeps its link. Every other line stays as it was. Returns notes for lists that
/// couldn't be changed: the rest of unregistering still counts.
pub(crate) fn forget_default_app(files: &XdgFiles) -> Vec<String> {
    let mut notes = Vec::new();
    for list in files.mimeapps_lists() {
        let real = match std::fs::canonicalize(&list) {
            Ok(real) => real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                notes.push(format!("{} couldn't be read ({e}), so it may still name Lockwell", list.display()));
                continue;
            }
        };
        let Some((text, mode)) = read_regular_file(&real, MIMEAPPS_LIMIT) else {
            notes.push(format!("{} couldn't be read, so it may still name Lockwell", list.display()));
            continue;
        };
        let Some(changed) = without_lockwell(&text) else { continue };
        if let Err(e) = replace_file(&real, changed.as_bytes(), mode) {
            notes.push(format!(
                "{} couldn't be changed ({}), so it may still name Lockwell",
                list.display(),
                e.message
            ));
        }
    }
    notes
}

/// The text and permission bits of the regular file at `path`, when it has at most `limit`
/// bytes and is UTF-8. The type is checked on the open file, and the open doesn't wait, so
/// a FIFO put there can't stall unregistering.
fn read_regular_file(path: &Path, limit: u64) -> Option<(String, u32)> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() || md.len() > limit {
        return None;
    }
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o7777;
    #[cfg(not(unix))]
    let mode = 0o644;
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= limit).then_some((text, mode))
}

/// `text`, a `mimeapps.list`, with [`LINUX_DESKTOP_FILE_NAME`] taken out of every list in
/// `[Default Applications]` and `[Added Associations]`. A line left with no app goes. Other
/// sections, other apps, comments and line endings stay as they were. `None` when nothing
/// named Lockwell.
pub(crate) fn without_lockwell(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut section_is_ours = false;
    let mut changed = false;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        let trimmed = body.trim();
        if trimmed.starts_with('[') {
            section_is_ours = matches!(trimmed, "[Default Applications]" | "[Added Associations]");
            out.push_str(line);
            continue;
        }
        let entry = trimmed.split_once('=').filter(|_| section_is_ours && !trimmed.starts_with('#'));
        let Some((key, apps)) = entry else {
            out.push_str(line);
            continue;
        };
        let listed: Vec<&str> = apps.split(';').map(str::trim).filter(|app| !app.is_empty()).collect();
        if !listed.contains(&LINUX_DESKTOP_FILE_NAME) {
            out.push_str(line);
            continue;
        }
        changed = true;
        let kept: Vec<&str> = listed.into_iter().filter(|app| *app != LINUX_DESKTOP_FILE_NAME).collect();
        if !kept.is_empty() {
            let _ = write!(out, "{}={};{ending}", key.trim(), kept.join(";"));
        }
    }
    changed.then_some(out)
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
    use crate::assoc::{ACTION_LOCK_ANY, CMD_OPEN, CMD_RESTORE};

    fn lookup(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| OsString::from(v))
    }

    fn files_in(dir: &Path) -> XdgFiles {
        XdgFiles { data_home: dir.join("share"), config_home: Some(dir.join("config")) }
    }

    #[test]
    fn the_data_folder_follows_the_xdg_rules() {
        let files = XdgFiles::resolve_with(lookup(&[("XDG_DATA_HOME", "/data"), ("HOME", "/home/sam")])).unwrap();
        assert_eq!(files.desktop_file(), Path::new("/data/applications/lockwell.desktop"));
        assert_eq!(files.config_home.as_deref(), Some(Path::new("/home/sam/.config")));
        // A relative XDG_DATA_HOME is ignored, as the spec says.
        let files = XdgFiles::resolve_with(lookup(&[
            ("XDG_DATA_HOME", "data"),
            ("XDG_CONFIG_HOME", "/cfg"),
            ("HOME", "/home/sam"),
        ]))
        .unwrap();
        assert_eq!(files.mime_package(), Path::new("/home/sam/.local/share/mime/packages/lockwell.xml"));
        assert_eq!(files.icon(), Path::new("/home/sam/.local/share/icons/hicolor/256x256/apps/lockwell.png"));
        assert_eq!(files.action_script(), Path::new("/home/sam/.local/share/lockwell/file-manager-action"));
        assert_eq!(
            files.nautilus_scripts().join("Lock with Lockwell\u{2026}"),
            Path::new("/home/sam/.local/share/nautilus/scripts/Lock with Lockwell\u{2026}")
        );
        assert_eq!(files.dolphin_menus(), Path::new("/home/sam/.local/share/kio/servicemenus"));
        assert_eq!(files.nemo_actions(), Path::new("/home/sam/.local/share/nemo/actions"));
        assert_eq!(
            files.mimeapps_lists(),
            [PathBuf::from("/cfg/mimeapps.list"), PathBuf::from("/home/sam/.local/share/applications/mimeapps.list")]
        );
        assert!(XdgFiles::resolve_with(lookup(&[])).is_err());
    }

    #[test]
    fn registration_writes_every_file_and_removal_takes_them_away() {
        let tmp = tempfile::tempdir().unwrap();
        let files = files_in(tmp.path());
        let exe = Path::new("/opt/lockwell/lockwell-desktop");
        // Older builds' entries, with names this build no longer uses.
        let legacy = [
            files.nautilus_scripts().join("Lock with Lockwell\u{2026}"),
            files.nautilus_scripts().join("Lock now with Lockwell"),
            files.nemo_actions().join("lockwell-change-password.nemo_action"),
        ];
        for old in &legacy {
            std::fs::create_dir_all(old.parent().unwrap()).unwrap();
            std::fs::write(old, b"#!/bin/sh\n").unwrap();
        }
        assert_eq!(write_files(&files, exe).unwrap(), Vec::<String>::new());
        for old in &legacy {
            assert!(!old.exists(), "{} is gone", old.display());
        }
        let entry = std::fs::read_to_string(files.desktop_file()).unwrap();
        assert!(entry.contains("\nExec=\"/opt/lockwell/lockwell-desktop\" %f\n"), "{entry}");
        assert_eq!(std::fs::read_to_string(files.mime_package()).unwrap(), linux_mime_xml());
        assert_eq!(std::fs::read(files.icon()).unwrap(), ICON_PNG);
        let helper = std::fs::read_to_string(files.action_script()).unwrap();
        assert!(
            helper.starts_with("#!/bin/sh\n") && helper.contains("app='/opt/lockwell/lockwell-desktop'"),
            "{helper}"
        );
        for (name, action) in NAUTILUS_SCRIPTS {
            let script = std::fs::read_to_string(files.nautilus_scripts().join(name)).unwrap();
            assert!(
                script.ends_with(&format!("exec '{}' {action} \"$@\"\n", files.action_script().display())),
                "{script}"
            );
        }
        for name in DOLPHIN_FILES {
            let menu = std::fs::read_to_string(files.dolphin_menus().join(name)).unwrap();
            assert!(menu.contains(&format!("Exec=\"{}\" ", files.action_script().display())), "{menu}");
        }
        for name in NEMO_FILES {
            let action = std::fs::read_to_string(files.nemo_actions().join(name)).unwrap();
            assert!(action.starts_with("[Nemo Action]\n"), "{action}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(files.action_script()) & 0o111, 0o111, "the script runs");
            for (name, _) in NAUTILUS_SCRIPTS {
                assert_eq!(mode(files.nautilus_scripts().join(name)) & 0o111, 0o111, "{name} runs");
            }
            for name in DOLPHIN_FILES {
                assert_eq!(mode(files.dolphin_menus().join(name)) & 0o111, 0o111, "KIO needs {name} executable");
            }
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
        // Something of the user's next to Lockwell's files stays.
        let theirs = files.nautilus_scripts().join("Their script");
        std::fs::write(&theirs, b"#!/bin/sh\n").unwrap();
        remove_files(&files).unwrap();
        for path in files.every_file() {
            assert!(!path.exists(), "{}", path.display());
        }
        assert!(!files.lockwell().exists(), "Lockwell's own folder is gone");
        assert!(theirs.exists());
        // Removing what isn't there is fine.
        remove_files(&files).unwrap();
    }

    /// The shared script and the menus use the same names, so unregistering finds what
    /// registering wrote.
    #[test]
    fn the_file_lists_match_the_generators() {
        let helper = Path::new("/home/sam/.local/share/lockwell/file-manager-action");
        let dolphin: Vec<&str> = dolphin_service_menus(helper).unwrap().into_iter().map(|(name, _)| name).collect();
        assert_eq!(dolphin, DOLPHIN_FILES);
        let nemo: Vec<&str> = nemo_actions(helper).unwrap().into_iter().map(|(name, _)| name).collect();
        assert_eq!(nemo, NEMO_FILES);
        assert_eq!(NAUTILUS_SCRIPTS.map(|(_, action)| action), [ACTION_LOCK_ANY, CMD_OPEN, CMD_RESTORE]);
    }

    /// A data folder whose path a menu's Exec line can't hold still gets everything else.
    #[test]
    fn a_data_folder_menus_cant_quote_leaves_only_them_out() {
        let tmp = tempfile::tempdir().unwrap();
        let files = XdgFiles { data_home: tmp.path().join("100% share"), config_home: None };
        let notes = write_files(&files, Path::new("/opt/lockwell/lockwell-desktop")).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("Dolphin and Nemo"), "{notes:?}");
        assert!(files.action_script().exists());
        assert!(files.nautilus_scripts().join("Unlock with Lockwell").exists());
        assert!(!files.dolphin_menus().exists() && !files.nemo_actions().exists());
    }

    #[test]
    fn a_link_at_a_registration_file_is_replaced_not_followed() {
        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let files = files_in(tmp.path());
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
        let files = files_in(tmp.path());
        assert_eq!(
            write_files(&files, Path::new("/opt/$HOME/lockwell-desktop")).unwrap_err().code,
            ErrorCode::PathUnsafe
        );
        assert_eq!(write_files(&files, Path::new("lockwell-desktop")).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(!files.data_home.exists());
    }

    /// Unregistering takes Lockwell out of the default and added apps and nothing else:
    /// other apps on the same line, other sections, comments and line endings stay.
    #[test]
    fn only_lockwells_own_default_app_entries_go() {
        let text = "[Default Applications]\n\
                    application/x-lockwell-folder=lockwell.desktop\n\
                    application/x-lockwell-file=lockwell.desktop;other.desktop;\n\
                    text/plain=org.gnome.TextEditor.desktop\n\
                    # lockwell.desktop in a comment\n\
                    \n\
                    [Added Associations]\r\n\
                    application/x-lockwell-folder=lockwell.desktop;\r\n\
                    image/png=lockwell-viewer.desktop;\r\n\
                    [Removed Associations]\n\
                    application/pdf=lockwell.desktop;\n";
        let expected = "[Default Applications]\n\
                        application/x-lockwell-file=other.desktop;\n\
                        text/plain=org.gnome.TextEditor.desktop\n\
                        # lockwell.desktop in a comment\n\
                        \n\
                        [Added Associations]\r\n\
                        image/png=lockwell-viewer.desktop;\r\n\
                        [Removed Associations]\n\
                        application/pdf=lockwell.desktop;\n";
        assert_eq!(without_lockwell(text).as_deref(), Some(expected));
        // Removed associations are the user's choice and stay, so there's nothing left to do.
        assert_eq!(without_lockwell(expected), None);
        assert_eq!(without_lockwell("[Default Applications]\ntext/plain=gedit.desktop\n"), None);
        // The last line without a line ending.
        assert_eq!(
            without_lockwell("[Default Applications]\na=x.desktop;lockwell.desktop").as_deref(),
            Some("[Default Applications]\na=x.desktop;")
        );
    }

    /// The file is changed in place of a link to it, keeps its mode, and a missing file or a
    /// file with nothing of Lockwell's is left alone.
    #[cfg(unix)]
    #[test]
    fn unregistering_edits_mimeapps_list_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let files = files_in(tmp.path());
        assert!(forget_default_app(&files).is_empty(), "no list at all");
        let dotfiles = tmp.path().join("dotfiles");
        std::fs::create_dir_all(&dotfiles).unwrap();
        let real = dotfiles.join("mimeapps.list");
        std::fs::write(
            &real,
            "[Default Applications]\napplication/x-lockwell-file=lockwell.desktop\ntext/plain=gedit.desktop\n",
        )
        .unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir_all(files.config_home.as_ref().unwrap()).unwrap();
        let list = files.config_home.as_ref().unwrap().join("mimeapps.list");
        std::os::unix::fs::symlink(&real, &list).unwrap();
        let untouched = files.applications().join("mimeapps.list");
        std::fs::create_dir_all(files.applications()).unwrap();
        std::fs::write(&untouched, "[Default Applications]\ntext/plain=gedit.desktop\n").unwrap();
        let before = std::fs::metadata(&untouched).unwrap().modified().unwrap();

        assert!(forget_default_app(&files).is_empty());
        assert!(std::fs::symlink_metadata(&list).unwrap().file_type().is_symlink(), "the link stays");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "[Default Applications]\ntext/plain=gedit.desktop\n");
        assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&untouched).unwrap().modified().unwrap(), before);
    }
}
