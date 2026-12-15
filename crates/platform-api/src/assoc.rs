//! File association data for Windows, macOS and Linux (plan sections 9.1, 9.2 and 9.3).
//!
//! Everything here is pure data. The Windows `registry` module applies the Windows part.
//! The Linux `.desktop` and shared MIME files and the macOS `Info.plist` fragment in
//! `packaging/` are generated from the same data, and a test checks that they match.
//!
//! The launcher subcommands below ([`CMD_OPEN`] and friends) are the contract between
//! the shell registration and the `lockwell` launcher binary. The protected item's path
//! is always the next single argument.

use std::fmt::Write as _;
use std::path::Path;

use lockwell_core::{ErrorCode, ItemKind, LwError, LwResult};

/// Product name shown by the shell. The plan calls it a working name.
pub const APP_NAME: &str = "Lockwell";
/// The desktop app's binary name on Linux, installed on `PATH` by a package. Like the
/// Windows registration, the desktop entry runs the desktop app, never the console CLI.
pub const LINUX_EXEC_NAME: &str = "lockwell-desktop";
/// Icon name in the freedesktop icon theme.
pub const LINUX_ICON_NAME: &str = "lockwell";
/// File name of the Linux desktop entry.
pub const LINUX_DESKTOP_FILE_NAME: &str = "lockwell.desktop";
/// File name of the shared MIME info package.
pub const LINUX_MIME_PACKAGE_FILE_NAME: &str = "lockwell.xml";
/// Nautilus scripts: each file name is its menu label (right-click, Scripts), with the
/// [file manager action](FILE_MANAGER_ACTIONS) it runs. Nautilus shows every script for
/// every item, so each name says what it does, and the action refuses items of the wrong
/// kind with a message ([`file_manager_action_script`]). "Lock with Lockwell" locks
/// anything: it protects a folder or a file, and locks an unlocked protected item.
pub const NAUTILUS_SCRIPTS: [(&str, &str); 3] = [
    ("Lock with Lockwell", ACTION_LOCK_ANY),
    ("Unlock with Lockwell", CMD_OPEN),
    ("Remove protection with Lockwell", CMD_RESTORE),
];
/// Nautilus scripts older builds wrote, removed on registration and unregistration.
pub const LEGACY_NAUTILUS_SCRIPTS: [&str; 2] = ["Lock with Lockwell\u{2026}", "Lock now with Lockwell"];
/// The file manager action that protects: Lock folder for a folder, Lock file for a file.
pub const ACTION_PROTECT: &str = "protect";
/// The file manager action that locks whatever it gets: [`ACTION_PROTECT`] for a folder or a
/// file, [`CMD_LOCK`] for a protected item.
pub const ACTION_LOCK_ANY: &str = "lock-any";
/// The actions [`file_manager_action_script`] takes: [`ACTION_PROTECT`], [`ACTION_LOCK_ANY`],
/// and then [`PROTECTED_ITEM_VERBS`], the desktop app's verbs for a protected item.
pub const FILE_MANAGER_ACTIONS: [&str; 5] = [ACTION_PROTECT, ACTION_LOCK_ANY, CMD_OPEN, CMD_LOCK, CMD_RESTORE];
/// The desktop app's verbs the file manager entries offer on a protected item. Change
/// password is in the app's main window, not in the right-click menus.
pub const PROTECTED_ITEM_VERBS: [&str; 3] = [CMD_OPEN, CMD_LOCK, CMD_RESTORE];
/// Prefix of the macOS uniform type identifiers. A placeholder until the bundle ID is chosen.
pub const UTI_PREFIX: &str = "app.lockwell";
/// The URL scheme of the macOS app. Its Finder extension sends `lockwell://<verb>?path=<path>`
/// with 1 of [`FINDER_VERBS`] (`native/macos-finder/LockwellMenu.swift`).
pub const MACOS_URL_SCHEME: &str = "lockwell";
/// The verbs the macOS Finder extension sends, the only ones a `lockwell://` request may use.
pub const FINDER_VERBS: [&str; 5] = [CMD_PROTECT_FOLDER, CMD_PROTECT_FILE, CMD_OPEN, CMD_LOCK, CMD_RESTORE];
/// The file in the macOS app folder (`~/Library/Application Support/Lockwell`) that lists
/// the unlocked items, as a JSON array of their paths. The controller keeps it up to date
/// ([`crate::menus`]), and the Finder extension reads it to offer Unlock or Lock.
pub const UNLOCKED_ITEMS_FILE: &str = "unlocked-items.json";

/// The right-click menu labels, the same on every platform that has them.
pub const LABEL_LOCK_FOLDER: &str = "Lock folder";
pub const LABEL_LOCK_FILE: &str = "Lock file";
pub const LABEL_UNLOCK: &str = "Unlock";
pub const LABEL_LOCK: &str = "Lock";
pub const LABEL_REMOVE_PROTECTION: &str = "Remove protection";
/// Windows only: an unlocked item's double-click action, in place of Unlock.
pub const LABEL_OPEN: &str = "Open";

/// Open (unlock, or show the existing unlocked view) a protected item.
pub const CMD_OPEN: &str = "open";
/// Lock a protected item now.
pub const CMD_LOCK: &str = "lock";
/// Change a protected item's password.
pub const CMD_CHANGE_PASSWORD: &str = "change-password";
/// Protect an ordinary folder.
pub const CMD_PROTECT_FOLDER: &str = "protect-folder";
/// Protect an ordinary file.
pub const CMD_PROTECT_FILE: &str = "protect-file";
/// Remove protection from a protected item (the desktop app's verb).
pub const CMD_RESTORE: &str = "restore";

/// One associated document type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentType {
    pub kind: ItemKind,
    /// Extension without the dot.
    pub extension: &'static str,
    /// Windows ProgID.
    pub prog_id: &'static str,
    /// Human readable type name.
    pub description: &'static str,
    /// MIME type (Linux shared MIME info, macOS tag specification, Windows Content Type).
    pub mime_type: &'static str,
    /// macOS uniform type identifier.
    pub uti: &'static str,
    /// Icon index inside the Windows launcher executable.
    pub windows_icon_index: u32,
    /// Icon file inside the macOS app bundle's Resources.
    pub macos_icon_file: &'static str,
}

/// The protected folder and protected file document types.
pub const DOCUMENT_TYPES: [DocumentType; 2] = [
    DocumentType {
        kind: ItemKind::Directory,
        extension: ItemKind::Directory.extension(),
        prog_id: "Lockwell.ProtectedFolder",
        description: "Lockwell protected folder",
        mime_type: "application/x-lockwell-folder",
        uti: "app.lockwell.protected-folder",
        windows_icon_index: 1,
        macos_icon_file: "ProtectedFolder.icns",
    },
    DocumentType {
        kind: ItemKind::File,
        extension: ItemKind::File.extension(),
        prog_id: "Lockwell.ProtectedFile",
        description: "Lockwell protected file",
        mime_type: "application/x-lockwell-file",
        uti: "app.lockwell.protected-file",
        windows_icon_index: 2,
        macos_icon_file: "ProtectedFile.icns",
    },
];

/// The document type for `kind`.
pub fn document_type(kind: ItemKind) -> &'static DocumentType {
    match kind {
        ItemKind::Directory => &DOCUMENT_TYPES[0],
        ItemKind::File => &DOCUMENT_TYPES[1],
    }
}

// ---------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------

/// Legacy context menu verb on ordinary folders.
pub const WINDOWS_FOLDER_VERB_KEY: &str = r"Directory\shell\Lockwell.Lock";
/// Legacy context menu verb on ordinary files.
pub const WINDOWS_FILE_VERB_KEY: &str = r"*\shell\Lockwell.LockFile";
/// Verb names on the ProgIDs. `open` is Unlock, shown on locked items.
pub const WINDOWS_LOCK_NOW_VERB: &str = "Lockwell.LockNow";
/// Older builds' Change password entry. Registering removes it with the rest of the ProgID.
pub const WINDOWS_CHANGE_PASSWORD_VERB: &str = "Lockwell.ChangePassword";
/// Legacy Explorer verb that removes protection from a protected folder or file.
pub const WINDOWS_REMOVE_PROTECTION_VERB: &str = "Lockwell.RemoveProtection";
/// Open, an unlocked item's double-click action in place of Unlock. Explorer makes 1 shown
/// entry the double-click action, so without it an unlocked item's would be Lock.
pub const WINDOWS_OPEN_UNLOCKED_VERB: &str = "Lockwell.Open";
/// The registry value that holds an entry's condition ([`windows_unlocked_query`]).
pub const WINDOWS_APPLIES_TO: &str = "AppliesTo";
/// An `AppliesTo` condition that no item meets: no path holds a `|`.
pub const WINDOWS_NO_ITEM_QUERY: &str = r#"System.ItemPathDisplay:="|""#;

/// Data of one registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryData {
    /// `REG_SZ`.
    String(String),
    /// `REG_NONE` with no bytes, as used for `OpenWithProgids` entries.
    Empty,
}

/// One registry value, relative to a registration root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    /// Key path below the root, `\` separated. The root is `HKCU\Software\Classes` for a
    /// real registration.
    pub key: String,
    /// Value name. `None` is the key's default value.
    pub name: Option<String>,
    pub data: RegistryData,
}

impl RegistryValue {
    fn string(key: impl Into<String>, name: Option<&str>, data: impl Into<String>) -> Self {
        Self { key: key.into(), name: name.map(str::to_owned), data: RegistryData::String(data.into()) }
    }

    fn empty(key: impl Into<String>, name: &str) -> Self {
        Self { key: key.into(), name: Some(name.to_owned()), data: RegistryData::Empty }
    }
}

/// Keys below the registration root that Lockwell owns completely and may delete with
/// everything inside them. The extension keys (`.lwfolder`, `.lwfile`) aren't in this
/// list: unregistering removes only Lockwell's own values from them.
pub fn windows_owned_trees() -> Vec<&'static str> {
    let mut trees: Vec<&'static str> = DOCUMENT_TYPES.iter().map(|d| d.prog_id).collect();
    trees.push(WINDOWS_FOLDER_VERB_KEY);
    trees.push(WINDOWS_FILE_VERB_KEY);
    trees
}

/// True for an absolute Windows path in `X:\` or `\\server\share\` form, judged on the
/// text so it gives the same answer on every platform.
fn is_windows_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = s.starts_with(r"\\") && !s.starts_with(r"\\?\") && !s.starts_with(r"\\.\") && s[2..].contains('\\');
    drive || unc
}

/// The launcher path as a quoted command line token, for example
/// `"C:\Program Files\Lockwell\lockwell.exe"`.
///
/// Refuses (`PATH_UNSAFE`) paths that aren't absolute drive or UNC paths, that don't end
/// in `.exe`, or that contain `"` (can't be quoted), `%` (the shell would expand `%1` and
/// friends inside it) or control characters.
pub fn quote_windows_exe(exe: &Path) -> LwResult<String> {
    let s = exe.to_str().ok_or_else(|| LwError::new(ErrorCode::PathUnsafe, "the launcher path isn't valid Unicode"))?;
    if !is_windows_absolute(s) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the launcher path must be an absolute drive or UNC path"));
    }
    if s.chars().any(|c| c == '"' || c == '%' || c.is_control()) {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            "the launcher path contains a quote, a percent sign or a control character",
        ));
    }
    if !s.to_ascii_lowercase().ends_with(".exe") {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the launcher must be an .exe file"));
    }
    Ok(format!("\"{s}\""))
}

/// Shell command for a verb: the quoted launcher, the subcommand, then `"%1"`.
fn windows_command(quoted_exe: &str, subcommand: &str) -> String {
    format!("{quoted_exe} {subcommand} \"%1\"")
}

/// Every value of an older build's per-user Windows registration, for the console launcher
/// at `exe`. Nothing registers it any more: tests use it to check that registering the
/// desktop app ([`windows_desktop_registration`]) replaces it.
///
/// Registers both ProgIDs with their type name, icon and verbs (Open, Lock now, Change
/// password), links the extensions to them (default value and `OpenWithProgids`), and adds
/// the legacy context menu verbs for ordinary folders and files. `UserChoice` is never
/// written.
pub fn windows_registration(exe: &Path) -> LwResult<Vec<RegistryValue>> {
    let q = quote_windows_exe(exe)?;
    let mut v = Vec::new();
    for d in &DOCUMENT_TYPES {
        let ext_key = format!(".{}", d.extension);
        v.push(RegistryValue::string(&ext_key, None, d.prog_id));
        v.push(RegistryValue::string(&ext_key, Some("Content Type"), d.mime_type));
        v.push(RegistryValue::empty(format!(r"{ext_key}\OpenWithProgids"), d.prog_id));

        let p = d.prog_id;
        v.push(RegistryValue::string(p, None, d.description));
        v.push(RegistryValue::string(p, Some("FriendlyTypeName"), d.description));
        v.push(RegistryValue::string(format!(r"{p}\DefaultIcon"), None, format!("{q},{}", d.windows_icon_index)));
        v.push(RegistryValue::string(format!(r"{p}\shell"), None, "open"));
        v.push(RegistryValue::string(format!(r"{p}\shell\open"), None, "Open"));
        v.push(RegistryValue::string(format!(r"{p}\shell\open\command"), None, windows_command(&q, CMD_OPEN)));
        v.push(RegistryValue::string(format!(r"{p}\shell\{WINDOWS_LOCK_NOW_VERB}"), None, "Lock now"));
        v.push(RegistryValue::string(
            format!(r"{p}\shell\{WINDOWS_LOCK_NOW_VERB}\command"),
            None,
            windows_command(&q, CMD_LOCK),
        ));
        v.push(RegistryValue::string(
            format!(r"{p}\shell\{WINDOWS_CHANGE_PASSWORD_VERB}"),
            None,
            "Change password\u{2026}",
        ));
        v.push(RegistryValue::string(
            format!(r"{p}\shell\{WINDOWS_CHANGE_PASSWORD_VERB}\command"),
            None,
            windows_command(&q, CMD_CHANGE_PASSWORD),
        ));
    }
    for (key, label, cmd) in [
        (WINDOWS_FOLDER_VERB_KEY, "Lock folder\u{2026}", CMD_PROTECT_FOLDER),
        (WINDOWS_FILE_VERB_KEY, "Lock file\u{2026}", CMD_PROTECT_FILE),
    ] {
        v.push(RegistryValue::string(key, None, label));
        v.push(RegistryValue::string(key, Some("Icon"), format!("{q},0")));
        // Multi-selection is off in the first release (plan section 9.1).
        v.push(RegistryValue::string(key, Some("MultiSelectModel"), "Single"));
        v.push(RegistryValue::string(format!(r"{key}\command"), None, windows_command(&q, cmd)));
    }
    v.push(RegistryValue::string(WINDOWS_FILE_VERB_KEY, Some("AppliesTo"), windows_not_a_launcher_query()));
    Ok(v)
}

/// The Advanced Query Syntax condition (`AppliesTo`, Windows 7 and later) that keeps "Lock
/// file" off protected items: their own entries are Unlock or Lock, and protecting a
/// launcher is refused anyway. `NOT System.FileExtension:=.lwfolder AND NOT …`, the form
/// Microsoft documents. The extension compares without case.
pub fn windows_not_a_launcher_query() -> String {
    DOCUMENT_TYPES
        .iter()
        .map(|d| format!("NOT System.FileExtension:=.{}", d.extension))
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Legacy Explorer registration for the desktop dialogs, for folders and single files.
///
/// Both document types (`.lwfolder` with `Lockwell.ProtectedFolder`, `.lwfile` with
/// `Lockwell.ProtectedFile`) get the desktop app's icon and these entries, each for 1
/// selected item and each with the app's icon:
///
/// * Unlock (`open`) on a locked item, its double-click action.
/// * Open ([`WINDOWS_OPEN_UNLOCKED_VERB`]) on an unlocked item, its double-click action, which
///   shows the unlocked view. Explorer makes 1 shown entry the double-click action, so
///   without it an unlocked item's would be Lock.
/// * Lock ([`WINDOWS_LOCK_NOW_VERB`]) on an unlocked item.
/// * Remove protection on both.
///
/// Registered, every item counts as locked: Open and Lock have a condition no item meets
/// ([`WINDOWS_NO_ITEM_QUERY`]). The controller then names the unlocked items in the
/// conditions ([`crate::registry::show_unlocked`]). Ordinary folders get "Lock folder" and
/// ordinary files "Lock file". Every command runs the desktop app at `exe` with the verb and
/// `"%1"`. `UserChoice` is never written.
pub fn windows_desktop_registration(exe: &Path) -> LwResult<Vec<RegistryValue>> {
    let quoted = quote_windows_exe(exe)?;
    let icon = format!("{quoted},0");
    let mut v = Vec::new();
    for d in &DOCUMENT_TYPES {
        let ext_key = format!(".{}", d.extension);
        v.push(RegistryValue::string(&ext_key, None, d.prog_id));
        v.push(RegistryValue::string(&ext_key, Some("Content Type"), d.mime_type));
        v.push(RegistryValue::empty(format!(r"{ext_key}\OpenWithProgids"), d.prog_id));

        let p = d.prog_id;
        v.push(RegistryValue::string(p, None, d.description));
        v.push(RegistryValue::string(p, Some("FriendlyTypeName"), d.description));
        v.push(RegistryValue::string(format!(r"{p}\DefaultIcon"), None, &icon));
        // The double-click action is the first of these that the item gets.
        v.push(RegistryValue::string(format!(r"{p}\shell"), None, format!("open,{WINDOWS_OPEN_UNLOCKED_VERB}")));
        for (verb, label, command, unlocked_only) in [
            ("open", LABEL_UNLOCK, CMD_OPEN, false),
            (WINDOWS_OPEN_UNLOCKED_VERB, LABEL_OPEN, CMD_OPEN, true),
            (WINDOWS_LOCK_NOW_VERB, LABEL_LOCK, CMD_LOCK, true),
            (WINDOWS_REMOVE_PROTECTION_VERB, LABEL_REMOVE_PROTECTION, CMD_RESTORE, false),
        ] {
            let key = format!(r"{p}\shell\{verb}");
            v.push(RegistryValue::string(&key, None, label));
            v.push(RegistryValue::string(&key, Some("Icon"), &icon));
            v.push(RegistryValue::string(&key, Some("MultiSelectModel"), "Single"));
            if unlocked_only {
                v.push(RegistryValue::string(&key, Some(WINDOWS_APPLIES_TO), WINDOWS_NO_ITEM_QUERY));
            }
            v.push(RegistryValue::string(format!(r"{key}\command"), None, windows_command(&quoted, command)));
        }
    }
    for (key, label, command) in [
        (WINDOWS_FOLDER_VERB_KEY, LABEL_LOCK_FOLDER, CMD_PROTECT_FOLDER),
        (WINDOWS_FILE_VERB_KEY, LABEL_LOCK_FILE, CMD_PROTECT_FILE),
    ] {
        v.push(RegistryValue::string(key, None, label));
        v.push(RegistryValue::string(key, Some("Icon"), &icon));
        // Multi-selection is off in the first release (plan section 9.1).
        v.push(RegistryValue::string(key, Some("MultiSelectModel"), "Single"));
        v.push(RegistryValue::string(format!(r"{key}\command"), None, windows_command(&quoted, command)));
    }
    v.push(RegistryValue::string(WINDOWS_FILE_VERB_KEY, Some(WINDOWS_APPLIES_TO), windows_not_a_launcher_query()));
    Ok(v)
}

/// The `AppliesTo` condition (Advanced Query Syntax) that the protected items at `items`
/// meet and no other item does: `System.ItemPathDisplay:="<path>" OR …`, which compares
/// without case. [`WINDOWS_NO_ITEM_QUERY`] when there's none. A path that can't be in the
/// condition ([`windows_display_path`]) is left out: that item keeps Unlock, which shows its
/// unlocked view.
pub fn windows_unlocked_query(items: &[std::path::PathBuf]) -> String {
    let parts: Vec<String> = items
        .iter()
        .filter_map(|item| windows_display_path(item))
        .map(|path| format!(r#"System.ItemPathDisplay:="{path}""#))
        .collect();
    if parts.is_empty() {
        WINDOWS_NO_ITEM_QUERY.to_owned()
    } else {
        parts.join(" OR ")
    }
}

/// `path` as Explorer shows it, without a `\\?\` or `\\?\UNC\` prefix. `None` for a path
/// that isn't an absolute drive or UNC path, isn't valid Unicode, or holds a `"` or a
/// control character, which a quoted query value can't hold.
fn windows_display_path(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    let s = match s.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => s.strip_prefix(r"\\?\").unwrap_or(s).to_owned(),
    };
    (is_windows_absolute(&s) && !s.chars().any(|c| c == '"' || c.is_control())).then_some(s)
}

// ---------------------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------------------

/// The Linux desktop entry of a package (`packaging/linux/lockwell.desktop`), which runs
/// the desktop app from `PATH`. `%f` passes the path as 1 argument without a shell. The
/// desktop app opens a single path argument, and shows its main window without one, so the
/// same entry serves a double-click and the app menu.
pub fn linux_desktop_entry() -> String {
    linux_desktop_entry_with(LINUX_EXEC_NAME, LINUX_EXEC_NAME)
}

/// The desktop entry for a desktop app at the absolute path `exe`, for a per-user
/// registration. `PATH_UNSAFE` for a path [`quote_desktop_exec`] refuses.
pub fn linux_desktop_entry_for(exe: &Path) -> LwResult<String> {
    let quoted = quote_desktop_exec(exe)?;
    // TryExec takes the path as it is: it's a plain string, not a command line.
    Ok(linux_desktop_entry_with(&quoted, exe.to_str().unwrap_or_default()))
}

/// An absolute program path as an `Exec` token of a desktop entry, in double quotes.
///
/// Refuses (`PATH_UNSAFE`) paths that aren't absolute or valid Unicode, and paths with `"`,
/// `` ` ``, `$` or `\` (which the desktop entry spec makes escape twice), `%` (field codes)
/// or control characters. Install locations don't need any of them.
pub fn quote_desktop_exec(exe: &Path) -> LwResult<String> {
    let s = exe.to_str().ok_or_else(|| LwError::new(ErrorCode::PathUnsafe, "the program path isn't valid Unicode"))?;
    if !s.starts_with('/') {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the program path must be absolute"));
    }
    if s.chars().any(|c| matches!(c, '"' | '`' | '$' | '\\' | '%') || c.is_control()) {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            "the program path contains a quote, a backtick, a dollar sign, a backslash, a percent sign or a control character",
        ));
    }
    Ok(format!("\"{s}\""))
}

fn linux_desktop_entry_with(exec: &str, try_exec: &str) -> String {
    let mime: String = DOCUMENT_TYPES.iter().map(|d| format!("{};", d.mime_type)).collect();
    let mut s = String::new();
    s.push_str("[Desktop Entry]\n");
    s.push_str("Type=Application\n");
    s.push_str("Version=1.5\n");
    let _ = writeln!(s, "Name={APP_NAME}");
    s.push_str("GenericName=Protected folder and file opener\n");
    s.push_str("Comment=Unlock and open password protected folders and files\n");
    let _ = writeln!(s, "Exec={exec} %f");
    let _ = writeln!(s, "TryExec={try_exec}");
    let _ = writeln!(s, "Icon={LINUX_ICON_NAME}");
    s.push_str("Terminal=false\n");
    s.push_str("Categories=Utility;FileTools;\n");
    s.push_str("Keywords=encrypt;password;lock;protect;folder;file;\n");
    let _ = writeln!(s, "MimeType={mime}");
    s
}

/// The shared MIME info package (`packaging/linux/lockwell-mime.xml`). Globs are matched
/// without case, like [`ItemKind::from_extension`].
pub fn linux_mime_xml() -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    s.push_str("<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n");
    for d in &DOCUMENT_TYPES {
        let _ = writeln!(s, "  <mime-type type=\"{}\">", xml_escape(d.mime_type));
        let _ = writeln!(s, "    <comment>{}</comment>", xml_escape(d.description));
        let _ = writeln!(s, "    <glob pattern=\"*.{}\"/>", xml_escape(d.extension));
        s.push_str("  </mime-type>\n");
    }
    s.push_str("</mime-info>\n");
    s
}

/// `*.lwfolder | *.lwfile` in any case, like [`ItemKind::from_extension`], as a shell `case`
/// pattern: `*.[lL][wW]...` for each letter.
fn launcher_case_pattern() -> String {
    let mut patterns = String::new();
    for d in &DOCUMENT_TYPES {
        let glob: String = d
            .extension
            .chars()
            .map(|c| {
                if c.is_ascii_alphabetic() {
                    format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
                } else {
                    c.to_string()
                }
            })
            .collect();
        if !patterns.is_empty() {
            patterns.push_str(" | ");
        }
        let _ = write!(patterns, "*.{glob}");
    }
    patterns
}

/// `text` in single quotes for a shell, any character allowed.
fn shell_single_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The script every Linux file manager entry runs: `<script> <action> <item>`, with 1 of
/// [`FILE_MANAGER_ACTIONS`]. It runs the desktop app at the absolute path `exe` with the
/// verb for the item:
///
/// * [`ACTION_PROTECT`]: a folder gets [`CMD_PROTECT_FOLDER`], any other file
///   [`CMD_PROTECT_FILE`]. A protected item (a `.lwfolder` or `.lwfile` file) is refused.
/// * [`ACTION_LOCK_ANY`]: like [`ACTION_PROTECT`], but a protected item gets [`CMD_LOCK`].
/// * The other actions: only a protected item, which gets that verb.
///
/// No item (a remote location Nautilus or Nemo opened itself passes none), more than 1
/// (multi-selection isn't supported, plan section 9.1), a missing item and an item of the
/// wrong kind each show a message that says why: with zenity, kdialog or notify-send,
/// whichever is installed, or else as the desktop app's page for a request it can't use. A
/// relative name (Nautilus passes those) is taken in the current folder.
///
/// The item is passed on as 1 quoted argument, after a `/`, and never built into a command.
/// The messages hold no part of it. `PATH_UNSAFE` for a path [`quote_desktop_exec`] refuses.
pub fn file_manager_action_script(exe: &Path) -> LwResult<String> {
    quote_desktop_exec(exe)?;
    let app = shell_single_quote(exe.to_str().unwrap_or_default());
    let launchers = launcher_case_pattern();
    let protected = PROTECTED_ITEM_VERBS.join("|");
    Ok(format!(
        r#"#!/bin/sh
# Lockwell's entries in Nautilus, Dolphin and Nemo run this. Written by "lockwell register-shell",
# removed by "lockwell unregister-shell".
# Usage: <this script> {actions} ITEM
app={app}
action="$1"
[ "$#" -gt 0 ] && shift
# Say why nothing else happens: in a dialog when a tool for one is installed, else in the
# app's own page for a request it can't use.
fail() {{
  if command -v zenity >/dev/null 2>&1; then
    zenity --error --title=Lockwell --text="$1"
  elif command -v kdialog >/dev/null 2>&1; then
    kdialog --title Lockwell --error "$1"
  elif command -v notify-send >/dev/null 2>&1; then
    notify-send --icon=lockwell Lockwell "$1"
  else
    exec "$app" invalid-request "$action"
  fi
  exit 0
}}
if [ "$#" -eq 0 ]; then
  fail "Lockwell got no item. It works on folders and files on this computer or on a share mounted as a folder, not in a remote location the file manager opened itself."
fi
if [ "$#" -gt 1 ]; then
  fail "Lockwell works on 1 item at a time. Select 1 folder or file and try again."
fi
case "$1" in
  /*) item="$1" ;;
  *) item="$PWD/$1" ;;
esac
if [ ! -e "$item" ]; then
  fail "The selected item wasn't found. It may have been moved or renamed."
fi
launcher=
if [ ! -d "$item" ]; then
  case "$item" in
    {launchers}) launcher=yes ;;
  esac
fi
case "$action" in
  {protect})
    if [ -n "$launcher" ]; then
      fail "This item is already protected by Lockwell. To open it, choose Unlock. To lock it again after unlocking, choose Lock."
    fi
    if [ -d "$item" ]; then verb={protect_folder}; else verb={protect_file}; fi ;;
  {lock_any})
    if [ -n "$launcher" ]; then verb={lock}
    elif [ -d "$item" ]; then verb={protect_folder}
    else verb={protect_file}; fi ;;
  {protected})
    if [ -z "$launcher" ]; then
      fail "Unlock, Lock and Remove protection work on an item Lockwell protects, a .lwfolder or .lwfile file. To protect this folder or file, choose Lock."
    fi
    verb="$action" ;;
  *)
    fail "Lockwell got a request it doesn't know." ;;
esac
exec "$app" "$verb" "$item"
"#,
        actions = FILE_MANAGER_ACTIONS.join("|"),
        protect = ACTION_PROTECT,
        lock_any = ACTION_LOCK_ANY,
        lock = CMD_LOCK,
        protect_folder = CMD_PROTECT_FOLDER,
        protect_file = CMD_PROTECT_FILE,
    ))
}

/// A Nautilus script ([`NAUTILUS_SCRIPTS`]): it runs the [`file_manager_action_script`] at
/// the absolute path `helper` with `action` and the selection as it is. The path is in single
/// quotes, so any character works. `PATH_UNSAFE` for a relative or non-Unicode path.
pub fn nautilus_script(name: &str, helper: &Path, action: &str) -> LwResult<String> {
    let text = helper
        .to_str()
        .filter(|_| helper.is_absolute())
        .ok_or_else(|| LwError::new(ErrorCode::PathUnsafe, "the script's path must be absolute and valid Unicode"))?;
    let helper = shell_single_quote(text);
    Ok(format!(
        "#!/bin/sh\n# {name}: Nautilus, right-click, Scripts. Written by \"lockwell register-shell\", removed by \
         \"lockwell unregister-shell\".\nexec {helper} {action} \"$@\"\n"
    ))
}

/// The verbs Dolphin and Nemo show on a protected item, with their labels: the Windows
/// Explorer and Finder ones. Dolphin and Nemo can't tell a locked item from an unlocked one,
/// so they show Unlock and Lock on both. Unlock on an unlocked item shows its unlocked view.
const PROTECTED_ITEM_ENTRIES: [(&str, &str, &str); 3] = [
    (CMD_OPEN, LABEL_UNLOCK, "lockwellUnlock"),
    (CMD_LOCK, LABEL_LOCK, "lockwellLock"),
    (CMD_RESTORE, LABEL_REMOVE_PROTECTION, "lockwellRemoveProtection"),
];

/// Dolphin's service menus (KDE, KIO 5.85 and later), as `(file name, contents)` for
/// `$XDG_DATA_HOME/kio/servicemenus`. Each runs the [`file_manager_action_script`] at the
/// absolute path `helper`, and has the app's icon:
///
/// * folders get "Lock folder" (`inode/directory`),
/// * other files "Lock file" (`application/octet-stream`, which KIO matches for every
///   file, with the 2 protected item types excluded through `ExcludeServiceTypes`),
/// * protected items Unlock, Lock and Remove protection.
///
/// Only for local items (`X-KDE-Protocols=file`) and 1 at a time (`X-KDE-MaxNumberOfUrls`).
/// KIO needs these files to be executable. `PATH_UNSAFE` for a path [`quote_desktop_exec`]
/// refuses.
pub fn dolphin_service_menus(helper: &Path) -> LwResult<Vec<(&'static str, String)>> {
    let exec = quote_desktop_exec(helper)?;
    let launcher_types: Vec<&str> = DOCUMENT_TYPES.iter().map(|d| d.mime_type).collect();
    let menu = |mime: &str, exclude: Option<String>, actions: &[(&str, &str, &str)]| {
        let mut s = String::new();
        s.push_str("[Desktop Entry]\nType=Service\n");
        let _ = writeln!(s, "MimeType={mime}");
        if let Some(exclude) = exclude {
            let _ = writeln!(s, "ExcludeServiceTypes={exclude}");
        }
        let ids: Vec<&str> = actions.iter().map(|(_, _, id)| *id).collect();
        let _ = writeln!(s, "Actions={};", ids.join(";"));
        s.push_str("X-KDE-Protocols=file\nX-KDE-MaxNumberOfUrls=1\n");
        for (action, label, id) in actions {
            let _ =
                write!(s, "\n[Desktop Action {id}]\nName={label}\nIcon={LINUX_ICON_NAME}\nExec={exec} {action} %F\n");
        }
        s
    };
    let item_types: String = launcher_types.iter().map(|t| format!("{t};")).collect();
    Ok(vec![
        (
            "lockwell-folder.desktop",
            menu("inode/directory;", None, &[(ACTION_PROTECT, LABEL_LOCK_FOLDER, "lockwellLockFolder")]),
        ),
        (
            "lockwell-file.desktop",
            menu(
                "application/octet-stream;",
                Some(launcher_types.join(",")),
                &[(ACTION_PROTECT, LABEL_LOCK_FILE, "lockwellLockFile")],
            ),
        ),
        ("lockwell-item.desktop", menu(&item_types, None, &PROTECTED_ITEM_ENTRIES)),
    ])
}

/// Nemo's actions (Cinnamon), as `(file name, contents)` for `$XDG_DATA_HOME/nemo/actions`:
/// "Lock folder" on folders, "Lock file" on other files, and Unlock, Lock and Remove
/// protection on protected items, each for 1 selected item and with the app's icon. Each
/// runs the [`file_manager_action_script`] at the absolute path `helper`. Nemo can't leave
/// the protected item types out of "Lock file", so the script refuses them with a message.
/// Nemo splits `Exec` into arguments itself, without a shell, and escapes each path.
/// `PATH_UNSAFE` for a path [`quote_desktop_exec`] refuses.
pub fn nemo_actions(helper: &Path) -> LwResult<Vec<(&'static str, String)>> {
    let exec = quote_desktop_exec(helper)?;
    let item_types: String = DOCUMENT_TYPES.iter().map(|d| format!("{};", d.mime_type)).collect();
    let action = |label: &str, verb: &str, selects: &str| {
        format!(
            "[Nemo Action]\nName={label}\nComment=Lockwell\nExec={exec} {verb} %F\nIcon-Name={LINUX_ICON_NAME}\nSelection=s\n{selects}\n"
        )
    };
    let mut out = vec![
        ("lockwell-lock-folder.nemo_action", action(LABEL_LOCK_FOLDER, ACTION_PROTECT, "Extensions=dir;")),
        ("lockwell-lock-file.nemo_action", action(LABEL_LOCK_FILE, ACTION_PROTECT, "Extensions=nodirs;")),
    ];
    for (file, (verb, label, _)) in
        ["lockwell-unlock.nemo_action", "lockwell-lock-now.nemo_action", "lockwell-remove-protection.nemo_action"]
            .into_iter()
            .zip(PROTECTED_ITEM_ENTRIES)
    {
        out.push((file, action(label, verb, &format!("Mimetypes={item_types}"))));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------------------

/// A property list holding `CFBundleDocumentTypes` and `UTExportedTypeDeclarations`, to be
/// merged into the app's `Info.plist` (`packaging/macos/Info.plist.fragment.xml`). Both
/// types conform to `public.data` and are regular files, not packages (plan section 9.2).
pub fn macos_info_plist_fragment() -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    s.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    s.push_str("<plist version=\"1.0\">\n<dict>\n");
    s.push_str("\t<key>CFBundleDocumentTypes</key>\n\t<array>\n");
    for d in &DOCUMENT_TYPES {
        s.push_str("\t\t<dict>\n");
        plist_string(&mut s, 3, "CFBundleTypeIconFile", d.macos_icon_file);
        plist_string(&mut s, 3, "CFBundleTypeName", d.description);
        plist_string(&mut s, 3, "CFBundleTypeRole", "Viewer");
        plist_string(&mut s, 3, "LSHandlerRank", "Owner");
        plist_array(&mut s, 3, "LSItemContentTypes", &[d.uti]);
        s.push_str("\t\t\t<key>LSTypeIsPackage</key>\n\t\t\t<false/>\n");
        s.push_str("\t\t</dict>\n");
    }
    s.push_str("\t</array>\n");
    s.push_str("\t<key>UTExportedTypeDeclarations</key>\n\t<array>\n");
    for d in &DOCUMENT_TYPES {
        s.push_str("\t\t<dict>\n");
        plist_array(&mut s, 3, "UTTypeConformsTo", &["public.data"]);
        plist_string(&mut s, 3, "UTTypeDescription", d.description);
        plist_string(&mut s, 3, "UTTypeIconFile", d.macos_icon_file);
        plist_string(&mut s, 3, "UTTypeIdentifier", d.uti);
        s.push_str("\t\t\t<key>UTTypeTagSpecification</key>\n\t\t\t<dict>\n");
        plist_array(&mut s, 4, "public.filename-extension", &[d.extension]);
        plist_array(&mut s, 4, "public.mime-type", &[d.mime_type]);
        s.push_str("\t\t\t</dict>\n");
        s.push_str("\t\t</dict>\n");
    }
    s.push_str("\t</array>\n");
    s.push_str("\t<key>CFBundleURLTypes</key>\n\t<array>\n\t\t<dict>\n");
    plist_string(&mut s, 3, "CFBundleURLName", &format!("{UTI_PREFIX}.request"));
    plist_array(&mut s, 3, "CFBundleURLSchemes", &[MACOS_URL_SCHEME]);
    s.push_str("\t\t</dict>\n\t</array>\n");
    s.push_str("</dict>\n</plist>\n");
    s
}

fn plist_string(s: &mut String, depth: usize, key: &str, value: &str) {
    let tabs = "\t".repeat(depth);
    let _ = writeln!(s, "{tabs}<key>{}</key>", xml_escape(key));
    let _ = writeln!(s, "{tabs}<string>{}</string>", xml_escape(value));
}

fn plist_array(s: &mut String, depth: usize, key: &str, values: &[&str]) {
    let tabs = "\t".repeat(depth);
    let _ = writeln!(s, "{tabs}<key>{}</key>", xml_escape(key));
    let _ = writeln!(s, "{tabs}<array>");
    for v in values {
        let _ = writeln!(s, "{tabs}\t<string>{}</string>", xml_escape(v));
    }
    let _ = writeln!(s, "{tabs}</array>");
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const EXE: &str = r"C:\Program Files\Lockwell\lockwell.exe";

    fn packaging(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("packaging").join(rel)
    }

    fn read_lf(path: &Path) -> String {
        std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("{} missing ({e}). Run the ignored regenerate test.", path.display()))
            .replace("\r\n", "\n")
    }

    fn find<'a>(values: &'a [RegistryValue], key: &str, name: Option<&str>) -> &'a RegistryData {
        &values
            .iter()
            .find(|v| v.key == key && v.name.as_deref() == name)
            .unwrap_or_else(|| panic!("missing {key} {name:?}"))
            .data
    }

    #[test]
    fn document_types_match_core_kinds() {
        for d in &DOCUMENT_TYPES {
            assert_eq!(ItemKind::from_extension(d.extension), Some(d.kind));
            assert_eq!(document_type(d.kind), d);
            assert!(d.uti.starts_with(UTI_PREFIX));
        }
    }

    #[test]
    fn exe_quoting() {
        assert_eq!(quote_windows_exe(Path::new(EXE)).unwrap(), format!("\"{EXE}\""));
        assert!(quote_windows_exe(Path::new(r"\\server\apps\Lockwell\lockwell.exe")).is_ok());
        for bad in [
            r"lockwell.exe",
            r"Program Files\lockwell.exe",
            r"C:lockwell.exe",
            r"C:\100%1\lockwell.exe",
            r"C:\%SystemRoot%\lockwell.exe",
            "C:\\bad\"quote\\lockwell.exe",
            "C:\\new\nline\\lockwell.exe",
            r"C:\Lockwell\lockwell.bat",
            r"\\?\C:\Lockwell\lockwell.exe",
            r"\\.\C:\lockwell.exe",
            r"\\server",
        ] {
            let err = quote_windows_exe(Path::new(bad)).unwrap_err();
            assert_eq!(err.code, ErrorCode::PathUnsafe, "{bad:?}");
        }
    }

    #[test]
    fn registration_values() {
        let v = windows_registration(Path::new(EXE)).unwrap();
        let q = format!("\"{EXE}\"");
        let s = |t: &str| RegistryData::String(t.to_owned());

        assert_eq!(find(&v, ".lwfolder", None), &s("Lockwell.ProtectedFolder"));
        assert_eq!(find(&v, ".lwfile", None), &s("Lockwell.ProtectedFile"));
        assert_eq!(find(&v, r".lwfolder\OpenWithProgids", Some("Lockwell.ProtectedFolder")), &RegistryData::Empty);
        assert_eq!(find(&v, r".lwfile\OpenWithProgids", Some("Lockwell.ProtectedFile")), &RegistryData::Empty);
        assert_eq!(find(&v, ".lwfolder", Some("Content Type")), &s("application/x-lockwell-folder"));
        assert_eq!(find(&v, "Lockwell.ProtectedFolder", Some("FriendlyTypeName")), &s("Lockwell protected folder"));
        assert_eq!(find(&v, r"Lockwell.ProtectedFolder\DefaultIcon", None), &s(&format!("{q},1")));
        assert_eq!(find(&v, r"Lockwell.ProtectedFile\DefaultIcon", None), &s(&format!("{q},2")));
        assert_eq!(
            find(&v, r"Lockwell.ProtectedFolder\shell\open\command", None),
            &s(r#""C:\Program Files\Lockwell\lockwell.exe" open "%1""#)
        );
        assert_eq!(
            find(&v, r"Lockwell.ProtectedFile\shell\Lockwell.LockNow\command", None),
            &s(r#""C:\Program Files\Lockwell\lockwell.exe" lock "%1""#)
        );
        assert_eq!(
            find(&v, r"Lockwell.ProtectedFolder\shell\Lockwell.ChangePassword\command", None),
            &s(r#""C:\Program Files\Lockwell\lockwell.exe" change-password "%1""#)
        );
        assert_eq!(find(&v, r"Directory\shell\Lockwell.Lock", None), &s("Lock folder\u{2026}"));
        assert_eq!(
            find(&v, r"Directory\shell\Lockwell.Lock\command", None),
            &s(r#""C:\Program Files\Lockwell\lockwell.exe" protect-folder "%1""#)
        );
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", None), &s("Lock file\u{2026}"));
        assert_eq!(
            find(&v, r"*\shell\Lockwell.LockFile\command", None),
            &s(r#""C:\Program Files\Lockwell\lockwell.exe" protect-file "%1""#)
        );
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", Some("MultiSelectModel")), &s("Single"));
        // Protected items never get "Lock file…": their verbs are Unlock and Lock now.
        assert_eq!(
            find(&v, r"*\shell\Lockwell.LockFile", Some("AppliesTo")),
            &s("NOT System.FileExtension:=.lwfolder AND NOT System.FileExtension:=.lwfile")
        );
        assert!(
            v.iter().all(|value| value.key != WINDOWS_FOLDER_VERB_KEY || value.name.as_deref() != Some("AppliesTo"))
        );

        for value in &v {
            assert!(!value.key.to_lowercase().contains("userchoice"), "UserChoice must never be written");
            assert!(!value.key.starts_with('\\') && !value.key.ends_with('\\') && !value.key.contains(r"\\"));
            let owned_tree =
                windows_owned_trees().iter().any(|t| value.key == *t || value.key.starts_with(&format!("{t}\\")));
            let ext_key = [".lwfolder", ".lwfile"].iter().any(|ext| value.key.starts_with(ext));
            assert!(owned_tree || ext_key, "{} is outside Lockwell's keys", value.key);
            if let RegistryData::String(data) = &value.data
                && data.contains("%1")
            {
                assert!(data.ends_with(" \"%1\""), "{data}");
                assert!(data.starts_with(&q), "{data}");
            }
        }
        // No duplicate (key, name) pairs.
        let mut seen = std::collections::HashSet::new();
        for value in &v {
            assert!(seen.insert((value.key.to_lowercase(), value.name.clone())), "duplicate {value:?}");
        }
    }

    #[test]
    fn desktop_entry_content() {
        let d = linux_desktop_entry();
        assert!(d.starts_with("[Desktop Entry]\n"));
        assert!(d.contains("\nType=Application\n"));
        assert!(d.contains("\nExec=lockwell-desktop %f\n"));
        assert!(d.contains("\nTryExec=lockwell-desktop\n"));
        assert!(d.contains("\nIcon=lockwell\n"));
        assert!(d.contains("\nMimeType=application/x-lockwell-folder;application/x-lockwell-file;\n"));
        assert!(d.contains("\nTerminal=false\n"));
        assert!(!d.contains("%F") && !d.contains("%u") && !d.contains("%U"), "single path argument only");
    }

    #[test]
    fn a_per_user_desktop_entry_runs_the_quoted_program() {
        let d = linux_desktop_entry_for(Path::new("/home/sam/Lockwell apps/lockwell-desktop")).unwrap();
        assert!(d.contains("\nExec=\"/home/sam/Lockwell apps/lockwell-desktop\" %f\n"), "{d}");
        assert!(d.contains("\nTryExec=/home/sam/Lockwell apps/lockwell-desktop\n"), "{d}");
        for bad in ["relative/lockwell-desktop", "/a\"b", "/a`b", "/a$b", "/a\\b", "/a%fb", "/a\nb"] {
            assert_eq!(quote_desktop_exec(Path::new(bad)).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
            assert!(file_manager_action_script(Path::new(bad)).is_err(), "{bad}");
            assert!(dolphin_service_menus(Path::new(bad)).is_err(), "{bad}");
            assert!(nemo_actions(Path::new(bad)).is_err(), "{bad}");
        }
    }

    /// The script every Linux file manager entry runs passes the item as 1 quoted argument
    /// and never builds a command from it.
    #[test]
    fn the_file_manager_script_passes_the_item_as_1_argument() {
        let script = file_manager_action_script(Path::new("/opt/Sam's apps/lockwell-desktop")).unwrap();
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("\napp='/opt/Sam'\\''s apps/lockwell-desktop'\n"), "{script}");
        assert!(
            script.contains("*.[lL][wW][fF][oO][lL][dD][eE][rR] | *.[lL][wW][fF][iI][lL][eE]) launcher=yes ;;"),
            "{script}"
        );
        assert!(script.contains("verb=protect-folder; else verb=protect-file;"), "{script}");
        assert!(script.contains("\n  open|lock|restore)\n"), "{script}");
        assert!(script.contains("\n  lock-any)\n    if [ -n \"$launcher\" ]; then verb=lock\n"), "{script}");
        assert!(script.ends_with("exec \"$app\" \"$verb\" \"$item\"\n"), "{script}");
        // Every expansion of the selection is quoted.
        for unquoted in [" $1", "=$1", " $item", "=$item", "$@"] {
            assert!(!script.contains(unquoted), "{unquoted} in {script}");
        }
        // The messages follow the writing rules and hold nothing of the item.
        let messages: Vec<&str> = script
            .lines()
            .filter_map(|line| line.split_once("fail \"")?.1.split_once('"').map(|(message, _)| message))
            .collect();
        assert_eq!(messages.len(), 6, "{messages:?}");
        for message in messages {
            assert!(!message.contains('$') && !message.contains(';') && !message.contains('\u{2014}'), "{message}");
        }
    }

    /// Runs the script with a stand-in for the desktop app that writes down its arguments:
    /// each kind of item gets its verb, and everything else a message instead of silence.
    #[cfg(unix)]
    #[test]
    fn the_file_manager_script_sends_each_item_its_verb() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let out = root.join("out");
        let executable = |path: &Path, text: &str| {
            std::fs::write(path, text).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let app = root.join("lockwell-desktop");
        executable(&app, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$LOCKWELL_TEST_OUT\"\n");
        let helper = root.join("file-manager-action");
        executable(&helper, &file_manager_action_script(&app).unwrap());
        let (bin, tools) = (root.join("bin"), root.join("tools"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&tools).unwrap();
        executable(&tools.join("notify-send"), "#!/bin/sh\nprintf 'notify %s\\n' \"$@\" > \"$LOCKWELL_TEST_OUT\"\n");
        let work = root.join("work");
        std::fs::create_dir_all(work.join("Finance")).unwrap();
        std::fs::create_dir_all(work.join("Odd.lwfolder")).unwrap();
        for file in ["Tax return.pdf", "Taxes.LWFOLDER", "Scan.pdf.lwfile", "-rf", "$(touch pwned).txt"] {
            std::fs::write(work.join(file), b"").unwrap();
        }
        let run = |path: &Path, args: &[&str]| -> String {
            let _ = std::fs::remove_file(&out);
            let status = std::process::Command::new(&helper)
                .args(args)
                .current_dir(&work)
                .env_clear()
                .env("PATH", path)
                .env("LOCKWELL_TEST_OUT", &out)
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
            std::fs::read_to_string(&out).unwrap_or_default()
        };
        let sent = |verb: &str, item: &Path| format!("{verb}\n{}\n", item.display());
        let refused = |action: &str| format!("invalid-request\n{action}\n");
        for (args, expected) in [
            (vec!["protect", "Finance"], sent("protect-folder", &work.join("Finance"))),
            (vec!["protect", "Tax return.pdf"], sent("protect-file", &work.join("Tax return.pdf"))),
            (vec!["protect", work.join("Finance").to_str().unwrap()], sent("protect-folder", &work.join("Finance"))),
            // A folder named like a protected item is a folder.
            (vec!["protect", "Odd.lwfolder"], sent("protect-folder", &work.join("Odd.lwfolder"))),
            (vec!["protect", "-rf"], sent("protect-file", &work.join("-rf"))),
            (vec!["protect", "$(touch pwned).txt"], sent("protect-file", &work.join("$(touch pwned).txt"))),
            (vec!["open", "Taxes.LWFOLDER"], sent("open", &work.join("Taxes.LWFOLDER"))),
            (vec!["lock", "Scan.pdf.lwfile"], sent("lock", &work.join("Scan.pdf.lwfile"))),
            (vec!["restore", "Scan.pdf.lwfile"], sent("restore", &work.join("Scan.pdf.lwfile"))),
            // Lock with Lockwell: a protected item is locked, anything else protected.
            (vec!["lock-any", "Taxes.LWFOLDER"], sent("lock", &work.join("Taxes.LWFOLDER"))),
            (vec!["lock-any", "Finance"], sent("protect-folder", &work.join("Finance"))),
            (vec!["lock-any", "Odd.lwfolder"], sent("protect-folder", &work.join("Odd.lwfolder"))),
            (vec!["lock-any", "Tax return.pdf"], sent("protect-file", &work.join("Tax return.pdf"))),
            // Refused: a protected item to protect, a plain item to unlock, 0 or 2 items, a
            // missing item, an unknown action. Without a dialog tool the app says so.
            (vec!["protect", "Scan.pdf.lwfile"], refused("protect")),
            (vec!["open", "Finance"], refused("open")),
            (vec!["lock", "Tax return.pdf"], refused("lock")),
            (vec!["lock"], refused("lock")),
            (vec!["protect", "Finance", "Tax return.pdf"], refused("protect")),
            (vec!["open", "Gone.lwfolder"], refused("open")),
            (vec!["format", "Finance"], refused("format")),
            (vec!["change-password", "Taxes.LWFOLDER"], refused("change-password")),
            (vec!["lock-any", "Gone.lwfolder"], refused("lock-any")),
        ] {
            assert_eq!(run(&bin, &args), expected, "{args:?}");
        }
        assert!(!work.join("pwned").exists() && !root.join("pwned").exists(), "a name is never run");
        // With a dialog tool, the message shows there and the app isn't started.
        let shown = run(&tools, &["protect", "Finance", "Tax return.pdf"]);
        assert_eq!(
            shown,
            "notify --icon=lockwell\nnotify Lockwell\nnotify Lockwell works on 1 item at a time. Select 1 folder or file and try again.\n"
        );
        let shown = run(&tools, &["lock"]);
        assert!(shown.contains("Lockwell got no item."), "{shown}");
    }

    /// Nautilus is Linux only, and `/home/…` isn't absolute on Windows.
    #[cfg(unix)]
    #[test]
    fn nautilus_scripts_run_the_action_script() {
        let helper = Path::new("/home/sam's/.local/share/lockwell/file-manager-action");
        let script = nautilus_script("Unlock with Lockwell", helper, CMD_OPEN).unwrap();
        assert!(script.starts_with("#!/bin/sh\n# Unlock with Lockwell: Nautilus"), "{script}");
        assert!(
            script.ends_with("\nexec '/home/sam'\\''s/.local/share/lockwell/file-manager-action' open \"$@\"\n"),
            "{script}"
        );
        assert!(nautilus_script("x", Path::new("relative"), CMD_OPEN).is_err());
        // Each name says what the script does, with no "…" and no "Lock now". The older
        // names are removed.
        let names: Vec<&str> = NAUTILUS_SCRIPTS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["Lock with Lockwell", "Unlock with Lockwell", "Remove protection with Lockwell"]);
        assert_eq!(LEGACY_NAUTILUS_SCRIPTS, ["Lock with Lockwell\u{2026}", "Lock now with Lockwell"]);
        assert!(NAUTILUS_SCRIPTS.iter().all(|(name, _)| !LEGACY_NAUTILUS_SCRIPTS.contains(name)));
        for (_, action) in NAUTILUS_SCRIPTS {
            assert!(FILE_MANAGER_ACTIONS.contains(&action));
        }
    }

    /// Dolphin: folders get Lock folder, other files Lock file with the protected item
    /// types left out, and protected items the 4 verbs of the other platforms.
    #[test]
    fn dolphin_menus_offer_each_kind_its_own_entries() {
        let helper = Path::new("/home/sam/.local/share/lockwell/file-manager-action");
        let menus = dolphin_service_menus(helper).unwrap();
        let exec = |verb: &str| format!("\nExec=\"{}\" {verb} %F\n", helper.display());
        let (_, folder) = &menus[0];
        assert!(folder.starts_with("[Desktop Entry]\nType=Service\nMimeType=inode/directory;\n"), "{folder}");
        assert!(folder.contains("\nName=Lock folder\n") && folder.contains(&exec("protect")), "{folder}");
        let (_, file) = &menus[1];
        assert!(file.contains("\nMimeType=application/octet-stream;\n"), "{file}");
        assert!(
            file.contains("\nExcludeServiceTypes=application/x-lockwell-folder,application/x-lockwell-file\n"),
            "{file}"
        );
        assert!(file.contains("\nName=Lock file\n") && file.contains(&exec("protect")), "{file}");
        let (_, item) = &menus[2];
        assert!(item.contains("\nMimeType=application/x-lockwell-folder;application/x-lockwell-file;\n"), "{item}");
        for (verb, label) in [("open", "Unlock"), ("lock", "Lock"), ("restore", "Remove protection")] {
            assert!(item.contains(&format!("\nName={label}\n")) && item.contains(&exec(verb)), "{verb} in {item}");
        }
        for (_, menu) in &menus {
            assert!(
                menu.contains("\nX-KDE-Protocols=file\n") && menu.contains("\nX-KDE-MaxNumberOfUrls=1\n"),
                "{menu}"
            );
            assert!(!menu.contains("Lock with Lockwell"));
            assert!(!menu.contains('\u{2026}'), "{menu}");
            let entries = menu.matches("\n[Desktop Action ").count();
            assert_eq!(menu.matches("\nIcon=lockwell\n").count(), entries, "every entry has the icon: {menu}");
        }
        assert!(
            !item.contains("Lock folder") && !item.contains("Lock file"),
            "protected items never get the protect verbs"
        );
    }

    #[test]
    fn nemo_actions_offer_each_kind_its_own_entries() {
        let helper = Path::new("/home/sam/.local/share/lockwell/file-manager-action");
        let actions = nemo_actions(helper).unwrap();
        assert_eq!(actions.len(), 5);
        let by_name =
            |name: &str| actions.iter().find(|(file, _)| *file == name).map(|(_, text)| text.as_str()).unwrap();
        let folder = by_name("lockwell-lock-folder.nemo_action");
        assert!(folder.contains("\nName=Lock folder\n") && folder.contains("\nExtensions=dir;\n"), "{folder}");
        let file = by_name("lockwell-lock-file.nemo_action");
        assert!(file.contains("\nExtensions=nodirs;\n"), "{file}");
        let unlock = by_name("lockwell-unlock.nemo_action");
        assert!(
            unlock.contains("\nMimetypes=application/x-lockwell-folder;application/x-lockwell-file;\n"),
            "{unlock}"
        );
        assert!(unlock.contains(&format!("\nExec=\"{}\" open %F\n", helper.display())), "{unlock}");
        for (_, text) in &actions {
            assert!(text.starts_with("[Nemo Action]\n") && text.contains("\nSelection=s\n"), "{text}");
            assert!(text.contains("\nIcon-Name=lockwell\n") && !text.contains('\u{2026}'), "{text}");
        }
    }

    #[test]
    fn mime_xml_content() {
        let x = linux_mime_xml();
        assert!(x.contains("<mime-type type=\"application/x-lockwell-folder\">"));
        assert!(x.contains("<glob pattern=\"*.lwfolder\"/>"));
        assert!(x.contains("<mime-type type=\"application/x-lockwell-file\">"));
        assert!(x.contains("<glob pattern=\"*.lwfile\"/>"));
        assert!(x.contains("xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\""));
    }

    #[test]
    fn plist_content() {
        let p = macos_info_plist_fragment();
        assert!(p.contains("<key>UTExportedTypeDeclarations</key>"));
        assert!(p.contains("<key>CFBundleDocumentTypes</key>"));
        assert_eq!(p.matches("<string>public.data</string>").count(), 2);
        assert_eq!(p.matches("<key>LSTypeIsPackage</key>\n\t\t\t<false/>").count(), 2);
        assert!(p.contains("<string>lwfolder</string>"));
        assert!(p.contains("<string>lwfile</string>"));
        assert!(p.contains("<string>app.lockwell.protected-folder</string>"));
        assert!(!p.contains("com.apple.package"));
        // Balanced tags.
        for tag in ["dict", "array", "plist"] {
            let open = p.matches(&format!("<{tag}>")).count() + p.matches(&format!("<{tag} ")).count();
            assert_eq!(open, p.matches(&format!("</{tag}>")).count(), "{tag}");
        }
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
    }

    #[test]
    fn packaging_files_match_generated_data() {
        assert_eq!(read_lf(&packaging("linux/lockwell.desktop")), linux_desktop_entry());
        assert_eq!(read_lf(&packaging("linux/lockwell-mime.xml")), linux_mime_xml());
        assert_eq!(read_lf(&packaging("macos/Info.plist.fragment.xml")), macos_info_plist_fragment());
    }

    #[test]
    fn desktop_registration_covers_folders_and_files() {
        let exe = r"C:\Program Files\Lockwell\lockwell-desktop.exe";
        let v = windows_desktop_registration(Path::new(exe)).unwrap();
        let s = |t: &str| RegistryData::String(t.to_owned());
        let command = |verb: &str| s(&format!(r#""{exe}" {verb} "%1""#));
        let icon = s(&format!(r#""{exe}",0"#));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", None), &s("Lock file"));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile\command", None), &command("protect-file"));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", Some("MultiSelectModel")), &s("Single"));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", Some("AppliesTo")), &s(&windows_not_a_launcher_query()));
        assert_eq!(find(&v, r"Directory\shell\Lockwell.Lock", None), &s("Lock folder"));
        assert_eq!(find(&v, r"Directory\shell\Lockwell.Lock\command", None), &command("protect-folder"));
        for key in [WINDOWS_FOLDER_VERB_KEY, WINDOWS_FILE_VERB_KEY] {
            assert_eq!(find(&v, key, Some("Icon")), &icon, "{key}");
        }
        for d in &DOCUMENT_TYPES {
            let p = d.prog_id;
            assert_eq!(find(&v, &format!(".{}", d.extension), None), &s(p));
            assert_eq!(find(&v, &format!(r".{}\OpenWithProgids", d.extension), Some(p)), &RegistryData::Empty);
            assert_eq!(find(&v, &format!(r"{p}\DefaultIcon"), None), &icon);
            // Unlock, or else Open, is the double-click action.
            assert_eq!(find(&v, &format!(r"{p}\shell"), None), &s("open,Lockwell.Open"));
            for (verb, label, run, applies_to) in [
                ("open", "Unlock", "open", None),
                (WINDOWS_OPEN_UNLOCKED_VERB, "Open", "open", Some(WINDOWS_NO_ITEM_QUERY)),
                (WINDOWS_LOCK_NOW_VERB, "Lock", "lock", Some(WINDOWS_NO_ITEM_QUERY)),
                (WINDOWS_REMOVE_PROTECTION_VERB, "Remove protection", "restore", None),
            ] {
                let key = format!(r"{p}\shell\{verb}");
                assert_eq!(find(&v, &key, None), &s(label), "{key}");
                assert_eq!(find(&v, &format!(r"{key}\command"), None), &command(run), "{key}");
                assert_eq!(find(&v, &key, Some("Icon")), &icon, "{key}");
                assert_eq!(find(&v, &key, Some("MultiSelectModel")), &s("Single"), "{key}");
                let condition = v.iter().find(|value| value.key == key && value.name.as_deref() == Some("AppliesTo"));
                assert_eq!(condition.map(|value| &value.data), applies_to.map(s).as_ref(), "{key}");
            }
            // Change password is in the app's main window only.
            assert!(v.iter().all(|value| !value.key.contains(WINDOWS_CHANGE_PASSWORD_VERB)));
        }
        // Every command runs the desktop app, no label has "…", and nothing lands outside
        // Lockwell's keys.
        let mut seen = std::collections::HashSet::new();
        for value in &v {
            assert!(seen.insert((value.key.to_lowercase(), value.name.clone())), "duplicate {value:?}");
            let owned_tree =
                windows_owned_trees().iter().any(|t| value.key == *t || value.key.starts_with(&format!("{t}\\")));
            assert!(owned_tree || value.key.starts_with(".lw"), "{} is outside Lockwell's keys", value.key);
            if let RegistryData::String(data) = &value.data {
                assert!(!data.contains('\u{2026}') && !data.contains("..."), "{data}");
                if data.contains("%1") {
                    assert!(data.starts_with(&format!(r#""{exe}" "#)), "{data}");
                }
            }
        }
    }

    /// The condition names exactly the unlocked items, as Explorer shows their paths, and
    /// leaves out a path that can't be in it.
    #[test]
    fn the_unlocked_items_condition_names_each_path_as_explorer_shows_it() {
        assert_eq!(windows_unlocked_query(&[]), WINDOWS_NO_ITEM_QUERY);
        let items = [
            PathBuf::from(r"C:\Users\Sam\Tom's (2) & #1.lwfolder"),
            PathBuf::from(r"\\?\D:\Long\Scan.pdf.lwfile"),
            PathBuf::from(r"\\?\UNC\nas\share\Team.lwfolder"),
            PathBuf::from("\\\\nas\\share\\Caf\u{e9}.lwfolder"),
        ];
        assert_eq!(
            windows_unlocked_query(&items),
            [
                r#"System.ItemPathDisplay:="C:\Users\Sam\Tom's (2) & #1.lwfolder""#,
                r#"System.ItemPathDisplay:="D:\Long\Scan.pdf.lwfile""#,
                r#"System.ItemPathDisplay:="\\nas\share\Team.lwfolder""#,
                "System.ItemPathDisplay:=\"\\\\nas\\share\\Caf\u{e9}.lwfolder\"",
            ]
            .join(" OR ")
        );
        for bad in ["relative.lwfolder", "C:\\bad\"quote.lwfolder", "C:\\new\nline.lwfolder", r"\\.\C:\x.lwfolder"] {
            assert_eq!(windows_unlocked_query(&[PathBuf::from(bad)]), WINDOWS_NO_ITEM_QUERY, "{bad:?}");
        }
    }

    /// The Finder extension is Swift, so this checks its source by text: the scheme, every
    /// verb and the same menu labels as the Windows Explorer entries.
    #[test]
    fn the_finder_menu_matches_the_other_platforms() {
        let swift =
            read_lf(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../native/macos-finder/LockwellMenu.swift"));
        assert!(swift.contains(&format!("static let scheme = \"{MACOS_URL_SCHEME}\"")));
        for verb in FINDER_VERBS {
            assert!(swift.contains(&format!("return \"{verb}\"")), "{verb}");
        }
        for title in [LABEL_LOCK_FOLDER, LABEL_LOCK_FILE, LABEL_UNLOCK, LABEL_LOCK, LABEL_REMOVE_PROTECTION] {
            assert!(swift.contains(&format!("return \"{title}")), "{title}");
        }
        let fragment = macos_info_plist_fragment();
        assert!(
            fragment.contains("<key>CFBundleURLSchemes</key>\n\t\t\t<array>\n\t\t\t\t<string>lockwell</string>"),
            "{fragment}"
        );
    }

    #[test]
    fn windows_readme_names_the_desktop_registration() {
        let readme = read_lf(&packaging("windows/README.md"));
        for d in &DOCUMENT_TYPES {
            assert!(readme.contains(d.prog_id), "{}", d.prog_id);
            assert!(readme.contains(&format!(".{}", d.extension)), "{}", d.extension);
        }
        for key in [
            WINDOWS_FOLDER_VERB_KEY,
            WINDOWS_FILE_VERB_KEY,
            WINDOWS_LOCK_NOW_VERB,
            WINDOWS_OPEN_UNLOCKED_VERB,
            WINDOWS_REMOVE_PROTECTION_VERB,
            WINDOWS_APPLIES_TO,
        ] {
            assert!(readme.contains(key), "{key}");
        }
        assert!(readme.contains("protect-file"));
        assert!(readme.contains("IExplorerCommand"));
        assert!(readme.contains("WP4"));
    }

    /// Rewrites the generated files in `packaging/`. Run with
    /// `cargo test -p lockwell-platform -- --ignored regenerate_packaging_files`.
    #[test]
    #[ignore]
    fn regenerate_packaging_files() {
        std::fs::write(packaging("linux/lockwell.desktop"), linux_desktop_entry()).unwrap();
        std::fs::write(packaging("linux/lockwell-mime.xml"), linux_mime_xml()).unwrap();
        std::fs::write(packaging("macos/Info.plist.fragment.xml"), macos_info_plist_fragment()).unwrap();
    }
}
