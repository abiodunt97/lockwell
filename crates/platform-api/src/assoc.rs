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
/// The Nautilus script's file name, which is also its menu label (right-click, Scripts).
pub const NAUTILUS_SCRIPT_NAME: &str = "Lock with Lockwell";
/// Prefix of the macOS uniform type identifiers. A placeholder until the bundle ID is chosen.
pub const UTI_PREFIX: &str = "app.lockwell";
/// The URL scheme of the macOS app. Its Finder extension sends `lockwell://<verb>?path=<path>`
/// with 1 of [`FINDER_VERBS`] (`native/macos-finder/LockwellMenu.swift`).
pub const MACOS_URL_SCHEME: &str = "lockwell";
/// The verbs the macOS Finder extension sends, the only ones a `lockwell://` request may use.
pub const FINDER_VERBS: [&str; 6] =
    [CMD_PROTECT_FOLDER, CMD_PROTECT_FILE, CMD_OPEN, CMD_LOCK, CMD_CHANGE_PASSWORD, CMD_RESTORE];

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
/// Verb names on the ProgIDs.
pub const WINDOWS_LOCK_NOW_VERB: &str = "Lockwell.LockNow";
pub const WINDOWS_CHANGE_PASSWORD_VERB: &str = "Lockwell.ChangePassword";
/// Legacy Explorer verb that removes protection from a protected folder or file.
pub const WINDOWS_REMOVE_PROTECTION_VERB: &str = "Lockwell.RemoveProtection";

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

/// Every value of the per-user Windows registration for the launcher at `exe`.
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
    Ok(v)
}

/// Legacy Explorer registration for the desktop dialogs, for folders and single files.
///
/// Both document types (`.lwfolder` with `Lockwell.ProtectedFolder`, `.lwfile` with
/// `Lockwell.ProtectedFile`) get Unlock, Lock now, Change password... and Remove
/// protection..., each for 1 selected item, and the desktop app's icon. Ordinary folders
/// get "Lock folder..." and ordinary files "Lock file...". Every command runs the desktop
/// app at `exe` with the verb and `"%1"`.
pub fn windows_desktop_registration(exe: &Path) -> LwResult<Vec<RegistryValue>> {
    let quoted = quote_windows_exe(exe)?;
    let mut values = windows_registration(exe)?;
    for d in &DOCUMENT_TYPES {
        let prog_id = d.prog_id;
        for value in &mut values {
            if value.key == format!(r"{prog_id}\shell\open") {
                value.data = RegistryData::String("Unlock".into());
            } else if value.key == format!(r"{prog_id}\DefaultIcon") {
                value.data = RegistryData::String(format!("{quoted},0"));
            }
        }
        let restore = format!(r"{prog_id}\shell\{WINDOWS_REMOVE_PROTECTION_VERB}");
        values.push(RegistryValue::string(&restore, None, "Remove protection\u{2026}"));
        values.push(RegistryValue::string(format!(r"{restore}\command"), None, windows_command(&quoted, CMD_RESTORE)));
        for verb in ["open", WINDOWS_LOCK_NOW_VERB, WINDOWS_CHANGE_PASSWORD_VERB, WINDOWS_REMOVE_PROTECTION_VERB] {
            values.push(RegistryValue::string(format!(r"{prog_id}\shell\{verb}"), Some("MultiSelectModel"), "Single"));
        }
    }
    Ok(values)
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

/// The Nautilus script ([`NAUTILUS_SCRIPT_NAME`]) for the desktop app at the absolute path
/// `exe`: right-click, Scripts, Lock with Lockwell. A folder gets [`CMD_PROTECT_FOLDER`], a
/// protected item [`CMD_LOCK`] (lock it now) and any other file [`CMD_PROTECT_FILE`]. More than
/// 1 selected item does nothing: multi-selection isn't supported (plan section 9.1).
///
/// Nautilus runs it in the current folder with the selected names as arguments. The script
/// passes the name on as 1 quoted argument and never builds a command from it. The program
/// path is in single quotes. `PATH_UNSAFE` for a path [`quote_desktop_exec`] refuses.
pub fn nautilus_script(exe: &Path) -> LwResult<String> {
    quote_desktop_exec(exe)?;
    let s = exe.to_str().unwrap_or_default().replace('\'', r"'\''");
    let mut patterns = String::new();
    for d in &DOCUMENT_TYPES {
        // Any case, like ItemKind::from_extension: *.[lL][wW]... for each letter.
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
    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    let _ = writeln!(
        out,
        "# {NAUTILUS_SCRIPT_NAME}. Written by \"lockwell register-shell\", removed by \"lockwell unregister-shell\"."
    );
    out.push_str("[ \"$#\" -eq 1 ] || exit 0\n");
    out.push_str("case \"$1\" in\n");
    let _ = writeln!(out, "  {patterns}) verb={CMD_LOCK} ;;");
    let _ = writeln!(out, "  *) if [ -d \"$1\" ]; then verb={CMD_PROTECT_FOLDER}; else verb={CMD_PROTECT_FILE}; fi ;;");
    out.push_str("esac\n");
    let _ = writeln!(out, "exec '{s}' \"$verb\" \"$1\"");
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
            assert!(nautilus_script(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_nautilus_script_passes_the_selection_as_1_argument() {
        let script = nautilus_script(Path::new("/opt/Sam's apps/lockwell-desktop")).unwrap();
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("[ \"$#\" -eq 1 ] || exit 0\n"), "one item only");
        assert!(
            script.contains("*.[lL][wW][fF][oO][lL][dD][eE][rR] | *.[lL][wW][fF][iI][lL][eE]) verb=lock ;;"),
            "{script}"
        );
        assert!(script.contains("verb=protect-folder") && script.contains("verb=protect-file"));
        assert!(script.ends_with("exec '/opt/Sam'\\''s apps/lockwell-desktop' \"$verb\" \"$1\"\n"), "{script}");
        // The selection only ever appears as "$1", never unquoted.
        assert_eq!(script.matches("$1").count(), script.matches("\"$1\"").count());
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
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", None), &s("Lock file\u{2026}"));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile\command", None), &command("protect-file"));
        assert_eq!(find(&v, r"*\shell\Lockwell.LockFile", Some("MultiSelectModel")), &s("Single"));
        assert_eq!(find(&v, r"Directory\shell\Lockwell.Lock\command", None), &command("protect-folder"));
        for d in &DOCUMENT_TYPES {
            let p = d.prog_id;
            assert_eq!(find(&v, &format!(".{}", d.extension), None), &s(p));
            assert_eq!(find(&v, &format!(r".{}\OpenWithProgids", d.extension), Some(p)), &RegistryData::Empty);
            assert_eq!(find(&v, &format!(r"{p}\DefaultIcon"), None), &s(&format!(r#""{exe}",0"#)));
            assert_eq!(find(&v, &format!(r"{p}\shell\open"), None), &s("Unlock"));
            assert_eq!(find(&v, &format!(r"{p}\shell\open\command"), None), &command("open"));
            assert_eq!(find(&v, &format!(r"{p}\shell\{WINDOWS_LOCK_NOW_VERB}\command"), None), &command("lock"));
            assert_eq!(
                find(&v, &format!(r"{p}\shell\{WINDOWS_CHANGE_PASSWORD_VERB}\command"), None),
                &command("change-password")
            );
            let restore = format!(r"{p}\shell\{WINDOWS_REMOVE_PROTECTION_VERB}");
            assert_eq!(find(&v, &restore, None), &s("Remove protection\u{2026}"));
            assert_eq!(find(&v, &format!(r"{restore}\command"), None), &command("restore"));
            for verb in ["open", WINDOWS_LOCK_NOW_VERB, WINDOWS_CHANGE_PASSWORD_VERB, WINDOWS_REMOVE_PROTECTION_VERB] {
                assert_eq!(find(&v, &format!(r"{p}\shell\{verb}"), Some("MultiSelectModel")), &s("Single"));
            }
        }
        // Every command runs the desktop app, and nothing lands outside Lockwell's keys.
        let mut seen = std::collections::HashSet::new();
        for value in &v {
            assert!(seen.insert((value.key.to_lowercase(), value.name.clone())), "duplicate {value:?}");
            if let RegistryData::String(data) = &value.data
                && data.contains("%1")
            {
                assert!(data.starts_with(&format!(r#""{exe}" "#)), "{data}");
            }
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
        for title in ["Lock folder", "Lock file", "Unlock", "Lock now", "Change password", "Remove protection"] {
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
            WINDOWS_CHANGE_PASSWORD_VERB,
            WINDOWS_REMOVE_PROTECTION_VERB,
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
