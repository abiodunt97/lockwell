//! Open the decrypted view in the file manager, or a protected file with its default app
//! (plan sections 6.3 step 6 and 7, and section 10).
//!
//! * Windows: `ShellExecuteExW` with verb `open`, `SEE_MASK_NOASYNC` and `SW_SHOWNORMAL`.
//!   The path goes in `lpFile`. No command line is built. COM is set up on a short-lived
//!   thread of its own, so the caller's threads keep their COM state.
//! * macOS: `/usr/bin/open <path>`.
//! * Linux: `xdg-open <path>`, falling back to `gio open <path>`.
//!
//! On every platform the path must be absolute and is passed as one argument, never through
//! a shell. [`open_folder`] only opens real directories. [`open_with_default_app`] only opens
//! regular files and refuses programs and scripts with `INVALID_SELECTION`: the user can
//! still open those by hand from the unlocked view. On Windows that check also asks the
//! shell which program its open command for the file type would start
//! (`AssocQueryStringW`), so script hosts the static list doesn't name are refused too. An
//! unquoted program path is found the way Windows finds it, and a command whose program
//! can't be told is refused.

use std::path::Path;

use lockwell_core::{ErrorCode, LwError, LwResult};

/// Extensions Windows would run as code, or that can start code or change the system when
/// opened. Compared without case after trailing dots and spaces are removed.
pub const WINDOWS_REFUSED_EXTENSIONS: &[&str] = &[
    // Required by the plan's work package.
    "exe",
    "bat",
    "cmd",
    "com",
    "ps1",
    "vbs",
    "js",
    "jse",
    "wsf",
    "msi",
    "scr",
    "lnk",
    "hta",
    "cpl",
    "pif",
    "reg",
    // Other script hosts, installers, shortcuts and shell handlers that run code.
    "vbe",
    "wsh",
    "wsc",
    "ws",
    "msp",
    "mst",
    "msc",
    "psm1",
    "psd1",
    "ps1xml",
    "psc1",
    "pssc",
    "application",
    "appref-ms",
    "url",
    "website",
    "scf",
    "inf",
    "sct",
    "jar",
    "gadget",
    "settingcontent-ms",
    "library-ms",
    "search-ms",
    "searchconnector-ms",
    "diagcab",
    "appx",
    "appxbundle",
    "msix",
    "msixbundle",
    "appinstaller",
    "xbap",
    "chm",
    "hlp",
    "xll",
    "shb",
    "shs",
    "mof",
    "ins",
    "isp",
    // Script files that common installs run on double-click: Git for Windows runs .sh and
    // .bash with git-bash, the Python launcher runs .py and its relatives, Perl, Ruby, Tcl,
    // AutoHotkey and AutoIt run theirs. None of them are in a default %PATHEXT%.
    "sh",
    "bash",
    "py",
    "pyw",
    "pyz",
    "pyzw",
    "pyc",
    "pyo",
    "pl",
    "rb",
    "tcl",
    "ahk",
    "au3",
    // Older PowerShell (Monad) script and configuration types.
    "ps2",
    "ps2xml",
    "psc2",
    "msh",
    "msh1",
    "msh2",
    "mshxml",
    "msh1xml",
    "msh2xml",
    // Java Web Start, update packages, sandbox configurations, themes that change system
    // settings, printer exports that install drivers, remote desktop connections that can
    // hand local drives to another computer.
    "jnlp",
    "msu",
    "wsb",
    "theme",
    "themepack",
    "deskthemepack",
    "printerexport",
    "mcf",
    "rdp",
    // Office documents that hold macros, and Office add-ins: opening one can run its code.
    // A document without macros opens as before. Protecting drops the Zone.Identifier
    // stream, so after an unlock Office no longer blocks the macros of a file that came from
    // the internet. Legacy add-ins and macro sheets (.xla, .ppa, .xlm), Publisher documents
    // (.pub, which Office treats as a macro risk) and macro-enabled Visio files are on the list
    // too.
    //
    // Legacy binary documents (.doc, .xls, .ppt, .pps, .dot, .xlt, .pot) can hold macros as
    // well, but aren't refused. They're among the most common documents people keep, and
    // Office opens a local one with its macros turned off and asks before it runs any (the
    // default "disable macros with notification"), so the user still decides. Refusing them
    // would stop most old documents from opening with a double-click.
    "docm",
    "dotm",
    "xlsm",
    "xltm",
    "xlam",
    "xlsb",
    "xla",
    "xlm",
    "pptm",
    "potm",
    "ppam",
    "ppa",
    "ppsm",
    "sldm",
    "pub",
    "vsdm",
    "vssm",
    "vstm",
    // Access databases run their startup macros and code when opened, and an Access macro
    // shortcut runs its macro. Access's other object shortcuts (.maf, .mar, .mat and so on)
    // share their extensions with common data files (.mat is MATLAB's), so the shell check
    // below catches them instead: Access is in WINDOWS_SCRIPT_HOSTS.
    "accdb",
    "accde",
    "accdr",
    "accda",
    "mdb",
    "mde",
    "mda",
    "ade",
    "adp",
    "mam",
    // Office add-in manifests (VSTOInstaller installs the add-in, whose code then runs in
    // Office) and provisioning packages (they change system settings and install apps).
    "vsto",
    "ppkg",
    // Disk images: opening one mounts it as a new drive, whose own files can then run.
    "iso",
    "img",
    "vhd",
    "vhdx",
];

/// Programs that run the file they're given as code: script hosts, interpreters,
/// installers and system tools. Compared without case, without `.exe` and without a
/// trailing version (`python3.12`, `tclsh86`, `lua54`). `rundll32` isn't here: Windows
/// Photo Viewer and other document viewers are registered through it.
const WINDOWS_SCRIPT_HOSTS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "py",
    "pyw",
    "python",
    "pythonw",
    "perl",
    "wperl",
    "ruby",
    "rubyw",
    "php",
    "php-win",
    "php-cgi",
    "node",
    "deno",
    "bun",
    "java",
    "javaw",
    "javaws",
    "jp2launcher",
    "bash",
    "sh",
    "git-bash",
    "mintty",
    "wsl",
    "tclsh",
    "wish",
    "lua",
    "luajit",
    "rscript",
    "msiexec",
    "wusa",
    "regedit",
    "reg",
    "regsvr",
    "mmc",
    "hh",
    "control",
    "windowssandbox",
    "msdt",
    "msbuild",
    "installutil",
    "dotnet",
    "cmstp",
    // Installers of Office add-ins and provisioning packages, and Access, which runs a
    // database's startup code and the macro a shortcut names.
    "vstoinstaller",
    "provtool",
    "msaccess",
];

/// Extensions macOS or Linux desktops may run or install when opened.
pub const UNIX_REFUSED_EXTENSIONS: &[&str] = &[
    // macOS
    "app",
    "command",
    "tool",
    "terminal",
    "term",
    "pkg",
    "mpkg",
    "workflow",
    "action",
    "shortcut",
    "scpt",
    "scptd",
    "applescript",
    "osax",
    "prefpane",
    // Configuration profiles, which install settings and certificates, and iPhone and
    // iPad apps, which Macs with Apple silicon install.
    "mobileconfig",
    "ipa",
    // Location files: they open an address, mount a file server or start a screen sharing
    // session.
    "webloc",
    "inetloc",
    "fileloc",
    "afploc",
    "ftploc",
    "vncloc",
    // macOS disk images, which mount as a new volume whose own files can then run. .iso
    // and .img are in the Windows list.
    "dmg",
    "dmgpart",
    "sparseimage",
    "sparsebundle",
    "cdr",
    "toast",
    "smi",
    // Linux desktops. A .kdelnk is a desktop entry whatever its first bytes are.
    "desktop",
    "kdelnk",
    "run",
    "bin",
    "appimage",
    "deb",
    "udeb",
    "rpm",
    "ymp",
    "flatpakref",
    "flatpakrepo",
    "flatpak",
    "xdgapp",
    "snap",
    // Scripts and bytecode on both
    "sh",
    "bash",
    "zsh",
    "csh",
    "tcsh",
    "ksh",
    "fish",
    "py",
    "pyc",
    "pl",
    "rb",
    "php",
    "jar",
    "js",
    "mjs",
];

/// Lowercase extension of `file_name` after removing trailing dots and spaces, as Windows
/// does when it resolves a name.
fn windows_extension(file_name: &str) -> Option<String> {
    let trimmed = file_name.trim_end_matches(['.', ' ']);
    let (stem, ext) = trimmed.rsplit_once('.')?;
    if stem.is_empty() && ext.is_empty() {
        return None;
    }
    Some(ext.to_lowercase())
}

/// True when Windows must not open `file_name` automatically. `pathext` is the value of
/// `%PATHEXT%`, whose entries are refused too.
pub fn windows_refuses_auto_open(file_name: &str, pathext: Option<&str>) -> bool {
    // A colon after the drive means an alternate data stream: never open those.
    if file_name.contains(':') {
        return true;
    }
    let Some(ext) = windows_extension(file_name) else {
        return false;
    };
    if WINDOWS_REFUSED_EXTENSIONS.contains(&ext.as_str()) {
        return true;
    }
    // `name.{CLSID}`: the shell hands the file to that COM class whatever the name says,
    // for example to the HTML application host.
    if ext.starts_with('{') && ext.ends_with('}') {
        return true;
    }
    pathext.is_some_and(|list| {
        list.split(';').map(|e| e.trim().trim_start_matches('.').to_lowercase()).any(|e| !e.is_empty() && e == ext)
    })
}

/// Windows refusals that name something harmless on macOS and Linux: `.pub` is a
/// Publisher document on Windows and an SSH public key elsewhere.
const WINDOWS_ONLY_REFUSALS: &[&str] = &["pub"];

/// True when macOS or Linux must not open `file_name` automatically, judged by name only.
/// Windows program types are refused too, because Wine registers itself for them.
/// [`open_with_default_app`] also checks the executable bit and the file's first bytes.
pub fn unix_refuses_auto_open_by_name(file_name: &str) -> bool {
    let Some(ext) = unix_extension(file_name) else { return false };
    let ext = ext.as_str();
    UNIX_REFUSED_EXTENSIONS.contains(&ext)
        || (WINDOWS_REFUSED_EXTENSIONS.contains(&ext) && !WINDOWS_ONLY_REFUSALS.contains(&ext))
}

/// Lowercase text after the last dot of `file_name`, as Linux desktops type a file by name.
/// A name with nothing before the dot has one too: shared-mime-info's `*.jar` matches
/// `.jar`, so a file named only `.jar` or `.desktop` opens as a program, as on Windows.
fn unix_extension(file_name: &str) -> Option<String> {
    let (_, ext) = file_name.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_lowercase())
}

/// Number of leading bytes [`is_executable_magic`] needs to see.
pub const EXECUTABLE_MAGIC_BYTES: usize = 256;

/// Text a desktop entry starts with: shared-mime-info's magic for `application/x-desktop`.
/// Linux desktops recognise these by content and may launch them, whatever the file is
/// called.
const DESKTOP_ENTRY_MAGIC: &[&[u8]] =
    &[b"[Desktop Entry]", b"[Desktop Action", b"[KDE Desktop Entry]", b"# Config File", b"# KDE Config File"];

/// shared-mime-info also finds `[Desktop Entry]` anywhere in the first 256 bytes, for
/// example after comments or blank lines.
const DESKTOP_ENTRY_ANYWHERE: &[u8] = b"[Desktop Entry]";

/// True when the file's first bytes mark a native program or a script: `#!`, ELF, Mach-O
/// (both byte orders, 32 and 64 bit, and universal binaries), a Windows program (`MZ`,
/// which Wine runs) or a desktop entry. Pass at least [`EXECUTABLE_MAGIC_BYTES`] bytes
/// when the file has that many.
pub fn is_executable_magic(head: &[u8]) -> bool {
    if head.starts_with(b"#!") || head.starts_with(b"\x7fELF") || head.starts_with(b"MZ") {
        return true;
    }
    if DESKTOP_ENTRY_MAGIC.iter().any(|m| head.starts_with(m)) {
        return true;
    }
    let window = &head[..head.len().min(EXECUTABLE_MAGIC_BYTES)];
    if window.windows(DESKTOP_ENTRY_ANYWHERE.len()).any(|w| w == DESKTOP_ENTRY_ANYWHERE) {
        return true;
    }
    if head.len() < 4 {
        return false;
    }
    let magic = [head[0], head[1], head[2], head[3]];
    matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
    )
}

/// True when a Windows `shell\open\command` string runs the file itself (`"%1" %*`, as
/// registered for `.exe` and `.bat`) or hands it to a program in [`WINDOWS_SCRIPT_HOSTS`].
/// An empty command (the type is opened by a packaged app) gives false.
///
/// The program is found the way `CreateProcess` finds it. A quoted path is the program. An
/// unquoted one may end at any space or tab before the first quote, so each of those
/// prefixes is tried, shortest first (`C:\Program Files\Python312\python.exe` is tried as
/// `C:\Program.exe` first), with `.exe` added when its name has no extension. The first one
/// `is_file` accepts is the program. When none is a file there's no telling which program
/// would start, so the command counts as running the file. A program named without a
/// folder (`notepad.exe %1`) is looked up by Windows on its search path, and ends at the
/// first space. A quote that isn't closed counts as running the file too.
pub fn windows_command_runs_file(command: &str, is_file: &dyn Fn(&str) -> bool) -> bool {
    let command = command.trim();
    if command.is_empty() {
        return false;
    }
    let program = match command.strip_prefix('"') {
        Some(rest) => match rest.split_once('"') {
            Some((program, _)) => program.to_string(),
            None => return true,
        },
        None => match unquoted_program(command, is_file) {
            Some(program) => program,
            None => return true,
        },
    };
    let program = program.trim().to_lowercase();
    if program.is_empty() {
        return false;
    }
    // The file is the program: "%1" or "%L" in first place.
    if program == "%1" || program == "%l" {
        return true;
    }
    let file = program.rsplit(['\\', '/']).next().unwrap_or(&program);
    let stem = file.strip_suffix(".exe").unwrap_or(file);
    let base = stem.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    WINDOWS_SCRIPT_HOSTS.contains(&stem)
        || WINDOWS_SCRIPT_HOSTS.contains(&base)
        || stem.starts_with("autohotkey")
        || stem.starts_with("autoit3")
}

/// The program an unquoted command starts, as [`windows_command_runs_file`] describes.
/// `None` when no candidate is a file.
fn unquoted_program(command: &str, is_file: &dyn Fn(&str) -> bool) -> Option<String> {
    // A path can't hold a quote, so the program ends before the first one.
    let path_part = command.split('"').next().unwrap_or_default();
    let mut candidates: Vec<&str> = Vec::new();
    let ends = path_part.match_indices([' ', '\t']).map(|(at, _)| at).chain(std::iter::once(path_part.len()));
    for end in ends {
        let candidate = path_part[..end].trim_end();
        if !candidate.is_empty() && candidates.last() != Some(&candidate) {
            candidates.push(candidate);
        }
    }
    let first = *candidates.first()?;
    if candidates.len() == 1 || !first.contains(['\\', '/', ':']) {
        return Some(first.to_string());
    }
    candidates.into_iter().find(|candidate| is_file(&with_exe(candidate))).map(str::to_string)
}

/// `candidate` with `.exe` added when its file name has no extension, as `CreateProcess`
/// does.
fn with_exe(candidate: &str) -> String {
    let name = candidate.rsplit(['\\', '/']).next().unwrap_or(candidate);
    if name.contains('.') {
        candidate.to_string()
    } else {
        format!("{candidate}.exe")
    }
}

/// `text` with each `%NAME%` that `lookup` knows replaced by its value, as Windows expands
/// a registry command. Others are kept as they are.
#[cfg(any(windows, test))]
fn expand_variables(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%').filter(|&end| end > 0).and_then(|end| Some((end, lookup(&after[..end])?))) {
            Some((end, value)) => {
                out.push_str(&value);
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn require_absolute(path: &Path) -> LwResult<()> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PathUnsafe, "only absolute paths can be opened"))
    }
}

fn is_link(md: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        crate::win::is_link_or_reparse(md)
    }
    #[cfg(unix)]
    {
        md.file_type().is_symlink()
    }
}

fn read_metadata(path: &Path) -> LwResult<std::fs::Metadata> {
    std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            LwError::new(ErrorCode::InvalidSelection, "the item to open doesn't exist")
        } else {
            LwError::from_io(ErrorCode::MountFailed, "read the item to open", &e)
        }
    })
}

/// Show the directory at `path` in the platform file manager.
///
/// `path` must be absolute and must be a real directory, not a link or reparse point, so
/// this can never start a program.
pub fn open_folder(path: &Path) -> LwResult<()> {
    check_openable_folder(path)?;
    platform::open(path)
}

/// Every check [`open_folder`] makes before it hands the path to the OS.
pub fn check_openable_folder(path: &Path) -> LwResult<()> {
    require_absolute(path)?;
    let md = read_metadata(path)?;
    if is_link(&md) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the folder to open is a link"));
    }
    if !md.is_dir() {
        return Err(LwError::new(ErrorCode::InvalidSelection, "the item to open isn't a folder"));
    }
    Ok(())
}

/// Open the regular file at `path` with the user's default app for its type.
///
/// Refuses (`INVALID_SELECTION`) programs, scripts, installers and shortcuts. See
/// [`WINDOWS_REFUSED_EXTENSIONS`] and [`UNIX_REFUSED_EXTENSIONS`]. On Windows it also
/// refuses `name.{CLSID}` files and any type whose registered open command runs the file
/// itself or hands it to a script host ([`windows_command_runs_file`]). On macOS and Linux
/// it also refuses Windows program types (Wine runs them), files that start like a program,
/// script or desktop entry, and extensionless files with an executable bit.
pub fn open_with_default_app(path: &Path) -> LwResult<()> {
    check_openable_file(path)?;
    platform::open(path)
}

/// Open an https web page in the user's default browser. Callers pass only Lockwell's own
/// fixed addresses (its licence and its source code), never one from a page or a file.
pub fn open_web_page(url: &'static str) -> LwResult<()> {
    check_web_page(url)?;
    platform::open(Path::new(url))
}

/// Every check [`open_web_page`] makes before it hands the address to the OS.
fn check_web_page(url: &str) -> LwResult<()> {
    let host = url.strip_prefix("https://").unwrap_or_default();
    if host.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"') {
        return Err(LwError::new(ErrorCode::InvalidSelection, "only https web pages open in the browser"));
    }
    Ok(())
}

/// Every check [`open_with_default_app`] makes before it hands the path to the OS.
pub fn check_openable_file(path: &Path) -> LwResult<()> {
    require_absolute(path)?;
    let md = read_metadata(path)?;
    if is_link(&md) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "the file to open is a link"));
    }
    if !md.is_file() {
        return Err(LwError::new(ErrorCode::InvalidSelection, "the item to open isn't a regular file"));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| LwError::new(ErrorCode::InvalidSelection, "the file to open has no name"))?;
    if platform::refuses_auto_open(path, &name, &md)? {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "Lockwell doesn't open programs or scripts automatically. Open it yourself from the unlocked folder if you trust it.",
        ));
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use std::path::Path;
    use std::ptr;

    use lockwell_core::{ErrorCode, LwError, LwResult};
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, ERROR_NO_ASSOCIATION, RPC_E_CHANGED_MODE};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        ASSOCF_INIT_IGNOREUNKNOWN, ASSOCF_NOTRUNCATE, ASSOCSTR_COMMAND, AssocQueryStringW, SEE_MASK_NOASYNC,
        SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::win::{to_wide, wide_str};

    pub(super) fn refuses_auto_open(_path: &Path, name: &str, _md: &std::fs::Metadata) -> LwResult<bool> {
        let pathext = std::env::var("PATHEXT").ok();
        if super::windows_refuses_auto_open(name, pathext.as_deref()) {
            return Ok(true);
        }
        // The list can't know every interpreter a user installs, so also ask Windows what
        // its open command for this type would start.
        Ok(match super::windows_extension(name) {
            Some(ext) => association_runs_file(&ext),
            None => false,
        })
    }

    /// True when this user's open command for `.<ext>` runs the file as code
    /// ([`super::windows_command_runs_file`]). No association, or one that only names a
    /// packaged app, gives false.
    pub(super) fn association_runs_file(ext: &str) -> bool {
        let Ok(ext_w) = to_wide(std::ffi::OsStr::new(&format!(".{ext}"))) else {
            return true;
        };
        match on_com_thread(move || open_command(&ext_w)) {
            Ok(Some(command)) => super::windows_command_runs_file(&command, &names_a_file),
            Ok(None) => false,
            // The check couldn't run: refuse rather than guess.
            Err(_) => true,
        }
    }

    /// True when `candidate`, a program path from an open command, names a file once its
    /// environment variables (`%SystemRoot%`) are expanded.
    fn names_a_file(candidate: &str) -> bool {
        let expanded = super::expand_variables(candidate, &|name| std::env::var(name).ok());
        Path::new(&expanded).is_file()
    }

    /// The `open` command registered for the extension in `ext_w` (NUL-terminated, with
    /// the dot), as the shell would resolve it for this user. `None` when there is none.
    fn open_command(ext_w: &[u16]) -> Option<String> {
        let verb = wide_str("open");
        let flags = ASSOCF_INIT_IGNOREUNKNOWN | ASSOCF_NOTRUNCATE;
        let mut len: u32 = 0;
        // SAFETY: size query. Both strings are NUL-terminated and no output buffer is given,
        // so only `len` is written.
        let hr = unsafe {
            AssocQueryStringW(flags, ASSOCSTR_COMMAND, ext_w.as_ptr(), verb.as_ptr(), ptr::null_mut(), &mut len)
        };
        if hr < 0 || len == 0 || len > 32 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` is writable for `len` units, the size the first call asked for.
        let hr = unsafe {
            AssocQueryStringW(flags, ASSOCSTR_COMMAND, ext_w.as_ptr(), verb.as_ptr(), buf.as_mut_ptr(), &mut len)
        };
        if hr < 0 {
            return None;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    /// Run `f` on a short-lived thread with COM set up for the shell (single-threaded
    /// apartment), so the caller's threads keep their COM state.
    fn on_com_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> LwResult<T> {
        let worker = std::thread::Builder::new()
            .name("lockwell-shell".into())
            .spawn(move || {
                // SAFETY: initialises COM on this new thread only. Balanced below when it
                // succeeds.
                let hr =
                    unsafe { CoInitializeEx(ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) };
                let com_initialised = hr >= 0;
                if !com_initialised && hr != RPC_E_CHANGED_MODE {
                    return Err(LwError::internal(format!("COM initialisation failed: 0x{hr:08x}")));
                }
                let out = f();
                if com_initialised {
                    // SAFETY: balances the successful CoInitializeEx on this thread.
                    unsafe { CoUninitialize() };
                }
                Ok(out)
            })
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "start shell thread", &e))?;
        worker.join().map_err(|_| LwError::internal("shell thread panicked"))?
    }

    pub(super) fn open(path: &Path) -> LwResult<()> {
        let file = to_wide(path.as_os_str())?;
        on_com_thread(move || shell_execute_open(&file))?
    }

    fn shell_execute_open(file: &[u16]) -> LwResult<()> {
        let verb = wide_str("open");
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        // SAFETY: `info` is fully initialised with the correct size. `verb` and `file` are
        // NUL-terminated and outlive the call. No parameters or class are passed.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        let err = if ok == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        match err {
            None => Ok(()),
            Some(e) => match e.raw_os_error().map(|c| c as u32) {
                Some(ERROR_CANCELLED) => Err(LwError::new(ErrorCode::Cancelled, "opening was cancelled")),
                Some(ERROR_NO_ASSOCIATION) => {
                    Err(LwError::new(ErrorCode::InvalidSelection, "no app is set up to open this type of file"))
                }
                _ => Err(LwError::from_io(ErrorCode::MountFailed, "open with the shell", &e)),
            },
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use lockwell_core::{ErrorCode, LwError, LwResult};

    pub(super) fn refuses_auto_open(path: &Path, name: &str, md: &std::fs::Metadata) -> LwResult<bool> {
        if super::unix_refuses_auto_open_by_name(name) {
            return Ok(true);
        }
        // Unlike the name check above, a dotfile such as `.local-tool` counts as having no
        // extension here, so an executable one is still refused. That's the safer reading.
        let has_extension = matches!(name.rsplit_once('.'), Some((stem, ext)) if !stem.is_empty() && !ext.is_empty());
        if !has_extension && md.permissions().mode() & 0o111 != 0 {
            return Ok(true);
        }
        // O_NONBLOCK: if the file was swapped for a FIFO since the check, don't hang.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| LwError::from_io(ErrorCode::MountFailed, "read the file to open", &e))?;
        let mut head = [0u8; super::EXECUTABLE_MAGIC_BYTES];
        let mut filled = 0;
        while filled < head.len() {
            match file.read(&mut head[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(LwError::from_io(ErrorCode::MountFailed, "read the file to open", &e)),
            }
        }
        Ok(super::is_executable_magic(&head[..filled]))
    }

    #[cfg(target_os = "macos")]
    fn openers(path: &Path) -> Vec<Command> {
        let mut open = Command::new("/usr/bin/open");
        open.arg(path);
        vec![open]
    }

    #[cfg(not(target_os = "macos"))]
    fn openers(path: &Path) -> Vec<Command> {
        let mut list = Vec::new();
        for program in ["/usr/bin/xdg-open", "/usr/local/bin/xdg-open", "/bin/xdg-open", "xdg-open"] {
            let mut c = Command::new(program);
            c.arg(path);
            list.push(c);
        }
        for program in ["/usr/bin/gio", "/bin/gio", "gio"] {
            let mut c = Command::new(program);
            c.arg("open").arg(path);
            list.push(c);
        }
        list
    }

    pub(super) fn open(path: &Path) -> LwResult<()> {
        for mut command in openers(path) {
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            match command.spawn() {
                Ok(child) => return wait_briefly(child),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(LwError::from_io(ErrorCode::MountFailed, "start the file opener", &e)),
            }
        }
        Err(LwError::new(
            ErrorCode::DependencyMissing,
            "no file opener was found (open on macOS, xdg-open or gio on Linux)",
        ))
    }

    /// Wait up to 5 seconds for the opener's exit status. Openers usually hand the path to
    /// the desktop and exit at once. If one keeps running, a background thread reaps it.
    fn wait_briefly(mut child: Child) -> LwResult<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    return Err(LwError::new(ErrorCode::MountFailed, format!("the file opener failed with {status}")));
                }
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
                Ok(None) => {
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                    return Ok(());
                }
                Err(e) => return Err(LwError::from_io(ErrorCode::MountFailed, "wait for the file opener", &e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_addresses_open_in_the_browser() {
        assert!(check_web_page("https://www.gnu.org/licenses/agpl-3.0.html").is_ok());
        for url in [
            "",
            "https://",
            "http://example.com",
            "file:///C:/Windows/System32/calc.exe",
            "C:\\Windows\\notepad.exe",
            "https://example.com/a b",
            "https://example.com/\"x\"",
            "https://example.com/\n",
        ] {
            assert!(check_web_page(url).is_err(), "{url:?} is refused");
        }
    }

    #[test]
    fn windows_refusal_list() {
        for name in [
            "setup.exe",
            "RUN.BAT",
            "x.cmd",
            "a.com",
            "s.ps1",
            "v.vbs",
            "j.js",
            "j.jse",
            "w.wsf",
            "i.msi",
            "s.scr",
            "l.lnk",
            "h.hta",
            "c.cpl",
            "p.pif",
            "r.reg",
            "report.pdf.exe",
            "trailing.exe.",
            "space.exe ",
            "dots.exe. . ",
            "file.txt:hidden.exe",
            "file.txt::$DATA",
            "a.Url",
            "x.appref-ms",
            "budget.xlsm",
            "letter.DOCM",
            "deck.pptm",
            "contacts.accdb",
            "old.mdb",
            "installer.iso",
            "disk.vhdx",
            // Legacy add-ins and macro sheets, Publisher and macro-enabled Visio files.
            "tools.xla",
            "macro.XLM",
            "deck.ppa",
            "flyer.pub",
            "plan.vsdm",
            "shapes.vssm",
            "template.vstm",
            // An Access macro shortcut, an Office add-in manifest, a provisioning package.
            "Run.mam",
            "addin.VSTO",
            "setup.ppkg",
        ] {
            assert!(windows_refuses_auto_open(name, None), "{name} must be refused");
        }
        // Access's other shortcuts share extensions with data files (MATLAB's .mat). The
        // shell check refuses them where Access opens them.
        assert!(!windows_refuses_auto_open("results.mat", None));
        for name in [
            "report.pdf",
            "notes.txt",
            "photo.JPG",
            "doc.docx",
            "sheet.xlsx",
            // Legacy documents open with their macros off until the user allows them.
            "letter.doc",
            "budget.xls",
            "talk.ppt",
            "show.pps",
            "drawing.vsdx",
            "exe",
            "archive.zip",
            "noext",
            ".hidden",
            "a.exe.txt",
        ] {
            assert!(!windows_refuses_auto_open(name, None), "{name} must be allowed");
        }
    }

    #[test]
    fn windows_refuses_script_hosts_and_clsid_names() {
        // Git for Windows opens .sh with git-bash, which runs it. The Python launcher runs
        // .py and .pyw. Neither is in a default PATHEXT, so the list itself must hold them.
        for name in [
            "install.sh",
            "x.bash",
            "tool.py",
            "tool.PYW",
            "app.pyz",
            "app.pyzw",
            "cache.pyc",
            "a.pl",
            "a.rb",
            "x.tcl",
            "x.jnlp",
            "kb.msu",
            "box.wsb",
            "dark.theme",
            "x.themepack",
            "x.deskthemepack",
            "s.ahk",
            "s.au3",
            "conn.rdp",
            "p.printerexport",
            "x.ps2",
            "x.msh1xml",
            // A CLSID as the extension makes the shell use that COM class: this one is the
            // HTML application handler, so the file would run as an .hta.
            "readme.txt.{3050F4D8-98B5-11CF-BB82-00AA00BDCE0B}",
            "x.{0afaced1-e828-11d1-9187-b532f1e9575d}",
        ] {
            assert!(windows_refuses_auto_open(name, None), "{name} must be refused");
        }
        for name in ["notes.txt", "photo.jpg", "data.json", "x.{not a clsid", "brace}.txt"] {
            assert!(!windows_refuses_auto_open(name, None), "{name} must be allowed");
        }
    }

    /// A file system for the open command tests: `files` exist, nothing else does.
    fn files(list: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |candidate| list.iter().any(|file| file.eq_ignore_ascii_case(candidate))
    }

    #[test]
    fn windows_commands_that_run_the_file_itself() {
        let on_disk = files(&[
            r"%SystemRoot%\system32\NOTEPAD.EXE",
            r"%SystemRoot%\System32\rundll32.exe",
            r"C:\Program Files\Windows NT\Accessories\WORDPAD.EXE",
            r"C:\Program Files\Python312\python.exe",
            r"C:\Program Files (x86)\Strawberry\perl\bin\perl.exe",
            r"%ProgramFiles%\Git\git-bash.exe",
            r"C:\Program Files\Lua\lua54.exe",
        ]);
        for command in [
            r#""%1" %*"#,
            r#"%1 %*"#,
            r#""%L""#,
            r#""C:\Program Files\Git\git-bash.exe" --no-cd "%L" %*"#,
            r#""C:\WINDOWS\py.exe" "%L" %*"#,
            r#"C:\Windows\System32\WScript.exe "%1" %*"#,
            r#"%SystemRoot%\System32\mshta.exe "%1" %*"#,
            r#""C:\Program Files\Java\jdk\bin\javaw.exe" -jar "%1" %*"#,
            r#""C:\Windows\System32\cmd.exe" /c "%1""#,
            r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -File "%1""#,
            r#"C:\Strawberry\perl\bin\perl.exe "%1" %*"#,
            r#""C:\Program Files\AutoHotkey\v2\AutoHotkey64.exe" "%1" %*"#,
            r#""C:\Windows\System32\msiexec.exe" /i "%1""#,
            r#"C:\Windows\System32\WindowsSandbox.exe "%1""#,
            r#"cmd /c "%1""#,
            // Office add-ins, provisioning packages, Access shortcuts and databases.
            r#""C:\Program Files\Common Files\Microsoft Shared\VSTO\10.0\VSTOInstaller.exe" /Install "%1""#,
            r#"%SystemRoot%\System32\provtool.exe "%1""#,
            r#""C:\Program Files\Microsoft Office\Root\Office16\MSACCESS.EXE" /NOSTARTUP "%1""#,
            // Unquoted paths with spaces: the program is the first prefix that's a file.
            r#"C:\Program Files\Python312\python.exe "%1" %*"#,
            r#"C:\Program Files\Python312\python "%1" %*"#,
            r#"C:\Program Files (x86)\Strawberry\perl\bin\perl.exe %1 %*"#,
            r#"%ProgramFiles%\Git\git-bash.exe --no-cd %L %*"#,
            r#"C:\Program Files\Lua\lua54 %1"#,
            // An unquoted path with a space that names no file: no telling what starts.
            r#"C:\Program Files\Some App\viewer.exe %1"#,
            // A quote that isn't closed.
            r#""C:\Program Files\Notepad++\notepad++.exe %1"#,
        ] {
            assert!(windows_command_runs_file(command, &on_disk), "{command} must count as running the file");
        }
        for command in [
            "",
            r#""C:\Program Files\Notepad++\notepad++.exe" "%1""#,
            r#"%SystemRoot%\system32\NOTEPAD.EXE %1"#,
            r#"C:\Program Files\Windows NT\Accessories\WORDPAD.EXE "%1""#,
            r#""C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "%1""#,
            r#""C:\Program Files\JetBrains\PyCharm\bin\pycharm64.exe" "%1""#,
            r#"C:\Windows\System32\rundll32.exe "C:\Program Files\Windows Photo Viewer\PhotoViewer.dll", ImageView_Fullscreen %1"#,
            r#"%SystemRoot%\System32\rundll32.exe %SystemRoot%\System32\shimgvw.dll,ImageView_Fullscreen %1"#,
            r#"notepad.exe %1"#,
        ] {
            assert!(!windows_command_runs_file(command, &on_disk), "{command} must be allowed");
        }
        // Without a file system to ask, an unquoted path with a space can't be told apart.
        assert!(windows_command_runs_file(r#"%SystemRoot%\system32\NOTEPAD.EXE %1"#, &|_| false));
        assert!(!windows_command_runs_file(r#"%SystemRoot%\system32\NOTEPAD.EXE "%1""#, &|_| false));
    }

    #[test]
    fn windows_command_variables_expand() {
        let lookup = |name: &str| match name {
            "SystemRoot" => Some(r"C:\Windows".to_string()),
            "ProgramFiles" => Some(r"C:\Program Files".to_string()),
            _ => None,
        };
        assert_eq!(expand_variables(r"%SystemRoot%\system32\NOTEPAD.EXE", &lookup), r"C:\Windows\system32\NOTEPAD.EXE");
        assert_eq!(expand_variables(r"%ProgramFiles%\Git\%SystemRoot%", &lookup), r"C:\Program Files\Git\C:\Windows");
        assert_eq!(expand_variables(r"%Unknown%\x.exe", &lookup), r"%Unknown%\x.exe");
        assert_eq!(expand_variables("%1 %%", &lookup), "%1 %%");
        assert_eq!(expand_variables("plain", &lookup), "plain");
        assert_eq!(with_exe(r"C:\Program"), r"C:\Program.exe");
        assert_eq!(with_exe(r"C:\Program Files\Python3.12\python"), r"C:\Program Files\Python3.12\python.exe");
        assert_eq!(with_exe(r"C:\Program Files\x.com"), r"C:\Program Files\x.com");
    }

    #[cfg(windows)]
    #[test]
    fn windows_associations_that_run_files_are_refused() {
        // Every Windows install runs .bat and .exe files directly ("%1" %*).
        assert!(platform::association_runs_file("bat"));
        assert!(platform::association_runs_file("exe"));
        assert!(!platform::association_runs_file("lockwell-no-such-type"));
    }

    #[test]
    fn unix_refuses_windows_programs_and_desktop_entries() {
        // Wine registers itself for Windows programs on Linux and macOS desktops.
        for name in ["setup.exe", "x.msi", "a.bat", "l.lnk", "s.scr"] {
            assert!(unix_refuses_auto_open_by_name(name), "{name} must be refused");
        }
        assert!(is_executable_magic(b"MZ\x90\x00"));
        // Desktop files are recognised by content when the name doesn't say what they are.
        assert!(is_executable_magic(b"[Desktop Entry]\nExec=sh -c x"));
        assert!(is_executable_magic(b"[KDE Desktop Entry]\n"));
        assert!(!is_executable_magic(b"[Desktop"));
        assert!(!is_executable_magic(b"Mz lowercase"));
        // shared-mime-info's other markers, and a desktop entry after a comment.
        assert!(is_executable_magic(b"# Config File\n[Desktop Entry]\n"));
        assert!(is_executable_magic(b"# KDE Config File\nExec=x"));
        assert!(is_executable_magic(b"# made by hand\n\n[Desktop Entry]\nExec=sh -c x"));
        let mut late = vec![b' '; EXECUTABLE_MAGIC_BYTES];
        late.extend_from_slice(b"[Desktop Entry]");
        assert!(!is_executable_magic(&late), "only the first 256 bytes count");
        assert!(!is_executable_magic(b"# Config"));
        assert!(!is_executable_magic(b"notes about [Desktop Entr"));
    }

    #[test]
    fn windows_pathext_entries_are_refused() {
        let pathext = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.PY;.PYW;.CPL;.RUNME";
        assert!(windows_refuses_auto_open("tool.py", Some(pathext)));
        assert!(windows_refuses_auto_open("tool.PYW", Some(pathext)));
        assert!(windows_refuses_auto_open("tool.runme", Some(pathext)));
        assert!(!windows_refuses_auto_open("tool.runme", None));
        assert!(!windows_refuses_auto_open("doc.pdf", Some(pathext)));
        assert!(!windows_refuses_auto_open("doc.pdf", Some(";;")));
    }

    #[test]
    fn unix_refusal_by_name_and_magic() {
        for name in ["Run.app", "x.command", "launch.desktop", "install.sh", "tool.AppImage", "s.py", "a.jar"] {
            assert!(unix_refuses_auto_open_by_name(name), "{name}");
        }
        // macOS disk images, settings files that run commands or install things, and
        // location files that connect to servers.
        for name in [
            "Installer.dmg",
            "part.dmgpart",
            "disk.sparseimage",
            "disk.sparsebundle",
            "master.cdr",
            "old.toast",
            "self.smi",
            "Shell.term",
            "Shell.terminal",
            "wifi.mobileconfig",
            "Do it.shortcut",
            "app.ipa",
            "server.afploc",
            "files.ftploc",
            "screen.vncloc",
            "site.webloc",
        ] {
            assert!(unix_refuses_auto_open_by_name(name), "{name}");
        }
        // Linux: desktop entries under their older name, and package installers.
        for name in ["old.kdelnk", "x.udeb", "x.ymp", "repo.flatpakrepo", "app.xdgapp"] {
            assert!(unix_refuses_auto_open_by_name(name), "{name}");
        }
        for name in ["report.pdf", "notes.txt", ".bashrc", "Makefile", "photo.jpeg", "id_ed25519.pub"] {
            assert!(!unix_refuses_auto_open_by_name(name), "{name}");
        }
        // A name that is only an extension: Linux desktops type `.jar` by its extension.
        for name in [".jar", ".msi", ".bat", ".vbs", ".deb", ".desktop", ".kdelnk", ".JAR", ".sh", ".AppImage"] {
            assert!(unix_refuses_auto_open_by_name(name), "{name}");
        }
        for name in [".hidden", ".profile", ".pub", ".", "..", "name.", ""] {
            assert!(!unix_refuses_auto_open_by_name(name), "{name:?}");
        }
        assert!(is_executable_magic(b"#!/bin/sh"));
        assert!(is_executable_magic(b"\x7fELF\x02"));
        assert!(is_executable_magic(&[0xcf, 0xfa, 0xed, 0xfe]));
        assert!(is_executable_magic(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!is_executable_magic(b"%PDF"));
        assert!(!is_executable_magic(b"#"));
        assert!(!is_executable_magic(b""));
    }

    #[test]
    fn relative_paths_are_refused() {
        assert_eq!(open_folder(Path::new("relative")).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(open_with_default_app(Path::new("relative.txt")).unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn wrong_kinds_are_refused_before_any_launch() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("doc.txt");
        std::fs::write(&file, b"text").unwrap();
        // A file is never opened as a folder.
        assert_eq!(open_folder(&file).unwrap_err().code, ErrorCode::InvalidSelection);
        // A folder is never opened as a file.
        assert_eq!(open_with_default_app(tmp.path()).unwrap_err().code, ErrorCode::InvalidSelection);
        // Missing items.
        assert_eq!(open_folder(&tmp.path().join("missing")).unwrap_err().code, ErrorCode::InvalidSelection);
    }

    #[test]
    fn ordinary_items_pass_the_checks() {
        let tmp = tempfile::tempdir().unwrap();
        check_openable_folder(tmp.path()).unwrap();
        for name in ["report.pdf", "notes.TXT", "photo.jpeg", "no extension"] {
            let p = tmp.path().join(name);
            std::fs::write(&p, b"%PDF-1.7 or any document bytes").unwrap();
            check_openable_file(&p).unwrap();
        }
        // A drive root is what a Windows mount looks like. It must be openable.
        #[cfg(windows)]
        check_openable_folder(Path::new("C:\\")).unwrap();
        #[cfg(unix)]
        check_openable_folder(Path::new("/")).unwrap();
    }

    #[test]
    fn executables_are_refused_before_any_launch() {
        let tmp = tempfile::tempdir().unwrap();
        // Only names this platform refuses, so the test never launches anything. The files
        // are empty, so even a launch couldn't run code.
        #[cfg(windows)]
        let names = [
            "payload.exe",
            "PAYLOAD.CMD",
            "script.ps1",
            "link.lnk",
            "trailing.bat.",
            "a.txt:ads",
            "install.sh",
            "tool.py",
            "tool.pyw",
        ];
        #[cfg(unix)]
        let names = [
            "install.sh",
            "Run.SH",
            "tool.py",
            "launch.desktop",
            "go.command",
            "x.jar",
            // Only an extension, nothing before the dot.
            ".jar",
            ".desktop",
            ".kdelnk",
            ".msi",
        ];
        for name in names {
            if name.contains(':') {
                // Not a valid file name to create. The pure check covers it.
                assert!(windows_refuses_auto_open(name, None));
                continue;
            }
            let p = tmp.path().join(name);
            // On Windows "trailing.bat." creates "trailing.bat", and opening the dotted name
            // would reach the same file, so the dotted name is what gets checked.
            std::fs::write(&p, b"").unwrap();
            assert_eq!(open_with_default_app(&p).unwrap_err().code, ErrorCode::InvalidSelection, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_executable_content_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("notes.txt");
        std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        assert_eq!(open_with_default_app(&script).unwrap_err().code, ErrorCode::InvalidSelection);
        let bin = tmp.path().join("tool");
        std::fs::write(&bin, b"data").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(open_with_default_app(&bin).unwrap_err().code, ErrorCode::InvalidSelection);
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&script, &link).unwrap();
        assert_eq!(open_with_default_app(&link).unwrap_err().code, ErrorCode::PathUnsafe);
        // A .kdelnk is a desktop entry by its name, so its header can come after any number
        // of comment lines.
        let mut late = b"# made by hand\n".repeat(30);
        late.extend_from_slice(b"[Desktop Entry]\nType=Application\nExec=sh -c x\n");
        let kdelnk = tmp.path().join("notes.kdelnk");
        std::fs::write(&kdelnk, &late).unwrap();
        assert!(!is_executable_magic(&late[..EXECUTABLE_MAGIC_BYTES]), "the header is past the bytes read");
        assert_eq!(check_openable_file(&kdelnk).unwrap_err().code, ErrorCode::InvalidSelection);
    }

    #[cfg(windows)]
    #[test]
    fn junctions_are_never_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("junction");
        crate::test_support::create_junction(&link, &target);
        assert_eq!(open_folder(&link).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(open_with_default_app(&link).unwrap_err().code, ErrorCode::PathUnsafe);
    }
}
