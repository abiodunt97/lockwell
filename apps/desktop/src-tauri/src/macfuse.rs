//! Guided macFUSE setup on macOS (ADR-004 driver installation, ADR-008: never silent).
//!
//! Unlocking on a Mac needs macFUSE. When it's missing, the desktop app offers to install
//! it, and nothing happens until the user says so. Then:
//!
//! 1. One pinned release is downloaded over HTTPS into Lockwell's private run folder.
//! 2. Its SHA-256 must match the pinned value, the installer inside must pass Gatekeeper
//!    (`spctl`) as notarized and signed by macFUSE's author (team `3T5GSNBU6W`).
//! 3. macOS asks for an administrator's password in its own dialog. As root, a fixed script
//!    copies the package into a new folder only root can open, checks the copy's signature
//!    again there with `pkgutil` (Developer ID Installer of team `3T5GSNBU6W`, notarized),
//!    installs that copy with Apple's `installer` and removes it. The disk image is mounted
//!    in a folder the user owns, so another process of the user could swap the package after
//!    step 2: the copy closes that gap. The package path is an argument, never part of a
//!    command string.
//!
//! On macOS 15.4 and later the user then turns on macFUSE's file system extension once in
//! System Settings, which no app can do for them. The app opens that page and waits.
//!
//! macFUSE's licence allows this for Lockwell because Lockwell is free: its clause 4 rules
//! out automated download and installation "in the context of commercial software" without
//! the author's permission (docs/licensing-gate.md).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use lockwell_core::{ErrorCode, LwError, LwResult};
use lockwell_platform::{AppDirs, ensure_private_dir};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The release Lockwell installs (2026-10-17).
pub const VERSION: &str = "5.5.0";
const URL: &str = "https://github.com/osxfuse/osxfuse/releases/download/macfuse-5.5.0/macfuse-5.5.0.dmg";
/// From the release's own `macfuse-5.5.0.sha256`, checked against the download on 2026-12-05.
const SHA256: &str = "92c21ef2db4199bcf5bddc8e6efb57b23ecb9715f74ab38cba2c77ab226d3830";
/// macFUSE's author's Apple developer team.
const TEAM: &str = "3T5GSNBU6W";
const PACKAGE: &str = "Install macFUSE.pkg";
const INSTALLED: &str = "/Library/Filesystems/macfuse.fs";
/// macFUSE's FSKit module, which the user turns on in System Settings.
const FSKIT_MODULE: &str = "io.macfuse.app.fsmodule.macfuse";
/// System Settings, General, Login Items & Extensions.
const SETTINGS_PAGE: &str = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";

/// Where macFUSE stands on this Mac.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub installed: bool,
    pub version: Option<String>,
    /// Version 5 or later: older ones have no FSKit backend.
    pub current: bool,
    /// This Mac mounts through FSKit (macOS 15.4 and later), so the switch matters.
    pub fskit: bool,
    /// The user turned macFUSE's file system extension on. `None` when this Mac doesn't say.
    pub enabled: Option<bool>,
    /// The version Lockwell would install.
    pub offered: &'static str,
}

pub fn status() -> Status {
    let plist = Path::new(INSTALLED).join("Contents").join("Info.plist");
    let version =
        output("/usr/bin/plutil", &["-extract", "CFBundleShortVersionString", "raw", "-o", "-"], Some(&plist))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
    let os = output("/usr/sbin/sysctl", &["-n", "kern.osproductversion"], None).unwrap_or_default();
    let enabled_list = dirs_home()
        .map(|home| home.join("Library/Group Containers/group.com.apple.fskit.settings/enabledModules.plist"));
    let enabled = enabled_list
        .filter(|path| path.is_file())
        .and_then(|path| output("/usr/bin/plutil", &["-convert", "json", "-o", "-"], Some(&path)))
        .and_then(|json| module_enabled(&json));
    Status {
        installed: Path::new(INSTALLED).is_dir(),
        current: version.as_deref().is_some_and(|v| major(v) >= 5),
        version,
        fskit: uses_fskit(os.trim()),
        enabled,
        offered: VERSION,
    }
}

/// Download and check the pinned release, then install it with an administrator's password.
/// `Cancelled` when the user cancels the password prompt. Nothing is installed unless every
/// check passed.
pub fn install(dirs: &AppDirs) -> LwResult<()> {
    let work = dirs.runtime_dir.join(format!("macfuse-{}", std::process::id()));
    ensure_private_dir(&dirs.runtime_dir)?;
    let _ = std::fs::remove_dir_all(&work);
    ensure_private_dir(&work)?;
    let result = install_in(&work);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn install_in(work: &Path) -> LwResult<()> {
    let image = work.join(format!("macfuse-{VERSION}.dmg"));
    run(
        "/usr/bin/curl",
        &[
            "--fail".as_ref(),
            "--silent".as_ref(),
            "--show-error".as_ref(),
            "--location".as_ref(),
            "--proto".as_ref(),
            "=https".as_ref(),
            "--proto-redir".as_ref(),
            "=https".as_ref(),
            "--tlsv1.2".as_ref(),
            "--max-time".as_ref(),
            "900".as_ref(),
            "--output".as_ref(),
            image.as_os_str(),
            URL.as_ref(),
        ],
        ErrorCode::NetworkUnavailable,
        "downloading macFUSE",
    )?;
    check_sha256(&image)?;
    let mount = work.join("image");
    ensure_private_dir(&mount)?;
    run(
        "/usr/bin/hdiutil",
        &[
            "attach".as_ref(),
            "-nobrowse".as_ref(),
            "-readonly".as_ref(),
            "-noautoopen".as_ref(),
            "-mountpoint".as_ref(),
            mount.as_os_str(),
            image.as_os_str(),
        ],
        ErrorCode::DependencyMissing,
        "opening the macFUSE disk image",
    )?;
    let installed = check_and_install(&mount.join(PACKAGE));
    let _ =
        Command::new("/usr/bin/hdiutil").arg("detach").arg(&mount).stdout(Stdio::null()).stderr(Stdio::null()).status();
    installed
}

fn check_and_install(package: &Path) -> LwResult<()> {
    let verdict = Command::new("/usr/sbin/spctl")
        .args(["--assess", "--type", "install", "-vv"])
        .arg(package)
        .output()
        .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "checking the macFUSE installer", &e))?;
    let text = format!("{}{}", String::from_utf8_lossy(&verdict.stdout), String::from_utf8_lossy(&verdict.stderr));
    if !verdict.status.success() || !trusted_installer(&text) {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            "the macFUSE installer isn't notarized and signed by macFUSE's author, so it wasn't installed",
        ));
    }
    // Both scripts are fixed text. The program and the package path reach them as arguments.
    let script = "on run argv\n\
                  do shell script \"/bin/sh -c \" & quoted form of (item 1 of argv) & \" lockwell-macfuse \" & quoted form of (item 2 of argv) \
                  with prompt \"Lockwell is installing macFUSE, so it can show unlocked files.\" with administrator privileges\n\
                  end run";
    let installer = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .arg(install_program())
        .arg(package)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "starting the macFUSE installer", &e))?;
    if installer.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&installer.stderr);
    if cancelled(&stderr) {
        return Err(LwError::new(ErrorCode::Cancelled, "macFUSE wasn't installed: the password prompt was cancelled"));
    }
    if stderr.contains(UNTRUSTED) {
        return Err(LwError::new(
            ErrorCode::VerificationFailed,
            "the macFUSE installer didn't pass the signature check before installing, so it wasn't installed",
        ));
    }
    Err(LwError::new(ErrorCode::DependencyMissing, "the macFUSE installer didn't finish"))
}

/// What the privileged script says on stderr when the copied package fails its check.
const UNTRUSTED: &str = "lockwell: the macFUSE package failed the signature check";

/// `trusted TEAM` reads `pkgutil --check-signature` output on stdin and succeeds only for a
/// package signed for distribution with a Developer ID Installer certificate of team `TEAM`
/// (the first certificate of the chain) and notarized by Apple.
const TRUSTED_FUNCTION: &str = r#"trusted() {
  report=$(/bin/cat)
  printf '%s\n' "$report" | /usr/bin/grep -qxE '[[:space:]]*Status: signed by a developer certificate issued by Apple for distribution' &&
  printf '%s\n' "$report" | /usr/bin/grep -qxE '[[:space:]]*Notarization: trusted by the Apple notary service' &&
  printf '%s\n' "$report" | /usr/bin/grep -qxE "[[:space:]]*1\. Developer ID Installer: .+ \($1\)"
}"#;

/// The shell program that runs as root, with the package path as `$1`: copy the package into
/// a new folder only root can open, check the copy's signature there, install the copy, and
/// remove the folder whatever happens. Fixed text: [`TEAM`] is a constant.
fn install_program() -> String {
    format!(
        "{TRUSTED_FUNCTION}\n\
         umask 077\n\
         work=$(/usr/bin/mktemp -d /private/tmp/lockwell-macfuse.XXXXXXXXXX) || exit 1\n\
         trap '/bin/rm -rf \"$work\"' EXIT\n\
         /bin/cp -- \"$1\" \"$work/macfuse.pkg\" || exit 1\n\
         verdict=$(/usr/sbin/pkgutil --check-signature \"$work/macfuse.pkg\") || {{ echo '{UNTRUSTED}' >&2; exit 3; }}\n\
         printf '%s\\n' \"$verdict\" | trusted {TEAM} || {{ echo '{UNTRUSTED}' >&2; exit 3; }}\n\
         /usr/sbin/installer -pkg \"$work/macfuse.pkg\" -target /\n"
    )
}

/// Opens System Settings at Login Items & Extensions, where File System Extensions are.
pub fn open_settings() -> LwResult<()> {
    run("/usr/bin/open", &[SETTINGS_PAGE.as_ref()], ErrorCode::Internal, "opening System Settings")
}

fn check_sha256(file: &Path) -> LwResult<()> {
    let bytes = std::fs::read(file)
        .map_err(|e| LwError::from_io(ErrorCode::DependencyMissing, "reading the macFUSE download", &e))?;
    if hex::encode(Sha256::digest(&bytes)) == SHA256 {
        Ok(())
    } else {
        Err(LwError::new(
            ErrorCode::VerificationFailed,
            "the macFUSE download isn't the expected file, so it wasn't installed",
        ))
    }
}

/// Gatekeeper's verdict on an installer package: accepted, notarized, and signed with the
/// Developer ID Installer certificate of macFUSE's author.
fn trusted_installer(verdict: &str) -> bool {
    let lines: Vec<&str> = verdict.lines().map(str::trim).collect();
    lines.iter().any(|line| line.ends_with(": accepted"))
        && lines.contains(&"source=Notarized Developer ID")
        && lines
            .iter()
            .any(|line| line.starts_with("origin=Developer ID Installer: ") && line.ends_with(&format!("({TEAM})")))
}

/// osascript's message when the user cancels the password prompt (error -128).
fn cancelled(stderr: &str) -> bool {
    stderr.contains("(-128)")
}

/// Whether the FSKit module list (JSON) has macFUSE's module. `None` for any other shape.
fn module_enabled(json: &str) -> Option<bool> {
    let modules: Vec<String> = serde_json::from_str(json).ok()?;
    Some(modules.iter().any(|module| module == FSKIT_MODULE))
}

/// FSKit file systems work from macOS 15.4.
fn uses_fskit(os_version: &str) -> bool {
    let mut parts = os_version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    major > 15 || (major == 15 && minor >= 4)
}

fn major(version: &str) -> u32 {
    version.split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0)
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|home| home.is_absolute())
}

/// The stdout of a quick query, or `None` if it fails.
fn output(program: &str, args: &[&str], path: Option<&Path>) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args);
    if let Some(path) = path {
        command.arg(path);
    }
    let out = command.stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run(program: &str, args: &[&std::ffi::OsStr], code: ErrorCode, what: &str) -> LwResult<()> {
    let out =
        Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| LwError::from_io(code, what, &e))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr).trim().chars().take(200).collect::<String>();
        Err(LwError::new(code, format!("{what} failed: {detail}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_notarized_installer_from_macfuses_author_is_trusted() {
        let real = "/tmp/x/Install macFUSE.pkg: accepted\nsource=Notarized Developer ID\n\
                    origin=Developer ID Installer: Benjamin Fleischer (3T5GSNBU6W)\n";
        assert!(trusted_installer(real));
        for verdict in [
            "/tmp/x/fake.pkg: rejected\nsource=no usable signature\n",
            "/tmp/x/a.pkg: accepted\nsource=Developer ID\norigin=Developer ID Installer: Benjamin Fleischer (3T5GSNBU6W)\n",
            "/tmp/x/a.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Someone Else (ABCDE12345)\n",
            "/tmp/x/a.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Benjamin Fleischer (3T5GSNBU6W)\n",
            "/tmp/x/a.pkg: rejected\nsource=Notarized Developer ID\norigin=Developer ID Installer: Benjamin Fleischer (3T5GSNBU6W)\n",
        ] {
            assert!(!trusted_installer(verdict), "{verdict}");
        }
    }

    /// `trusted TEAM` from the privileged script, run on `report` (what `pkgutil
    /// --check-signature` printed).
    fn trusted_by_script(report: &str, team: &str) -> bool {
        use std::io::Write;
        let mut shell = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("{TRUSTED_FUNCTION}\ntrusted \"$1\""))
            .arg("sh")
            .arg(team)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        shell.stdin.take().unwrap().write_all(report.as_bytes()).unwrap();
        shell.wait().unwrap().success()
    }

    /// The real output for a notarized Developer ID Installer package (another vendor's, as
    /// pkgutil printed it on macOS 26), with that vendor's team.
    const PKGUTIL_REPORT: &str = "Package \"Example.pkg\":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-12-01 20:03:00 +0000
   Certificate Chain:
    1. Developer ID Installer: Tailscale Inc. (W5364U7YZB)
       Expires: 2028-12-12 15:02:21 +0000
       SHA256 Fingerprint:
           1E 77 DE 6F E4 7D 42 69 84 C5 AA 18 0D 58 1F 32 46 19 7F 73 C0 C7
           13 27 7B 84 40 08 B9 36 E0 93
       ------------------------------------------------------------------------
    2. Developer ID Certification Authority
       Expires: 2031-09-17 00:00:00 +0000
";

    #[test]
    fn the_privileged_check_trusts_only_a_notarized_installer_of_the_team() {
        let ours = PKGUTIL_REPORT.replace("Tailscale Inc. (W5364U7YZB)", "Benjamin Fleischer (3T5GSNBU6W)");
        assert!(trusted_by_script(&ours, TEAM));
        assert!(trusted_by_script(PKGUTIL_REPORT, "W5364U7YZB"), "the format pkgutil prints");
        assert!(!trusted_by_script(PKGUTIL_REPORT, TEAM), "another team");
        for (from, to) in [
            ("   Notarization: trusted by the Apple notary service\n", ""),
            (
                "Status: signed by a developer certificate issued by Apple for distribution",
                "Status: signed by a developer certificate issued by Apple (Development)",
            ),
            ("Status: signed by a developer certificate issued by Apple for distribution", "Status: no signature"),
            ("1. Developer ID Installer:", "1. Developer ID Application:"),
            ("Benjamin Fleischer (3T5GSNBU6W)", "Someone (3T5GSNBU6W) (ABCDE12345)"),
            (
                "1. Developer ID Installer: Benjamin Fleischer (3T5GSNBU6W)",
                "1. Developer ID Installer: Someone (ABCDE12345)",
            ),
        ] {
            let changed = ours.replace(from, to);
            assert_ne!(changed, ours, "{from}");
            assert!(!trusted_by_script(&changed, TEAM), "{to}");
        }
        // The team only further down the chain doesn't count.
        let lower = PKGUTIL_REPORT
            .replace("2. Developer ID Certification Authority", "2. Developer ID Installer: X (3T5GSNBU6W)");
        assert!(!trusted_by_script(&lower, TEAM));
        assert!(!trusted_by_script("", TEAM));
    }

    #[test]
    fn the_privileged_script_installs_only_its_own_checked_copy() {
        let program = install_program();
        assert!(program.contains("/usr/bin/mktemp -d /private/tmp/lockwell-macfuse."));
        assert!(program.contains("/bin/cp -- \"$1\" \"$work/macfuse.pkg\""));
        assert!(program.contains("/usr/sbin/pkgutil --check-signature \"$work/macfuse.pkg\""));
        assert!(program.contains(&format!("trusted {TEAM} ||")));
        assert!(program.contains("/usr/sbin/installer -pkg \"$work/macfuse.pkg\" -target /"));
        assert!(program.contains("trap '/bin/rm -rf \"$work\"' EXIT"));
        assert_eq!(program.matches("/usr/sbin/installer").count(), 1);
        assert_eq!(program.matches("$1").count(), 2, "the path is used once, to copy it, and the team once");
        // Run without privileges on a file that isn't a signed package: it stops at the check
        // with its message, before the installer, and leaves no copy behind.
        let tmp = tempfile::tempdir().unwrap();
        let fake = tmp.path().join("Install macFUSE.pkg");
        std::fs::write(&fake, b"not a package").unwrap();
        let copies = || {
            std::fs::read_dir("/private/tmp")
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("lockwell-macfuse."))
                .count()
        };
        let before = copies();
        let out = Command::new("/bin/sh").arg("-c").arg(&program).arg("lockwell-macfuse").arg(&fake).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stderr).contains(UNTRUSTED));
        assert_eq!(copies(), before, "the copy is removed");
    }

    #[test]
    fn the_download_must_be_the_pinned_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("macfuse.dmg");
        std::fs::write(&file, b"not macFUSE").unwrap();
        assert_eq!(check_sha256(&file).unwrap_err().code, ErrorCode::VerificationFailed);
        assert!(check_sha256(&tmp.path().join("missing.dmg")).is_err());
        assert_eq!(SHA256.len(), 64);
        assert!(URL.contains(&format!("macfuse-{VERSION}/macfuse-{VERSION}.dmg")));
    }

    #[test]
    fn the_switch_and_the_os_are_read_carefully() {
        assert_eq!(module_enabled(r#"["com.apple.fskit.apfs","io.macfuse.app.fsmodule.macfuse"]"#), Some(true));
        assert_eq!(module_enabled(r#"["io.macfuse.app.fsmodule.macfuse-local"]"#), Some(false));
        assert_eq!(module_enabled(r#"{"x":1}"#), None);
        assert_eq!(module_enabled("not json"), None);
        assert!(
            uses_fskit("26.7.1")
                && uses_fskit("15.4")
                && !uses_fskit("15.3.1")
                && !uses_fskit("14.7")
                && !uses_fskit("")
        );
        assert_eq!((major("5.5.0"), major("4.10"), major("")), (5, 4, 0));
        assert!(cancelled("execution error: User canceled. (-128)"));
        assert!(!cancelled("execution error: something else (-60005)"));
    }

    /// Downloads the pinned release and runs every check, without installing anything. Needs
    /// the network: `cargo test -p lockwell-desktop -- --ignored macfuse_download`.
    #[test]
    #[ignore]
    fn macfuse_download_passes_every_check() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path().join("macfuse.dmg");
        let status = Command::new("/usr/bin/curl")
            .args(["-fsSL", "--proto", "=https", "-o"])
            .arg(&image)
            .arg(URL)
            .status()
            .unwrap();
        assert!(status.success());
        check_sha256(&image).unwrap();
        let mount = tmp.path().join("image");
        std::fs::create_dir(&mount).unwrap();
        assert!(
            Command::new("/usr/bin/hdiutil")
                .args(["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint"])
                .arg(&mount)
                .arg(&image)
                .stdout(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        let verdict = Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "install", "-vv"])
            .arg(mount.join(PACKAGE))
            .output()
            .unwrap();
        // The privileged script copies the package with a plain `cp` and checks the copy, so
        // it must be a flat package that passes the script's own check.
        let flat = std::fs::symlink_metadata(mount.join(PACKAGE)).unwrap().is_file();
        let report =
            Command::new("/usr/sbin/pkgutil").arg("--check-signature").arg(mount.join(PACKAGE)).output().unwrap();
        let _ = Command::new("/usr/bin/hdiutil").arg("detach").arg(&mount).status();
        assert!(trusted_installer(&format!(
            "{}{}",
            String::from_utf8_lossy(&verdict.stdout),
            String::from_utf8_lossy(&verdict.stderr)
        )));
        assert!(flat, "the package is a single file");
        assert!(report.status.success());
        assert!(trusted_by_script(&String::from_utf8_lossy(&report.stdout), TEAM));
    }
}
