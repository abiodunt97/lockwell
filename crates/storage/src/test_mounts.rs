//! Test helper: a separate file system mounted inside a test folder, without admin rights.
//!
//! * macOS: a 2 MB APFS disk image, attached with `hdiutil` at a folder (no admin rights
//!   needed) and detached when the guard drops: `diskutil unmountDisk force`, then
//!   `hdiutil detach`, because a plain detach can report the disk busy.
//! * Linux: the test runs itself again in a new user and mount namespace (`unshare --user
//!   --map-root-user --mount`), where it may mount a tmpfs or a bind mount. The mounts
//!   vanish with the namespace. The kernel and container must allow user namespaces
//!   (Docker needs `--cap-add SYS_ADMIN`).
//!
//! Where that isn't possible the test prints `SKIPPED` and why, and passes, unless
//! `LOCKWELL_EXPECT_STORAGE_MOUNT=1` (or `LOCKWELL_EXPECT_MOUNT=1` when unset) requires them.
//!
//! The integration tests include this file with `#[path]`, so it only uses `std`, `libc`
//! and `tempfile`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

const EXPECT_MOUNT_ENV: &str = "LOCKWELL_EXPECT_MOUNT";
const EXPECT_STORAGE_MOUNT_ENV: &str = "LOCKWELL_EXPECT_STORAGE_MOUNT";
#[cfg(target_os = "linux")]
const CHILD_ENV: &str = "LOCKWELL_TEST_IN_MOUNT_NAMESPACE";

/// A mount test can't run here: a failure with `LOCKWELL_EXPECT_MOUNT=1`, a skip otherwise.
fn unavailable(test: &str, why: &str) {
    let required_by = if std::env::var_os(EXPECT_STORAGE_MOUNT_ENV).is_some() {
        EXPECT_STORAGE_MOUNT_ENV
    } else {
        EXPECT_MOUNT_ENV
    };
    assert!(std::env::var(required_by).as_deref() != Ok("1"), "{test}: {required_by}=1 but {why}");
    println!("SKIPPED {test}: {why}");
}

/// Panic payload of a mount that can't be made here. [`with_mounts`] turns it into a skip.
#[cfg(target_os = "macos")]
struct Unavailable(String);

/// Run `body` where it can mount file systems through the [`Mounter`] it gets. `test` is
/// the test's full name as `--exact` wants it (for example `remove::tests::name`): on Linux
/// the test runs again under that name in a namespace, and `body` runs there.
pub fn with_mounts(test: &str, body: impl FnOnce(&Mounter)) {
    #[cfg(target_os = "macos")]
    {
        if !Path::new("/usr/bin/hdiutil").exists() {
            unavailable(test, "hdiutil isn't installed");
            return;
        }
        let mounter = Mounter { test: test.to_string() };
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mounter))) {
            match payload.downcast::<Unavailable>() {
                Ok(why) => unavailable(test, &why.0),
                Err(other) => std::panic::resume_unwind(other),
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os(CHILD_ENV).is_some() {
            body(&Mounter { test: test.to_string() });
            return;
        }
        let namespace = ["--user", "--map-root-user", "--mount", "--"];
        // A real mount, because some systems (Ubuntu's AppArmor rules) allow the namespace
        // but not mounting in it.
        let probe = tempfile::tempdir().expect("a folder for the probe mount");
        match Command::new("unshare").args(namespace).args(["mount", "-t", "tmpfs", "probe"]).arg(probe.path()).output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let why = String::from_utf8_lossy(&out.stderr);
                unavailable(test, &format!("this system doesn't allow a mount in a user namespace ({})", why.trim()));
                return;
            }
            Err(e) => {
                unavailable(test, &format!("unshare can't run ({e})"));
                return;
            }
        }
        let exe = std::env::current_exe().expect("the test binary's path");
        let out = Command::new("unshare")
            .args(namespace)
            .arg(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run the test in a namespace");
        let stdout = String::from_utf8_lossy(&out.stdout);
        print!("{stdout}");
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{test} failed in its mount namespace");
        assert!(stdout.contains("1 passed"), "{test} didn't run in its mount namespace");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = body;
        unavailable(test, "there's no mount helper for this platform");
    }
}

/// Mounts file systems for one test.
pub struct Mounter {
    test: String,
}

/// A mounted file system. Unmounted when dropped, before the folders around it go.
pub struct Mounted {
    at: PathBuf,
    /// macOS: the whole disks the image attached as, the image's own first.
    disks: Vec<String>,
    /// macOS: the folder that holds the disk image, outside the test's tree.
    _image_dir: Option<tempfile::TempDir>,
}

impl Mounter {
    /// Mount a new, empty file system at the existing empty folder `at`.
    #[cfg(target_os = "macos")]
    pub fn new_fs(&self, at: &Path) -> Mounted {
        self.new_volume(at, "APFS", "2m")
    }

    /// macOS: mount a new, empty disk image with the file system `fs` (as `hdiutil create
    /// -fs` names it: `APFS`, `MS-DOS`, `ExFAT`) of `size` (`2m`) at the existing empty
    /// folder `at`.
    #[cfg(target_os = "macos")]
    pub fn new_volume(&self, at: &Path, fs: &str, size: &str) -> Mounted {
        let image_dir = tempfile::tempdir().expect("a folder for the disk image");
        let image = image_dir.path().join("lockwell-test.dmg");
        let created = Command::new("/usr/bin/hdiutil")
            .args(["create", "-quiet", "-size", size, "-fs", fs, "-volname", "LWTEST"])
            .arg(&image)
            .output()
            .expect("run hdiutil create");
        if !created.status.success() {
            std::panic::panic_any(Unavailable(format!("hdiutil can't create a disk image here: {created:?}")));
        }
        let attached = Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nobrowse", "-noverify", "-noautoopen", "-mountpoint"])
            .arg(at)
            .arg(&image)
            .output()
            .expect("run hdiutil attach");
        let disks = whole_disks(&String::from_utf8_lossy(&attached.stdout));
        // Made before the check, so whatever did attach is detached again.
        let mounted = Mounted { at: at.to_path_buf(), disks, _image_dir: Some(image_dir) };
        if !attached.status.success() {
            std::panic::panic_any(Unavailable(format!("hdiutil can't attach a disk image here: {attached:?}")));
        }
        mounted
    }

    /// Mount a new, empty tmpfs at the existing empty folder `at`.
    #[cfg(target_os = "linux")]
    pub fn new_fs(&self, at: &Path) -> Mounted {
        mount(Some("tmpfs"), at, Some("tmpfs"), 0).unwrap_or_else(|e| panic!("{}: mount tmpfs: {e}", self.test));
        Mounted { at: at.to_path_buf(), disks: Vec::new(), _image_dir: None }
    }

    /// Bind-mount the folder or file `from` at `to`, which must exist and be the same kind.
    /// `None` on macOS, which has no bind mounts.
    #[cfg(target_os = "linux")]
    pub fn bind(&self, from: &Path, to: &Path) -> Option<Mounted> {
        let from = from.to_str().expect("a Unicode path");
        mount(Some(from), to, None, libc::MS_BIND).unwrap_or_else(|e| panic!("{}: bind mount: {e}", self.test));
        Some(Mounted { at: to.to_path_buf(), disks: Vec::new(), _image_dir: None })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn bind(&self, _from: &Path, _to: &Path) -> Option<Mounted> {
        None
    }
}

/// The whole disks (`disk4`, not `disk4s1`) in `hdiutil attach` output, in order.
#[cfg(target_os = "macos")]
fn whole_disks(output: &str) -> Vec<String> {
    let mut disks: Vec<String> = Vec::new();
    for line in output.lines() {
        let Some(dev) = line.split_whitespace().next().and_then(|d| d.strip_prefix("/dev/")) else { continue };
        let Some(number) = dev.strip_prefix("disk") else { continue };
        let digits: String = number.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            continue;
        }
        let disk = format!("disk{digits}");
        if !disks.contains(&disk) {
            disks.push(disk);
        }
    }
    disks
}

#[cfg(target_os = "linux")]
fn mount(source: Option<&str>, at: &Path, fstype: Option<&str>, flags: libc::c_ulong) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cstring = |s: &str| CString::new(s).expect("no NUL byte");
    let target = CString::new(at.as_os_str().as_bytes()).expect("no NUL byte");
    let source = source.map(cstring);
    let fstype = fstype.map(cstring);
    let ptr = |s: &Option<CString>| s.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    // SAFETY: every pointer is null or a NUL-terminated string that lives across the call.
    // No file system data is passed.
    let r = unsafe { libc::mount(ptr(&source), target.as_ptr(), ptr(&fstype), flags, std::ptr::null()) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

impl Drop for Mounted {
    #[cfg(target_os = "macos")]
    fn drop(&mut self) {
        // The image's own disk comes first, then the APFS container made from it.
        for disk in self.disks.iter().rev() {
            let _ = Command::new("/usr/sbin/diskutil").args(["unmountDisk", "force", disk]).output();
        }
        if let Some(disk) = self.disks.first() {
            let detached = Command::new("/usr/bin/hdiutil").args(["detach", disk]).output();
            if !matches!(&detached, Ok(out) if out.status.success()) {
                let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", disk]).output();
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn drop(&mut self) {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(target) = std::ffi::CString::new(self.at.as_os_str().as_bytes()) {
            // SAFETY: `target` is NUL-terminated and lives across the call.
            unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn drop(&mut self) {}
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    #[test]
    fn whole_disks_come_from_attach_output() {
        let output = "/dev/disk4          \tGUID_partition_scheme          \t\n\
                      /dev/disk4s1        \tApple_APFS                     \t\n\
                      /dev/disk5          \tEF57347C-0000-11AA-AA11-0030654\t\n\
                      /dev/disk5s1        \t41504653-0000-11AA-AA11-0030654\t/tmp/x/nas\n";
        assert_eq!(super::whole_disks(output), ["disk4", "disk5"]);
        assert!(super::whole_disks("").is_empty());
    }
}
