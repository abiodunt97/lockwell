//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use lockwell_core::layout::{CLAIM_DIR, CLAIM_FILE, TXN_MARKER_FILE};

/// A temp dir with an existing package folder. Returns the coordination path inside it
/// (not created yet).
pub fn package() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let pkg = t.path().join("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd");
    fs::create_dir(&pkg).unwrap();
    let coord = pkg.join("coordination");
    (t, coord)
}

pub fn claim_dir(coord: &Path) -> PathBuf {
    coord.join(CLAIM_DIR)
}

pub fn claim_file(coord: &Path) -> PathBuf {
    coord.join(CLAIM_DIR).join(CLAIM_FILE)
}

pub fn txn_file(coord: &Path) -> PathBuf {
    coord.join(TXN_MARKER_FILE)
}

/// Names directly inside `dir`, sorted. Empty when `dir` doesn't exist.
pub fn names(dir: &Path) -> Vec<String> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = read.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[cfg(windows)]
pub fn junction(link: &Path, target: &Path) {
    let out = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("run mklink");
    assert!(
        out.status.success(),
        "mklink /J failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A link to a directory that the platform can make without privileges: a junction on
/// Windows, a symlink on Unix.
pub fn dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    junction(link, target);
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// Create a file symlink, or print why not and return false.
pub fn try_symlink_file(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(target, link);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, link);
    match made {
        Ok(()) => true,
        Err(e) => {
            println!("SKIPPED symlink part: can't create a symbolic link here ({e})");
            false
        }
    }
}
