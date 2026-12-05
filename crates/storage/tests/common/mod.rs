//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use lockwell_core::OperationId;

pub fn op() -> OperationId {
    OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap()
}

pub fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

/// Names directly inside `dir`, sorted, lossy.
pub fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

/// Every path under `root` (relative, `/` separated, sorted), without following links.
pub fn tree(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            out.push(rel);
            if e.file_type().unwrap().is_dir() {
                walk(base, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// A sample user tree:
/// `a.txt`, `b.bin` (2 KiB), `docs/readme.md`, `docs/deep/x.dat`, `empty/`, `zero.txt` (0 bytes).
pub fn sample_tree(root: &Path) -> PathBuf {
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("b.bin"), &vec![7u8; 2048]);
    write(&root.join("docs").join("readme.md"), b"# readme");
    write(&root.join("docs").join("deep").join("x.dat"), b"deep data");
    fs::create_dir_all(root.join("empty")).unwrap();
    write(&root.join("zero.txt"), b"");
    root.to_path_buf()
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

/// Create a file symlink, or print why not and return false.
#[cfg(windows)]
pub fn try_symlink_file(link: &Path, target: &Path) -> bool {
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(e) => {
            println!(
                "SKIPPED symlink part: can't create a symbolic link without the privilege or Developer Mode ({e})"
            );
            false
        }
    }
}

#[cfg(windows)]
pub fn try_symlink_dir(link: &Path, target: &Path) -> bool {
    match std::os::windows::fs::symlink_dir(target, link) {
        Ok(()) => true,
        Err(e) => {
            println!(
                "SKIPPED symlink part: can't create a symbolic link without the privilege or Developer Mode ({e})"
            );
            false
        }
    }
}

#[cfg(windows)]
pub fn set_readonly(path: &Path) {
    let mut p = fs::metadata(path).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(path, p).unwrap();
}
