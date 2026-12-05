//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockwell_core::{EngineVaultId, ErrorCode, ItemKind, LwResult, OperationId, PackageId, PackageLayout};
use lockwell_descriptor::{Descriptor, MASTERKEY_FILE, VAULT_CONFIG_FILE, to_bytes};

pub const PACKAGE: &str = "8c3e7ab9-5f94-4b76-a0a5-786cba9888bd";
pub const VAULT: &str = "b5d77645-c6e4-4b1a-9b75-292837438940";

/// The example from plan section 5.1, byte for byte as `to_bytes` writes it.
pub const EXAMPLE: &str = "{\n  \"magic\": \"Lockwell\",\n  \"schemaVersion\": 1,\n  \"kind\": \"directory\",\n  \"packageId\": \"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\",\n  \"engine\": \"cryptomator-v8\",\n  \"engineVaultId\": \"b5d77645-c6e4-4b1a-9b75-292837438940\"\n}\n";

pub fn package_id() -> PackageId {
    PackageId::parse(PACKAGE).unwrap()
}

pub fn vault_id() -> EngineVaultId {
    EngineVaultId::parse(VAULT).unwrap()
}

pub fn op() -> OperationId {
    OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap()
}

pub fn descriptor(kind: ItemKind) -> Descriptor {
    Descriptor::new(kind, package_id(), vault_id())
}

pub fn code<T: std::fmt::Debug>(result: LwResult<T>) -> ErrorCode {
    result.unwrap_err().code
}

/// Create the payload directories and the 2 engine files for `id` under `parent`.
pub fn make_payload(parent: &Path, id: PackageId) -> PackageLayout {
    let layout = PackageLayout::new(parent, id);
    fs::create_dir_all(&layout.vault_dir).unwrap();
    fs::write(layout.vault_dir.join(VAULT_CONFIG_FILE), b"opaque config").unwrap();
    fs::write(layout.vault_dir.join(MASTERKEY_FILE), b"opaque key file").unwrap();
    layout
}

/// A complete package: launcher `<parent>/<stem>.<ext>` plus payload. Returns the launcher path.
pub fn make_package(parent: &Path, stem: &str, kind: ItemKind) -> PathBuf {
    make_payload(parent, package_id());
    let launcher = parent.join(format!("{stem}.{}", kind.extension()));
    fs::write(&launcher, to_bytes(&descriptor(kind))).unwrap();
    launcher
}

/// Every entry under `root` with its type, size and modification time, without following
/// links. Used to prove that read-only calls change nothing.
pub fn snapshot(root: &Path) -> Vec<(String, String, u64, Option<SystemTime>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, String, u64, Option<SystemTime>)>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let ft = meta.file_type();
            let kind = if ft.is_symlink() {
                "link"
            } else if ft.is_dir() {
                "dir"
            } else {
                "file"
            };
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            out.push((rel, kind.to_owned(), meta.len(), meta.modified().ok()));
            if kind == "dir" {
                walk(base, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// Names directly inside `dir`, sorted, lossy.
pub fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

/// Create a directory junction (no administrator rights needed).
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

/// A link to a directory: a junction on Windows, a symlink on Unix.
pub fn dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    junction(link, target);
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// A link to a file: a symlink where the OS allows it. Returns false when it can't be made.
pub fn file_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        try_symlink_file(link, target)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
        true
    }
}
