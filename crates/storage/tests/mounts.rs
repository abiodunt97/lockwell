//! A separate file system mounted inside a folder (audit finding: locking a folder deleted
//! the files of a disk image, network share or sshfs mount inside it). macOS mounts a disk
//! image with `hdiutil`, Linux a tmpfs and bind mounts in a user namespace. See
//! `src/test_mounts.rs` for when these skip.
#![cfg(any(target_os = "macos", target_os = "linux"))]

mod common;
#[path = "../src/test_mounts.rs"]
mod test_mounts;

use std::fs;

use common::write;
use lockwell_core::{CancelToken, ErrorCode};
use lockwell_storage::remove::{remove_app_owned_tree, remove_tree_verified};
use lockwell_storage::scan::{ScanIssue, ScanPolicy, scan_tree};
use test_mounts::with_mounts;

fn mount_point(rel: &str) -> ScanIssue {
    ScanIssue::MountPoint { rel: rel.into() }
}

/// The scan blocks a mounted file system and never lists it. The verified removal (which
/// rescans) and the app-owned removal refuse before deleting anything, so the mounted
/// files survive, and so does everything else.
#[test]
fn a_mounted_file_system_inside_blocks_and_is_never_entered() {
    with_mounts("a_mounted_file_system_inside_blocks_and_is_never_entered", |mounter| {
        let t = tempfile::tempdir().unwrap();
        let work = t.path().join("Work");
        write(&work.join("report.txt"), b"report");
        fs::create_dir_all(work.join("nas")).unwrap();
        let before = scan_tree(&work, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();

        let _nas = mounter.new_fs(&work.join("nas"));
        write(&work.join("nas").join("secret.txt"), b"on the share");
        let report = scan_tree(&work, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        assert_eq!(report.blocking, vec![mount_point("nas")]);
        assert!(report.inventory.entries.iter().all(|e| e.rel.to_slash_string() != "nas/secret.txt"));
        let err = report.into_inventory().unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe);
        assert!(err.message.contains("'nas' is a separate file system"), "{}", err.message);

        let err = remove_tree_verified(&work, &before, &ScanPolicy::default(), &CancelToken::new()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe, "{}", err.message);
        let err = remove_app_owned_tree(&work).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe, "{}", err.message);
        assert!(err.message.contains("'nas'") && err.message.contains("nothing was removed"), "{}", err.message);

        assert_eq!(fs::read(work.join("nas").join("secret.txt")).unwrap(), b"on the share");
        assert_eq!(fs::read(work.join("report.txt")).unwrap(), b"report");
    });
}

/// A folder that is itself the root of a mount can't be protected or removed as a tree:
/// renaming it aside would move the mount, and cleanup would empty it.
/// Linux: an automount point that isn't mounted yet (`autofs`, systemd `.automount`) is a
/// mount point, and the scan must not mount something there by looking at it. Set
/// `LOCKWELL_AUTOMOUNT_DIR` to a folder whose only entry, `auto`, is an automount point
/// nobody has triggered. Skipped without one.
#[cfg(target_os = "linux")]
#[test]
fn an_automount_point_blocks_and_isnt_triggered() {
    let Some(dir) = std::env::var_os("LOCKWELL_AUTOMOUNT_DIR") else {
        println!("SKIPPED: set LOCKWELL_AUTOMOUNT_DIR to a folder that holds an untriggered automount point");
        return;
    };
    let report = scan_tree(std::path::Path::new(&dir), &ScanPolicy::default(), &CancelToken::new()).unwrap();
    assert_eq!(report.blocking, vec![mount_point("auto")]);
}

#[test]
fn the_root_of_a_mount_blocks_itself() {
    with_mounts("the_root_of_a_mount_blocks_itself", |mounter| {
        let t = tempfile::tempdir().unwrap();
        let nas = t.path().join("nas");
        fs::create_dir(&nas).unwrap();
        let _nas = mounter.new_fs(&nas);
        write(&nas.join("secret.txt"), b"on the share");
        let report = scan_tree(&nas, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        assert_eq!(report.blocking, vec![mount_point(".")]);
        assert!(report.inventory.entries.is_empty(), "nothing on the mount is listed");
        let err = report.into_inventory().unwrap_err();
        assert!(err.message.contains("the folder is the root of a separate drive"), "{}", err.message);
        assert_eq!(remove_app_owned_tree(&nas).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(fs::read(nas.join("secret.txt")).unwrap(), b"on the share");
    });
}

/// Linux: a bind mount from the same file system has the same device as the folder it's
/// in. The kernel still reports it as a mount root, and that blocks too: a folder, and a
/// file bind-mounted over a file.
#[cfg(target_os = "linux")]
#[test]
fn bind_mounts_from_the_same_file_system_block() {
    with_mounts("bind_mounts_from_the_same_file_system_block", |mounter| {
        let t = tempfile::tempdir().unwrap();
        let elsewhere = t.path().join("elsewhere");
        write(&elsewhere.join("precious.txt"), b"elsewhere");
        write(&t.path().join("other.txt"), b"other file");
        let work = t.path().join("Work");
        fs::create_dir_all(work.join("bound")).unwrap();
        write(&work.join("notes.txt"), b"notes");
        let _dir = mounter.bind(&elsewhere, &work.join("bound")).expect("Linux has bind mounts");
        let _file = mounter.bind(&t.path().join("other.txt"), &work.join("notes.txt")).expect("Linux has bind mounts");
        let report = scan_tree(&work, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        assert_eq!(report.blocking, vec![mount_point("bound"), mount_point("notes.txt")]);
        assert_eq!(remove_app_owned_tree(&work).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(fs::read(elsewhere.join("precious.txt")).unwrap(), b"elsewhere");
        assert_eq!(fs::read(t.path().join("other.txt")).unwrap(), b"other file");
    });
}

/// macOS: set an extended attribute the scan accepts (Finder tags) on `path`. On a volume
/// without native extended attributes macOS keeps it in a `._` file next to `path`.
#[cfg(target_os = "macos")]
fn tag(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let value = b"tag";
    // SAFETY: both strings are NUL-terminated and `value` is readable for its length.
    let r = unsafe {
        libc::setxattr(c.as_ptr(), c"com.apple.metadata:_kMDItemUserTags".as_ptr(), value.as_ptr().cast(), 3, 0, 0)
    };
    assert_eq!(r, 0, "setxattr {}: {}", path.display(), std::io::Error::last_os_error());
}

/// macOS on FAT (and exFAT, and SMB shares without streams): every file or folder with an
/// extended attribute gets a `._` file next to it, which macOS won't list attributes of
/// (`EPERM`) and deletes itself along with its file. The scan accepts them, and both
/// removals finish, also where a name sorts before its `._` file (`-a` before `._-a`, as
/// about 1 in 64 encrypted names do).
#[cfg(target_os = "macos")]
#[test]
fn appledouble_files_on_fat_are_scanned_and_removed() {
    with_mounts("appledouble_files_on_fat_are_scanned_and_removed", |mounter| {
        let t = tempfile::tempdir().unwrap();
        let volume = t.path().join("fat");
        fs::create_dir(&volume).unwrap();
        let _fat = mounter.new_volume(&volume, "MS-DOS", "8m");
        for root in ["Work", "staging"] {
            let root = volume.join(root);
            for rel in ["-a", "b.txt", "sub/-c", "sub/d.txt", "caf\u{e9}.txt"] {
                write(&root.join(rel), rel.as_bytes());
                tag(&root.join(rel));
            }
            fs::create_dir(root.join("-dir")).unwrap();
            tag(&root.join("-dir"));
            tag(&root.join("sub"));
        }
        let work = volume.join("Work");
        let listed = common::names_in(&work);
        assert!(listed.contains(&"._-a".to_string()) && listed.contains(&"._-dir".to_string()), "{listed:?}");

        let report = scan_tree(&work, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        assert_eq!(report.blocking, Vec::<ScanIssue>::new(), "the ._ files are ordinary files to the scan");
        let inventory = report.into_inventory().unwrap();
        assert!(inventory.entries.iter().any(|e| e.rel.to_slash_string() == "._-a"));
        remove_tree_verified(&work, &inventory, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        remove_app_owned_tree(&volume.join("staging")).unwrap();
        let left = common::names_in(&volume);
        assert!(!left.iter().any(|n| n.contains("Work") || n.contains("staging")), "{left:?}");
    });
}

/// macOS 26 on exFAT (FSKit): no rename without replacing, so the probe says so, and its
/// test folder goes. exFAT lists a composed name decomposed and can't delete the file by
/// that name, which left the folder behind with an `INTERNAL` error.
#[cfg(target_os = "macos")]
#[test]
fn probe_on_exfat_answers_and_leaves_nothing() {
    with_mounts("probe_on_exfat_answers_and_leaves_nothing", |mounter| {
        let t = tempfile::tempdir().unwrap();
        let volume = t.path().join("exfat");
        fs::create_dir(&volume).unwrap();
        let _exfat = mounter.new_volume(&volume, "ExFAT", "8m");
        let dir = volume.join("share");
        fs::create_dir(&dir).unwrap();
        let caps = lockwell_storage::probe::probe_capabilities(&dir, common::op()).unwrap();
        assert!(caps.exclusive_dir_create && caps.atomic_replace_file, "{caps:?}");
        if !caps.no_replace_file_rename {
            let err = lockwell_storage::probe::require_safe_semantics(&caps).unwrap_err();
            assert_eq!(err.code, ErrorCode::UnsupportedFs);
        }
        assert_eq!(common::names_in(&dir), Vec::<String>::new(), "the probe folder is gone");
    });
}
