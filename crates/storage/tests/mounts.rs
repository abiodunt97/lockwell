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
