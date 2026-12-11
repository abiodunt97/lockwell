mod common;

use std::fs;
use std::time::{Duration, SystemTime};

use common::{sample_tree, tree, write};
use lockwell_core::{CancelToken, ErrorCode};
use lockwell_storage::remove::{RemoveReport, remove_app_owned_tree, remove_tree_verified};
use lockwell_storage::scan::{Inventory, ScanPolicy, diff_inventories, scan_tree};

fn inventory(root: &std::path::Path) -> Inventory {
    scan_tree(root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap()
}

fn remove(root: &std::path::Path, expected: &Inventory) -> lockwell_core::LwResult<RemoveReport> {
    remove_tree_verified(root, expected, &ScanPolicy::default(), &CancelToken::new())
}

#[test]
fn removes_everything_when_unchanged() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("Personal.lockwell-retired-x");
    sample_tree(&root);
    fs::create_dir_all(root.join("empty2").join("nested-empty")).unwrap();
    #[cfg(windows)]
    {
        common::set_readonly(&root.join("a.txt"));
        common::set_readonly(&root.join("docs").join("deep").join("x.dat"));
        common::set_readonly(&root.join("docs").join("deep"));
    }
    let expected = inventory(&root);
    let report = remove(&root, &expected).unwrap();
    assert_eq!(report, RemoveReport { files_removed: 5, dirs_removed: 6 });
    assert!(!root.exists());
    assert!(fs::read_dir(t.path()).unwrap().next().is_none());
}

/// Linux FAT and exFAT, and CIFS mounted with `noserverino`, give an item a new inode number
/// each time the kernel loads it, and exFAT doesn't keep the change time it shows. Neither
/// may make an unchanged folder look changed, and a file put in another's place with the
/// same size and modification time is still refused (by its creation time). Set
/// `LOCKWELL_FAT_DIR` to a writable folder on such a drive or mount, and run as root so the
/// test can make the kernel load everything again. Skipped without one.
#[test]
fn a_drive_that_renumbers_inodes_still_removes_only_what_was_verified() {
    let Some(dir) = std::env::var_os("LOCKWELL_FAT_DIR") else {
        println!("SKIPPED: set LOCKWELL_FAT_DIR to a folder on a FAT or exFAT drive");
        return;
    };
    // The kernel forgets every folder and file nothing holds open, so each is loaded again.
    let forget = || {
        let _ = std::process::Command::new("sync").status();
        if fs::write("/proc/sys/vm/drop_caches", "2").is_err() {
            println!("can't drop the kernel's caches (not root), so inode numbers may not change");
        }
    };
    let t = tempfile::Builder::new().prefix("lockwell-fat-").tempdir_in(dir).unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    #[cfg(target_os = "linux")]
    assert!(expected.entries.iter().all(|e| e.file_id.is_none()), "{:?}", expected.entries);
    forget();
    assert!(diff_inventories(&expected, &inventory(&root)).is_empty());
    forget();
    assert_eq!(remove(&root, &expected).unwrap(), RemoveReport { files_removed: 5, dirs_removed: 4 });
    assert!(!root.exists());

    // A file put in another's place with the same size and modification time.
    let root = sample_tree(&t.path().join("r2"));
    let expected = inventory(&root);
    std::thread::sleep(Duration::from_millis(50));
    let modified = fs::metadata(root.join("a.txt")).unwrap().modified().unwrap();
    write(&root.join("a.new"), b"ALPHA");
    fs::File::options().write(true).open(root.join("a.new")).unwrap().set_modified(modified).unwrap();
    fs::rename(root.join("a.new"), root.join("a.txt")).unwrap();
    forget();
    let err = remove(&root, &expected).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceChanged, "{}", err.message);
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"ALPHA");

    // An app-owned tree goes as a whole.
    forget();
    remove_app_owned_tree(&root).unwrap();
    assert!(!root.exists());
}

#[test]
fn refuses_when_a_file_was_added() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    let before = tree(&root);
    write(&root.join("docs").join("new.txt"), b"new");
    let err = remove(&root, &expected).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceChanged);
    assert!(err.message.contains("docs/new.txt"), "{}", err.message);
    let mut after = before.clone();
    after.push("docs/new.txt".into());
    after.sort();
    assert_eq!(tree(&root), after, "nothing was deleted");
}

#[test]
fn refuses_when_a_file_was_removed() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    fs::remove_file(root.join("b.bin")).unwrap();
    let before = tree(&root);
    assert_eq!(remove(&root, &expected).unwrap_err().code, ErrorCode::SourceChanged);
    assert_eq!(tree(&root), before);
}

#[test]
fn refuses_when_a_file_was_resized_or_touched() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    fs::write(root.join("a.txt"), b"alpha plus more").unwrap();
    let before = tree(&root);
    assert_eq!(remove(&root, &expected).unwrap_err().code, ErrorCode::SourceChanged);
    assert_eq!(tree(&root), before);
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"alpha plus more");

    // Same size, new modification time.
    let root2 = sample_tree(&t.path().join("r2"));
    let expected2 = inventory(&root2);
    let f = fs::File::options().write(true).open(root2.join("zero.txt")).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
    drop(f);
    assert_eq!(remove(&root2, &expected2).unwrap_err().code, ErrorCode::SourceChanged);
    assert!(root2.join("zero.txt").exists());
}

/// A file swapped for a different file with the same size and modification time after
/// the caller's verification scan isn't the verified file. Its content was never compared
/// with the vault, so it must not be deleted.
#[test]
fn refuses_when_a_file_was_replaced_by_a_lookalike() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    let mtime = fs::symlink_metadata(root.join("a.txt")).unwrap().modified().unwrap();
    // Created while a.txt still exists, so it can't reuse its file ID.
    let lookalike = t.path().join("lookalike.txt");
    fs::write(&lookalike, b"ALPHA").unwrap();
    let f = fs::File::options().write(true).open(&lookalike).unwrap();
    f.set_modified(mtime).unwrap();
    drop(f);
    fs::rename(&lookalike, root.join("a.txt")).unwrap();
    assert_eq!(fs::symlink_metadata(root.join("a.txt")).unwrap().modified().unwrap(), mtime);
    let before = tree(&root);

    let err = remove(&root, &expected).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceChanged, "{}", err.message);
    assert!(err.message.contains("a.txt"), "{}", err.message);
    assert_eq!(tree(&root), before, "nothing was deleted");
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"ALPHA");
}

#[test]
fn cancel_before_start_deletes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let expected = inventory(&root);
    let before = tree(&root);
    let cancel = CancelToken::new();
    cancel.cancel();
    let err = remove_tree_verified(&root, &expected, &ScanPolicy::default(), &cancel).unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    assert_eq!(tree(&root), before);
}

#[test]
fn app_owned_tree_is_removed_completely() {
    let t = tempfile::tempdir().unwrap();
    let staging = t.path().join(".staging-x");
    sample_tree(&staging);
    #[cfg(windows)]
    common::set_readonly(&staging.join("b.bin"));
    let report = remove_app_owned_tree(&staging).unwrap();
    assert_eq!(report, RemoveReport { files_removed: 5, dirs_removed: 4 });
    assert!(!staging.exists());
    assert_eq!(remove_app_owned_tree(&staging).unwrap_err().code, ErrorCode::PayloadMissing);
}

#[cfg(windows)]
mod windows {
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;
    use crate::common::{junction, try_symlink_dir};

    /// CRITICAL: a junction inside the tree must stop removal and the junction target's
    /// content must survive.
    #[test]
    fn verified_removal_refuses_a_junction_and_target_survives() {
        let t = tempfile::tempdir().unwrap();
        let outside = t.path().join("outside");
        write(&outside.join("precious.txt"), b"must survive");
        write(&outside.join("sub").join("more.txt"), b"also");
        let root = sample_tree(&t.path().join("r"));
        let expected = inventory(&root);
        junction(&root.join("docs").join("link"), &outside);
        let before = tree(&root);

        let err = remove(&root, &expected).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe);
        assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"must survive");
        assert_eq!(fs::read(outside.join("sub").join("more.txt")).unwrap(), b"also");
        assert_eq!(tree(&root), before, "nothing in the tree was deleted");

        // Even with an expected inventory taken after the junction appeared, the rescan
        // blocks it.
        let report = scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap();
        let err = remove(&root, &report.inventory).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe);
        assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"must survive");
    }

    /// CRITICAL: same for app-owned trees.
    #[test]
    fn app_owned_removal_refuses_a_junction_and_target_survives() {
        let t = tempfile::tempdir().unwrap();
        let outside = t.path().join("outside");
        write(&outside.join("precious.txt"), b"must survive");
        let staging = sample_tree(&t.path().join(".staging-x"));
        junction(&staging.join("docs").join("deep").join("link"), &outside);
        let before = tree(&staging);

        let err = remove_app_owned_tree(&staging).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathUnsafe);
        assert!(err.message.contains("docs/deep/link"), "{}", err.message);
        assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"must survive");
        assert_eq!(tree(&staging), before, "nothing was deleted");

        // A junction as the root is refused too, and its target is untouched.
        let j = t.path().join("rootlink");
        junction(&j, &outside);
        assert_eq!(remove_app_owned_tree(&j).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"must survive");
        assert!(j.exists());
    }

    #[test]
    fn directory_symlink_inside_is_refused_when_creatable() {
        let t = tempfile::tempdir().unwrap();
        let outside = t.path().join("outside");
        write(&outside.join("precious.txt"), b"must survive");
        let staging = sample_tree(&t.path().join("s"));
        if try_symlink_dir(&staging.join("dl"), &outside) {
            assert_eq!(remove_app_owned_tree(&staging).unwrap_err().code, ErrorCode::PathUnsafe);
            let expected = scan_tree(&staging, &ScanPolicy::default(), &CancelToken::new()).unwrap().inventory;
            assert_eq!(remove(&staging, &expected).unwrap_err().code, ErrorCode::PathUnsafe);
            assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"must survive");
        }
    }

    #[test]
    fn hard_link_inside_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("r"));
        let expected = inventory(&root);
        fs::hard_link(root.join("a.txt"), t.path().join("outside-link.txt")).unwrap();
        assert_eq!(remove(&root, &expected).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(root.join("a.txt").exists());
    }

    #[test]
    fn locked_file_first_gives_item_busy_and_deletes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("r"));
        let expected = inventory(&root);
        let before = tree(&root);
        // "a.txt" is the first file removed. Open it without any sharing.
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(root.join("a.txt")).unwrap();
        let err = remove(&root, &expected).unwrap_err();
        drop(lock);
        assert_eq!(err.code, ErrorCode::ItemBusy, "{}", err.message);
        assert_eq!(tree(&root), before);
    }

    /// Windows refuses to delete a program file while it runs (STATUS_CANNOT_DELETE, shown as
    /// access denied), after the file was opened for deletion. That refusal of the very first
    /// delete request removed nothing, so it's a clean failure, not
    /// PLAINTEXT_CLEANUP_INCOMPLETE.
    #[test]
    fn refused_first_delete_request_deletes_nothing_and_is_a_clean_failure() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("r");
        fs::create_dir(&root).unwrap();
        let system =
            std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        // "a.exe" sorts first, so it's the first delete request.
        fs::copy(system.join("System32").join("PING.EXE"), root.join("a.exe")).unwrap();
        write(&root.join("b.txt"), b"plaintext that must stay");
        let mut running = std::process::Command::new(root.join("a.exe"))
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Let the loader map the program file.
        std::thread::sleep(Duration::from_millis(500));
        let expected = inventory(&root);
        let before = tree(&root);
        let result = remove(&root, &expected);
        let _ = running.kill();
        let _ = running.wait();
        let err = result.unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(err.message.contains("nothing was removed"), "{}", err.message);
        assert!(err.message.contains("a.exe"), "{}", err.message);
        assert_eq!(tree(&root), before);
        assert_eq!(fs::read(root.join("b.txt")).unwrap(), b"plaintext that must stay");
    }

    #[test]
    fn failure_after_first_deletion_is_cleanup_incomplete() {
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("r"));
        let expected = inventory(&root);
        // "b.bin" comes after "a.txt", so one file is already gone when this one fails.
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(root.join("b.bin")).unwrap();
        let err = remove(&root, &expected).unwrap_err();
        drop(lock);
        assert_eq!(err.code, ErrorCode::PlaintextCleanupIncomplete, "{}", err.message);
        assert!(err.message.contains("removed 1 files"), "{}", err.message);
        assert!(err.message.contains("b.bin"), "{}", err.message);
        assert!(!root.join("a.txt").exists());
        assert!(root.join("b.bin").exists());
    }
}
