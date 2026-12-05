//! Single-file scans, verified single-file removal and the volume label (protecting one file,
//! plan section 10).
mod common;

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use common::write;
use lockwell_core::{CancelToken, ErrorCode};
use lockwell_storage::hash::hash_inventory_files;
use lockwell_storage::remove::remove_file_verified;
use lockwell_storage::scan::{Inventory, InventoryKind, ScanIssue, ScanPolicy, diff_inventories, scan_file};

fn scan(path: &Path) -> lockwell_storage::scan::ScanReport {
    scan_file(path, &ScanPolicy::default(), &CancelToken::new()).unwrap()
}

fn inventory(path: &Path) -> Inventory {
    scan(path).into_inventory().unwrap()
}

fn remove(path: &Path, expected: &Inventory) -> lockwell_core::LwResult<lockwell_storage::remove::RemoveReport> {
    remove_file_verified(path, expected, &ScanPolicy::default(), &CancelToken::new())
}

#[test]
fn a_file_scans_as_a_one_entry_inventory_of_its_folder() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("Tax return 2024");
    write(&file, b"synthetic return");
    write(&t.path().join("neighbour.txt"), b"not part of it");
    let inv = inventory(&file);
    assert_eq!(inv.root, t.path());
    assert_eq!((inv.files, inv.dirs, inv.bytes), (1, 0, 16));
    assert_eq!(inv.entries.len(), 1);
    assert_eq!(inv.entries[0].rel.nfc_key(), "Tax return 2024");
    assert_eq!(inv.entries[0].kind, InventoryKind::File);
    assert!(inv.warnings.is_empty());
    // The tree tools work on it unchanged.
    let digests = hash_inventory_files(&inv, &mut lockwell_core::NoProgress, &CancelToken::new()).unwrap();
    assert_eq!(digests["Tax return 2024"].size, 16);
    assert!(diff_inventories(&inv, &inventory(&file)).is_empty());
}

#[test]
fn folders_missing_files_and_bad_paths_are_invalid_selections() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("folder")).unwrap();
    let code = |p: &Path| scan_file(p, &ScanPolicy::default(), &CancelToken::new()).unwrap_err().code;
    assert_eq!(code(&t.path().join("folder")), ErrorCode::InvalidSelection);
    assert_eq!(code(&t.path().join("missing.txt")), ErrorCode::InvalidSelection);
    assert_eq!(code(&t.path().join("no such folder").join("x.txt")), ErrorCode::PayloadMissing);
    let cancelled = CancelToken::new();
    cancelled.cancel();
    write(&t.path().join("a.txt"), b"a");
    assert_eq!(
        scan_file(&t.path().join("a.txt"), &ScanPolicy::default(), &cancelled).unwrap_err().code,
        ErrorCode::Cancelled
    );
}

#[test]
fn the_files_own_name_isnt_checked_and_read_only_files_warn() {
    let t = tempfile::tempdir().unwrap();
    // Like the root of a tree scan: Lockwell scans its own retired copies under reserved
    // names, and callers check a selection's name themselves.
    let retired = t.path().join("Passport.pdf.lockwell-retired-11111111-2222-4333-8444-555555555555");
    write(&retired, b"r");
    assert!(scan(&retired).blocking.is_empty());
    let file = t.path().join("readonly.txt");
    write(&file, b"r");
    let mut perms = fs::metadata(&file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&file, perms).unwrap();
    let inv = inventory(&file);
    assert_eq!(inv.warnings, vec![ScanIssue::ReadOnly { rel: "readonly.txt".into() }]);
    lockwell_storage::fsx::clear_readonly(&file).unwrap();
}

#[test]
fn verified_removal_deletes_only_the_verified_file() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("Passport.pdf");
    write(&file, b"synthetic passport bytes");
    write(&t.path().join("neighbour.txt"), b"kept");
    let expected = inventory(&file);
    let report = remove(&file, &expected).unwrap();
    assert_eq!(report.files_removed, 1);
    assert!(!file.exists());
    assert_eq!(fs::read(t.path().join("neighbour.txt")).unwrap(), b"kept");
    assert!(t.path().is_dir(), "the folder stays");
}

#[test]
fn verified_removal_refuses_a_changed_or_replaced_file() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("Passport.pdf");
    write(&file, b"synthetic passport bytes");
    let expected = inventory(&file);

    // Changed content and size.
    write(&file, b"changed after verification");
    assert_eq!(remove(&file, &expected).unwrap_err().code, ErrorCode::SourceChanged);
    assert_eq!(fs::read(&file).unwrap(), b"changed after verification");

    // Same size and time, but another file (a new file ID).
    write(&file, b"synthetic passport bytes");
    let expected = inventory(&file);
    let when = expected.entries[0].modified.unwrap();
    let other = t.path().join("lookalike");
    write(&other, b"synthetic passport bytes");
    fs::File::options().write(true).open(&other).unwrap().set_modified(when).unwrap();
    fs::remove_file(&file).unwrap();
    fs::rename(&other, &file).unwrap();
    assert_eq!(remove(&file, &expected).unwrap_err().code, ErrorCode::SourceChanged);
    assert!(file.exists());

    // Touched only.
    let expected = inventory(&file);
    fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    assert_eq!(remove(&file, &expected).unwrap_err().code, ErrorCode::SourceChanged);

    // An inventory of another file is never used.
    let elsewhere = t.path().join("other.txt");
    write(&elsewhere, b"other");
    let wrong = inventory(&elsewhere);
    let expected = inventory(&file);
    assert_eq!(remove(&file, &wrong).unwrap_err().code, ErrorCode::SourceChanged);
    assert!(file.exists() && elsewhere.exists());
    remove(&file, &expected).unwrap();
    assert!(!file.exists());

    // Gone already: nothing to verify against.
    assert_eq!(remove(&file, &expected).unwrap_err().code, ErrorCode::InvalidSelection);
}

#[test]
fn cancel_before_removal_deletes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("a.txt");
    write(&file, b"a");
    let expected = inventory(&file);
    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(
        remove_file_verified(&file, &expected, &ScanPolicy::default(), &cancel).unwrap_err().code,
        ErrorCode::Cancelled
    );
    assert!(file.exists());
}

#[test]
fn an_ordinary_folder_isnt_on_a_lockwell_drive() {
    let t = tempfile::tempdir().unwrap();
    let label = lockwell_storage::fsx::volume_label(t.path()).unwrap();
    assert_ne!(label.as_deref(), Some("Lockwell"));
    #[cfg(windows)]
    assert!(label.is_some(), "Windows reads the label of every local volume");
    #[cfg(not(windows))]
    assert_eq!(label, None);
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::common::{junction, set_readonly, try_symlink_file};

    #[test]
    fn links_and_junctions_block_and_are_not_followed() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target.txt");
        write(&target, b"secret");
        if try_symlink_file(&t.path().join("link.txt"), &target) {
            assert_eq!(scan(&t.path().join("link.txt")).blocking, vec![ScanIssue::Symlink { rel: "link.txt".into() }]);
        }
        // A file below a junction: the parent isn't a real folder.
        let outside = t.path().join("outside");
        write(&outside.join("inner.txt"), b"x");
        junction(&t.path().join("via"), &outside);
        assert_eq!(
            scan_file(&t.path().join("via").join("inner.txt"), &ScanPolicy::default(), &CancelToken::new())
                .unwrap_err()
                .code,
            ErrorCode::PathUnsafe
        );
        // A junction named like a file is a reparse point, never a folder selection.
        let report = scan(&t.path().join("via"));
        assert_eq!(report.blocking, vec![ScanIssue::ReparsePoint { rel: "via".into() }]);
    }

    #[test]
    fn hard_links_and_streams_block_and_zone_identifier_warns() {
        let t = tempfile::tempdir().unwrap();
        let one = t.path().join("one.txt");
        write(&one, b"x");
        fs::hard_link(&one, t.path().join("two.txt")).unwrap();
        assert_eq!(scan(&one).blocking, vec![ScanIssue::HardLink { rel: "one.txt".into(), links: 2 }]);

        let download = t.path().join("download.pdf");
        write(&download, b"pdf");
        fs::write(t.path().join("download.pdf:Zone.Identifier"), b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        let inv = inventory(&download);
        assert_eq!(
            inv.warnings,
            vec![ScanIssue::AlternateDataStream { rel: "download.pdf".into(), stream: "Zone.Identifier".into() }]
        );
        fs::write(t.path().join("download.pdf:hidden"), b"data in a stream").unwrap();
        let report = scan(&download);
        assert_eq!(
            report.blocking,
            vec![ScanIssue::AlternateDataStream { rel: "download.pdf".into(), stream: "hidden".into() }]
        );
        assert_eq!(report.into_inventory().unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn a_read_only_file_is_removed_after_verification() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("readonly.txt");
        write(&file, b"r");
        set_readonly(&file);
        let expected = inventory(&file);
        remove(&file, &expected).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn an_open_file_is_busy_and_kept() {
        use std::os::windows::fs::OpenOptionsExt;
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("open.txt");
        write(&file, b"in use");
        let expected = inventory(&file);
        // Another program has it open without delete sharing.
        let held = fs::OpenOptions::new().read(true).share_mode(1).open(&file).unwrap();
        let error = remove(&file, &expected).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        drop(held);
        assert!(file.exists());
        remove(&file, &expected).unwrap();
    }

    #[test]
    fn a_share_has_a_volume_label_too() {
        let t = tempfile::tempdir().unwrap();
        let text = t.path().to_str().unwrap().to_string();
        let Some(rest) = text.strip_prefix(r"C:\") else {
            println!("SKIPPED: the temp folder isn't on drive C");
            return;
        };
        let unc = Path::new(r"\\localhost\C$\").join(rest);
        if !unc.is_dir() {
            println!("SKIPPED: \\\\localhost\\C$ isn't reachable here");
            return;
        }
        let label = lockwell_storage::fsx::volume_label(&unc).unwrap();
        assert_ne!(label.as_deref(), Some("Lockwell"));
    }
}
