mod common;

use std::fs;
use std::time::{Duration, SystemTime};

use common::{sample_tree, write};
use lockwell_core::{CancelToken, ErrorCode};
use lockwell_storage::scan::{
    Inventory, InventoryChange, InventoryEntry, InventoryKind, RelPath, ScanIssue, ScanPolicy, diff_inventories,
    scan_tree,
};

fn scan(root: &std::path::Path) -> lockwell_storage::scan::ScanReport {
    scan_tree(root, &ScanPolicy::default(), &CancelToken::new()).unwrap()
}

/// On a mounted network share the scan warns that links made on the server can't be seen.
/// Set `LOCKWELL_SMB_DIR` to a writable folder on a disposable share
/// (tests/smb/README.md). Skipped without one.
#[test]
fn a_folder_on_a_network_share_gets_a_warning() {
    let Some(share) = std::env::var_os("LOCKWELL_SMB_DIR") else {
        println!("SKIPPED: set LOCKWELL_SMB_DIR to a folder on a disposable SMB share");
        return;
    };
    let t = tempfile::Builder::new().prefix("lockwell-scan-").tempdir_in(share).unwrap();
    let work = t.path().join("Work");
    write(&work.join("a.txt"), b"a");
    let inv = scan(&work).into_inventory().unwrap();
    assert_eq!(inv.warnings, vec![ScanIssue::NetworkShare]);
    let file = lockwell_storage::scan::scan_file(&work.join("a.txt"), &ScanPolicy::default(), &CancelToken::new());
    assert_eq!(file.unwrap().into_inventory().unwrap().warnings, vec![ScanIssue::NetworkShare]);
    // A local folder doesn't get it.
    let local = tempfile::tempdir().unwrap();
    assert!(scan(local.path()).inventory.warnings.is_empty());
}

/// A Mac on a Samba share with `fruit` defaults makes up file IDs from the path, so `A/B`
/// and `B/A`, or `2025/01` and `2024/02`, get the same one. They're different folders, so
/// neither the scan nor an app-owned removal refuses them. Set `LOCKWELL_SMB_DIR` as above;
/// the test passes against a share with the server's file IDs too.
#[test]
fn folders_with_the_same_made_up_file_id_are_different_items() {
    let Some(share) = std::env::var_os("LOCKWELL_SMB_DIR") else {
        println!("SKIPPED: set LOCKWELL_SMB_DIR to a folder on a disposable SMB share");
        return;
    };
    let t = tempfile::Builder::new().prefix("lockwell-ids-").tempdir_in(share).unwrap();
    let make = |root: &std::path::Path| {
        for (i, rel) in ["A/B", "B/A", "2025/01", "2024/02", "2025/02", "2024/03"].iter().enumerate() {
            fs::create_dir_all(root.join(rel)).unwrap();
            // A few milliseconds apart, as folders made by hand or by an import are.
            std::thread::sleep(Duration::from_millis(20));
            let photo = root.join(rel).join("photo.jpg");
            lockwell_storage::fsx::write_new_file_durable(&photo, format!("photo {i}").as_bytes()).unwrap();
        }
    };
    let work = t.path().join("Photos");
    make(&work);
    // The server sets the last modification times when the client lets go of the files.
    std::thread::sleep(Duration::from_secs(2));
    let report = scan(&work);
    assert!(report.blocking.is_empty(), "{:?}", report.blocking);
    let inv = report.into_inventory().unwrap();
    assert_eq!((inv.files, inv.dirs), (6, 10));
    let policy = ScanPolicy::default();
    lockwell_storage::remove::remove_tree_verified(&work, &inv, &policy, &CancelToken::new()).unwrap();
    assert!(!work.exists());
    // The same tree removed as an app-owned tree (a restore's staging folder).
    let staging = t.path().join("staging");
    make(&staging);
    lockwell_storage::remove::remove_app_owned_tree(&staging).unwrap();
    assert!(!staging.exists());
}

#[test]
fn clean_tree_inventory() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(t.path());
    let report = scan(&root);
    assert!(report.blocking.is_empty(), "{:?}", report.blocking);
    let inv = report.into_inventory().unwrap();
    assert_eq!(inv.root, root);
    assert_eq!(inv.files, 5);
    assert_eq!(inv.dirs, 3);
    assert_eq!(inv.bytes, 5 + 2048 + 8 + 9);
    assert!(inv.warnings.is_empty());
    let keys: Vec<String> = inv.entries.iter().map(|e| e.rel.nfc_key()).collect();
    assert_eq!(
        keys,
        vec!["a.txt", "b.bin", "docs", "docs/deep", "docs/deep/x.dat", "docs/readme.md", "empty", "zero.txt"]
    );
    let zero = inv.entries.iter().find(|e| e.rel.nfc_key() == "zero.txt").unwrap();
    assert_eq!((zero.kind, zero.size), (InventoryKind::File, 0));
    let docs = inv.by_key()["docs"];
    assert_eq!((docs.kind, docs.size), (InventoryKind::Dir, 0));
}

#[cfg(windows)]
fn icacls(path: &std::path::Path, args: &[&str]) {
    let done = std::process::Command::new("icacls.exe").arg(path).args(args).output().unwrap();
    assert!(done.status.success(), "{done:?}");
}

/// Permissions somebody set are lost, so the user is told before locking. Inherited ones come
/// back by themselves and aren't mentioned.
#[cfg(windows)]
#[test]
fn permissions_set_on_an_item_are_warnings() {
    let t = tempfile::tempdir().unwrap();
    // Signed-in users, for everything in the folder. Whatever the temp folder passes on, if
    // anything, doesn't matter then.
    icacls(t.path(), &["/inheritance:r", "/grant", "*S-1-5-11:(OI)(CI)F"]);
    let root = t.path().join("r");
    write(&root.join("ordinary.txt"), b"x");
    write(&root.join("shared").join("inherits.txt"), b"x");
    write(&root.join("cut off.txt"), b"x");
    let scan = || scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
    assert_eq!(scan().warnings, [], "a new folder only inherits");
    // Everyone may read this folder. What's in it inherits that, so only the folder is named.
    icacls(&root.join("shared"), &["/grant", "*S-1-1-0:(OI)(CI)R"]);
    // The same entries as before, but no longer taken from the folder above.
    icacls(&root.join("cut off.txt"), &["/inheritance:d"]);
    let mut warnings = scan().warnings;
    warnings.sort_by_key(ToString::to_string);
    assert_eq!(warnings, ["cut off.txt", "shared"].map(|rel| ScanIssue::OwnPermissions { rel: rel.into() }));
    icacls(&root, &["/grant", "*S-1-1-0:R"]);
    assert!(scan().warnings.contains(&ScanIssue::OwnPermissions { rel: ".".into() }), "the folder itself");
}

/// In a folder with nothing to inherit, Windows gives a new item its maker's default permissions
/// and doesn't mark them as inherited. Nobody set them, and a restored item gets them again, so
/// they aren't mentioned. GitHub's Windows runners have such a temp folder.
#[cfg(windows)]
#[test]
fn default_permissions_arent_warnings() {
    let t = tempfile::tempdir().unwrap();
    icacls(t.path(), &["/inheritance:r", "/grant", "*S-1-5-11:F"]);
    let root = t.path().join("r");
    write(&root.join("ordinary.txt"), b"x");
    write(&root.join("folder").join("in it.txt"), b"x");
    write(&root.join("shared.txt"), b"x");
    write(&root.join("taken away.txt"), b"x");
    let scan = || scan_tree(&root, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
    assert_eq!(scan().warnings, [], "nobody set any permissions");
    // Everyone may read the one, and the system may no longer open the other.
    icacls(&root.join("shared.txt"), &["/grant", "*S-1-1-0:R"]);
    icacls(&root.join("taken away.txt"), &["/remove", "*S-1-5-18"]);
    let mut warnings = scan().warnings;
    warnings.sort_by_key(ToString::to_string);
    assert_eq!(warnings, ["shared.txt", "taken away.txt"].map(|rel| ScanIssue::OwnPermissions { rel: rel.into() }));
}

/// Audit 2026-12-15: these attributes don't survive, so the user is told before locking.
#[cfg(windows)]
#[test]
fn hidden_and_system_items_are_warnings() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("desktop.ini"), b"x");
    write(&t.path().join("private").join("a.txt"), b"x");
    for (name, attribute) in [("desktop.ini", "+s"), ("private", "+h")] {
        let done = std::process::Command::new("attrib.exe").arg(attribute).arg(t.path().join(name)).status().unwrap();
        assert!(done.success());
    }
    let inv = scan_tree(t.path(), &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
    let mut warnings = inv.warnings;
    warnings.sort_by_key(ToString::to_string);
    let expected = ["desktop.ini", "private"].map(|rel| ScanIssue::HiddenOrSystem { rel: rel.into() });
    assert_eq!(warnings, expected);
}

/// The vault doesn't keep the read-only attribute (Windows) or a missing write permission
/// (macOS, Linux), so restore brings such a file back writable. That's an accepted loss,
/// shown as a warning, never a blocking issue.
#[test]
fn read_only_file_is_a_warning() {
    let t = tempfile::tempdir().unwrap();
    let root = sample_tree(&t.path().join("r"));
    let file = root.join("docs").join("readme.md");
    let mut perms = fs::metadata(&file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&file, perms).unwrap();
    let report = scan(&root);
    assert!(report.blocking.is_empty(), "{:?}", report.blocking);
    let inv = report.into_inventory().unwrap();
    assert_eq!(inv.warnings, vec![ScanIssue::ReadOnly { rel: "docs/readme.md".into() }]);
    let text = inv.warnings[0].to_string();
    assert!(text.contains("'docs/readme.md'"), "{text}");
    assert!(text.contains("read-only") && text.contains("writable"), "{text}");
    assert!(inv.by_key()["docs/readme.md"].readonly);
    lockwell_storage::fsx::clear_readonly(&file).unwrap();
}

#[test]
fn entries_are_sorted_by_nfc_key() {
    let t = tempfile::tempdir().unwrap();
    for name in ["b", "a.txt", "Z", "a/x", "a b", "\u{e9}t\u{e9}", "a/y/z", "a-1"] {
        write(&t.path().join(name), b"1");
    }
    write(&t.path().join("e\u{301}cole.txt"), b"nfd name");
    let inv = scan(t.path()).into_inventory().unwrap();
    let keys: Vec<String> = inv.entries.iter().map(|e| e.rel.nfc_key()).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    // The NFD name keeps its spelling in the RelPath and gets an NFC key.
    let nfd = inv.entries.iter().find(|e| e.rel.0 == vec!["e\u{301}cole.txt".to_string()]).unwrap();
    assert_eq!(nfd.rel.nfc_key(), "\u{e9}cole.txt");
    assert_eq!(nfd.rel.to_slash_string(), "e\u{301}cole.txt");
}

#[test]
fn normalization_collision_blocks() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("\u{e9}.txt"), b"composed");
    write(&t.path().join("e\u{301}.txt"), b"decomposed");
    if fs::read_dir(t.path()).unwrap().count() != 2 {
        // APFS treats both forms as 1 name, so the second write replaced the first.
        println!("SKIPPED: this file system stores both Unicode forms as 1 name");
        return;
    }
    let report = scan(t.path());
    assert!(
        report.blocking.iter().any(|i| matches!(i, ScanIssue::CaseOrNormalizationCollision { .. })),
        "{:?}",
        report.blocking
    );
    assert_eq!(report.into_inventory().unwrap_err().code, ErrorCode::PathUnsafe);
}

#[test]
fn reserved_lockwell_names_block_at_any_depth() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir_all(t.path().join("sub").join(".lockwell-data")).unwrap();
    write(&t.path().join("x.lockwell-tmp-abc"), b"x");
    let report = scan(t.path());
    let reserved: Vec<&ScanIssue> =
        report.blocking.iter().filter(|i| matches!(i, ScanIssue::ReservedName { .. })).collect();
    assert_eq!(reserved.len(), 2, "{:?}", report.blocking);
}

#[test]
fn depth_and_entry_limits() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("a").join("b").join("c").join("file"), b"x");
    let policy = ScanPolicy { max_depth: 2, ..ScanPolicy::default() };
    let report = scan_tree(t.path(), &policy, &CancelToken::new()).unwrap();
    assert!(report.blocking.contains(&ScanIssue::TooDeep { rel: "a/b/c".into() }), "{:?}", report.blocking);

    let t2 = tempfile::tempdir().unwrap();
    for i in 0..10 {
        write(&t2.path().join(format!("f{i}")), b"x");
    }
    let policy = ScanPolicy { max_entries: 3, ..ScanPolicy::default() };
    let report = scan_tree(t2.path(), &policy, &CancelToken::new()).unwrap();
    assert!(report.blocking.contains(&ScanIssue::TooManyEntries { limit: 3 }));
    assert_eq!(report.inventory.entries.len(), 3);
}

#[test]
fn cancellation_and_bad_roots() {
    let t = tempfile::tempdir().unwrap();
    sample_tree(t.path());
    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(scan_tree(t.path(), &ScanPolicy::default(), &cancel).unwrap_err().code, ErrorCode::Cancelled);
    let missing = t.path().join("missing");
    assert_eq!(
        scan_tree(&missing, &ScanPolicy::default(), &CancelToken::new()).unwrap_err().code,
        ErrorCode::PayloadMissing
    );
    assert_eq!(
        scan_tree(&t.path().join("a.txt"), &ScanPolicy::default(), &CancelToken::new()).unwrap_err().code,
        ErrorCode::PathUnsafe
    );
}

#[test]
fn into_inventory_lists_at_most_five_issues() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..7 {
        fs::create_dir_all(t.path().join(format!("d{i}")).join(".lockwell-data")).unwrap();
    }
    let err = scan(t.path()).into_inventory().unwrap_err();
    assert_eq!(err.code, ErrorCode::PathUnsafe);
    assert!(err.message.starts_with("7 blocking issues found"), "{}", err.message);
    assert!(err.message.ends_with("and 2 more"), "{}", err.message);
    assert_eq!(err.message.matches("reserved by Lockwell").count(), 5);
    assert!(!err.message.contains(';'));
}

/// The error code tells the user what to do: check permissions, stop the apps that are
/// changing the folder, or fix the items. A mix that includes anything else stays
/// `PATH_UNSAFE`.
#[test]
fn into_inventory_code_matches_the_kind_of_issue() {
    let t = tempfile::tempdir().unwrap();
    let report =
        |blocking: Vec<ScanIssue>| lockwell_storage::scan::ScanReport { inventory: scan(t.path()).inventory, blocking };
    let denied = || ScanIssue::PermissionDenied { rel: "private".into() };
    let changed = || ScanIssue::ChangedDuringScan { rel: "~$draft.docx".into() };
    let link = || ScanIssue::Symlink { rel: "link".into() };
    let other = || ScanIssue::Unreadable { rel: "odd".into(), reason: "Other".into() };
    let code = |issues: Vec<ScanIssue>| report(issues).into_inventory().unwrap_err().code;

    assert_eq!(code(vec![denied(), denied()]), ErrorCode::PermissionDenied);
    assert_eq!(code(vec![changed()]), ErrorCode::SourceChanged);
    assert_eq!(code(vec![denied(), link()]), ErrorCode::PathUnsafe);
    assert_eq!(code(vec![changed(), denied()]), ErrorCode::PathUnsafe);
    assert_eq!(code(vec![other()]), ErrorCode::PathUnsafe);
    let err = report(vec![changed()]).into_inventory().unwrap_err();
    assert_eq!(err.message, "1 blocking issue found: '~$draft.docx' changed or disappeared during the scan");
}

// ---------------------------------------------------------------------------------------
// diff_inventories
// ---------------------------------------------------------------------------------------

fn entry(path: &str, kind: InventoryKind, size: u64, secs: u64) -> InventoryEntry {
    InventoryEntry {
        rel: RelPath(path.split('/').map(String::from).collect()),
        kind,
        size,
        modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
        readonly: false,
        file_id: None,
        changed: None,
        created: None,
    }
}

fn inventory(entries: Vec<InventoryEntry>) -> Inventory {
    Inventory { root: "root".into(), entries, files: 0, dirs: 0, bytes: 0, warnings: Vec::new() }
}

#[test]
fn diff_detects_every_kind_of_change() {
    use InventoryKind::{Dir, File};
    let before = inventory(vec![
        entry("d", Dir, 0, 1),
        entry("d/same.txt", File, 3, 1),
        entry("gone.txt", File, 1, 1),
        entry("grew.txt", File, 1, 1),
        entry("kind", File, 1, 1),
        entry("touched.txt", File, 5, 1),
    ]);
    let after = inventory(vec![
        // Directory modification time changed: ignored.
        entry("d", Dir, 0, 99),
        entry("d/same.txt", File, 3, 1),
        entry("grew.txt", File, 2, 1),
        entry("kind", Dir, 0, 1),
        entry("new.txt", File, 1, 1),
        entry("touched.txt", File, 5, 2),
    ]);
    assert_eq!(
        diff_inventories(&before, &after),
        vec![
            InventoryChange::Removed { key: "gone.txt".into() },
            InventoryChange::SizeChanged { key: "grew.txt".into(), before: 1, after: 2 },
            InventoryChange::KindChanged { key: "kind".into() },
            InventoryChange::Added { key: "new.txt".into() },
            InventoryChange::ModifiedChanged { key: "touched.txt".into() },
        ]
    );
    assert!(diff_inventories(&before, &before).is_empty());
    assert!(diff_inventories(&inventory(vec![]), &inventory(vec![])).is_empty());
}

#[test]
fn diff_reports_a_replaced_file_or_folder() {
    use InventoryKind::{Dir, File};
    let with_id = |path: &str, kind: InventoryKind, id: Option<u128>| InventoryEntry {
        file_id: id.map(|i| (7, i)),
        ..entry(path, kind, 3, 1)
    };
    let before = inventory(vec![
        with_id("d", Dir, Some(1)),
        with_id("d/same.txt", File, Some(2)),
        with_id("swapped.txt", File, Some(3)),
        with_id("unknown.txt", File, Some(4)),
        with_id("w", Dir, Some(5)),
    ]);
    let after = inventory(vec![
        with_id("d", Dir, Some(1)),
        with_id("d/same.txt", File, Some(2)),
        // Same name, size and time, but another file.
        with_id("swapped.txt", File, Some(30)),
        // No ID on one side: nothing to compare.
        with_id("unknown.txt", File, None),
        with_id("w", Dir, Some(50)),
    ]);
    assert_eq!(
        diff_inventories(&before, &after),
        vec![InventoryChange::Replaced { key: "swapped.txt".into() }, InventoryChange::Replaced { key: "w".into() }]
    );
    assert_eq!(
        InventoryChange::Replaced { key: "swapped.txt".into() }.to_string(),
        "'swapped.txt' was replaced by a different item"
    );
}

/// Where the file system doesn't keep file IDs (Linux FAT and exFAT) neither inventory has
/// one, and the creation time stands in: a copy that kept the size and the modification
/// time is still another file. With file IDs on both sides the creation time isn't
/// compared, and a time either side doesn't know isn't either.
#[test]
fn without_file_ids_the_creation_time_tells_a_replaced_item() {
    use InventoryKind::{Dir, File};
    let born = |path: &str, kind: InventoryKind, id: Option<u128>, created: Option<u64>| InventoryEntry {
        file_id: id.map(|i| (7, i)),
        created: created.map(|secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
        ..entry(path, kind, 3, 1)
    };
    let before = inventory(vec![
        born("copied.txt", File, None, Some(10)),
        born("d", Dir, None, Some(10)),
        born("ided.txt", File, Some(1), Some(10)),
        born("same.txt", File, None, Some(10)),
        born("unknown.txt", File, None, None),
    ]);
    let after = inventory(vec![
        born("copied.txt", File, None, Some(11)),
        born("d", Dir, None, Some(11)),
        born("ided.txt", File, Some(1), Some(11)),
        born("same.txt", File, None, Some(10)),
        born("unknown.txt", File, None, Some(11)),
    ]);
    assert_eq!(
        diff_inventories(&before, &after),
        vec![InventoryChange::Replaced { key: "copied.txt".into() }, InventoryChange::Replaced { key: "d".into() }]
    );
}

#[test]
fn diff_matches_nfc_and_nfd_spellings() {
    use InventoryKind::File;
    let before = inventory(vec![entry("\u{e9}.txt", File, 1, 1)]);
    let after = inventory(vec![entry("e\u{301}.txt", File, 1, 1)]);
    assert!(diff_inventories(&before, &after).is_empty());
}

#[test]
fn rescanning_an_unchanged_tree_gives_no_diff() {
    let t = tempfile::tempdir().unwrap();
    sample_tree(t.path());
    let a = scan(t.path()).into_inventory().unwrap();
    let b = scan(t.path()).into_inventory().unwrap();
    assert!(diff_inventories(&a, &b).is_empty());
    write(&t.path().join("docs").join("added.txt"), b"new");
    let c = scan(t.path()).into_inventory().unwrap();
    assert_eq!(diff_inventories(&a, &c), vec![InventoryChange::Added { key: "docs/added.txt".into() }]);
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStringExt;

    use super::*;
    use crate::common::{junction, try_symlink_file};
    use lockwell_storage::fsx::verbatim_path;
    use lockwell_storage::remove::remove_app_owned_tree;

    #[test]
    fn junction_blocks_and_is_not_followed() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        write(&root.join("ok.txt"), b"ok");
        let outside = t.path().join("outside");
        write(&outside.join("secret.txt"), b"secret");
        junction(&root.join("link"), &outside);
        let report = scan(&root);
        assert_eq!(report.blocking, vec![ScanIssue::ReparsePoint { rel: "link".into() }]);
        assert!(report.inventory.entries.iter().all(|e| !e.rel.to_slash_string().contains("secret")));
        assert_eq!(report.into_inventory().unwrap_err().code, ErrorCode::PathUnsafe);
        // A junction as the root itself is refused.
        assert_eq!(
            scan_tree(&root.join("link"), &ScanPolicy::default(), &CancelToken::new()).unwrap_err().code,
            ErrorCode::PathUnsafe
        );
    }

    #[test]
    fn symlink_blocks_when_creatable() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target.txt");
        write(&target, b"x");
        let root = t.path().join("root");
        fs::create_dir(&root).unwrap();
        if try_symlink_file(&root.join("link.txt"), &target) {
            let report = scan(&root);
            assert_eq!(report.blocking, vec![ScanIssue::Symlink { rel: "link.txt".into() }]);
        }
    }

    #[test]
    fn hard_links_block() {
        let t = tempfile::tempdir().unwrap();
        write(&t.path().join("one.txt"), b"x");
        fs::hard_link(t.path().join("one.txt"), t.path().join("two.txt")).unwrap();
        let report = scan(t.path());
        assert!(report.blocking.contains(&ScanIssue::HardLink { rel: "one.txt".into(), links: 2 }));
        assert!(report.blocking.contains(&ScanIssue::HardLink { rel: "two.txt".into(), links: 2 }));
    }

    #[test]
    fn alternate_data_streams_block_and_zone_identifier_warns() {
        let t = tempfile::tempdir().unwrap();
        write(&t.path().join("download.zip"), b"zip");
        fs::write(t.path().join("download.zip:Zone.Identifier"), b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        let report = scan(t.path());
        assert!(report.blocking.is_empty(), "{:?}", report.blocking);
        let inv = report.into_inventory().unwrap();
        assert_eq!(
            inv.warnings,
            vec![ScanIssue::AlternateDataStream { rel: "download.zip".into(), stream: "Zone.Identifier".into() }]
        );

        let strict = ScanPolicy { accept_zone_identifier: false, ..ScanPolicy::default() };
        let report = scan_tree(t.path(), &strict, &CancelToken::new()).unwrap();
        assert_eq!(report.blocking.len(), 1);

        write(&t.path().join("notes.txt"), b"visible");
        fs::write(t.path().join("notes.txt:hidden"), b"data in a stream").unwrap();
        fs::create_dir(t.path().join("dir")).unwrap();
        fs::write(t.path().join("dir:dirstream"), b"stream on a directory").unwrap();
        let report = scan(t.path());
        assert!(
            report
                .blocking
                .contains(&ScanIssue::AlternateDataStream { rel: "notes.txt".into(), stream: "hidden".into() })
        );
        assert!(
            report.blocking.contains(&ScanIssue::AlternateDataStream { rel: "dir".into(), stream: "dirstream".into() })
        );
        assert_eq!(report.inventory.warnings.len(), 1);
    }

    #[test]
    fn stream_on_the_root_blocks() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(t.path().join("root:meta"), b"m").unwrap();
        let report = scan(&root);
        assert_eq!(report.blocking, vec![ScanIssue::AlternateDataStream { rel: ".".into(), stream: "meta".into() }]);
    }

    #[test]
    fn non_portable_and_non_utf8_names_block() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir(&root).unwrap();
        let v = verbatim_path(&root).unwrap();
        for name in ["con.txt", "trail.", "trail ", "COM1"] {
            fs::write(v.join(name), b"x").unwrap();
        }
        let bad = std::ffi::OsString::from_wide(&[0xD800, u16::from(b'x')]);
        fs::write(root.join(&bad), b"x").unwrap();
        let report = scan(&root);
        let non_portable: Vec<&str> = report
            .blocking
            .iter()
            .filter_map(|i| match i {
                ScanIssue::NonPortableName { rel, .. } => Some(rel.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(non_portable, vec!["COM1", "con.txt", "trail ", "trail."]);
        assert!(report.blocking.iter().any(|i| matches!(i, ScanIssue::NonUtf8Name { .. })), "{:?}", report.blocking);
        // App-owned removal refuses a non-UTF-8 name, so take that one out first.
        assert_eq!(remove_app_owned_tree(&root).unwrap_err().code, ErrorCode::PathUnsafe);
        lockwell_storage::fsx::remove_file_nofollow(&root.join(&bad)).unwrap();
        remove_app_owned_tree(&root).unwrap();
    }

    /// Takes back a deny entry a test added, also when the test fails, so the temp folder
    /// can be deleted.
    struct DenyGuard {
        path: std::path::PathBuf,
        account: String,
    }

    impl Drop for DenyGuard {
        fn drop(&mut self) {
            let _ =
                std::process::Command::new("icacls.exe").arg(&self.path).arg("/remove:d").arg(&self.account).output();
        }
    }

    /// A folder this account isn't allowed to list is a permission problem, not an unsafe
    /// path. The user must be told to check permissions, not to remove links.
    #[test]
    fn folder_without_list_permission_is_permission_denied() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        write(&root.join("ok.txt"), b"ok");
        let locked = root.join("locked");
        write(&locked.join("inside.txt"), b"x");
        let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) else {
            println!("SKIPPED: no USERDOMAIN or USERNAME");
            return;
        };
        let account = format!("{domain}\\{user}");
        let out =
            std::process::Command::new("icacls.exe").arg(&locked).arg("/deny").arg(format!("{account}:(RD)")).output();
        let _guard = DenyGuard { path: locked.clone(), account };
        if !matches!(&out, Ok(o) if o.status.success()) || fs::read_dir(&locked).is_ok() {
            println!("SKIPPED: can't deny listing a folder here ({out:?})");
            return;
        }
        let report = scan(&root);
        assert_eq!(report.blocking, vec![ScanIssue::PermissionDenied { rel: "locked".into() }]);
        let err = report.into_inventory().unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(err.message.contains("'locked' can't be read"), "{}", err.message);
    }

    #[test]
    fn case_collision_blocks_in_a_case_sensitive_directory() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("cs");
        fs::create_dir(&dir).unwrap();
        let out = std::process::Command::new("fsutil.exe")
            .args(["file", "setCaseSensitiveInfo"])
            .arg(&dir)
            .arg("enable")
            .output();
        let ok = matches!(&out, Ok(o) if o.status.success());
        if !ok {
            println!("SKIPPED case collision on disk: can't make a case-sensitive directory here ({out:?})");
            return;
        }
        write(&dir.join("A.txt"), b"upper");
        write(&dir.join("a.txt"), b"lower");
        if fs::read_dir(&dir).unwrap().count() != 2 {
            println!("SKIPPED case collision on disk: the directory isn't case-sensitive");
            return;
        }
        let report = scan(&dir);
        assert!(
            report
                .blocking
                .contains(&ScanIssue::CaseOrNormalizationCollision { first: "A.txt".into(), second: "a.txt".into() })
        );
    }
}

// ---------------------------------------------------------------------------------------
// What would stop cleanup (macOS and Linux)
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
mod cleanup_blockers {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;
    use lockwell_storage::scan::DeleteBlocker;

    fn cant(rel: &str, why: DeleteBlocker) -> ScanIssue {
        ScanIssue::CantDelete { rel: rel.into(), why }
    }

    /// Clears the flags a test set, also when it fails, so the temp folder can be deleted.
    struct Unflag {
        tool: &'static str,
        args: &'static [&'static str],
        paths: Vec<PathBuf>,
    }

    impl Drop for Unflag {
        fn drop(&mut self) {
            for path in &self.paths {
                let _ = Command::new(self.tool).args(self.args).arg(path).output();
            }
        }
    }

    /// Finder's Locked box (`uchg`) keeps mode 0644, so it used to pass the scan, and the
    /// cleanup after committing the protected copy stopped half-way with EPERM. Every flag
    /// that stops a deletion now blocks first, on files, folders and the root, and the
    /// verified removal refuses before deleting anything.
    #[cfg(target_os = "macos")]
    #[test]
    fn locked_and_append_only_items_block_on_macos() {
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("Work"));
        let before = scan(&root).into_inventory().unwrap();
        let chflags = |flag: &str, path: &Path| {
            let out = Command::new("/usr/bin/chflags").arg(flag).arg(path).output().unwrap();
            assert!(out.status.success(), "chflags {flag}: {out:?}");
        };
        let _unflag = Unflag {
            tool: "/usr/bin/chflags",
            args: &["nouchg,nouappnd"],
            paths: vec![root.join("a.txt"), root.join("docs"), root.clone()],
        };
        chflags("uchg", &root.join("a.txt"));
        chflags("uappnd", &root.join("docs"));
        let report = scan(&root);
        assert_eq!(
            report.blocking,
            vec![cant("a.txt", DeleteBlocker::Locked), cant("docs", DeleteBlocker::UserAppendOnly)]
        );
        let err = report.into_inventory().unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(err.message.contains("'a.txt' is locked in Finder"), "{}", err.message);

        let err =
            lockwell_storage::remove::remove_tree_verified(&root, &before, &ScanPolicy::default(), &CancelToken::new())
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(root.join("docs").join("readme.md").exists() && root.join("zero.txt").exists(), "nothing was deleted");

        chflags("uchg", &root);
        assert!(scan(&root).blocking.contains(&cant(".", DeleteBlocker::Locked)));
    }

    /// macOS access control lists: a deny `delete` on an item, or a deny `delete_child` on
    /// its folder, stops cleanup just like a flag. A root that can't be deleted itself isn't
    /// even listed. Apple's own entry on the home folder's Documents makes protecting that
    /// folder itself fail at once, without reading what's in it.
    #[cfg(target_os = "macos")]
    #[test]
    fn acl_entries_that_deny_deleting_block_on_macos() {
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("Work"));
        let chmod = |args: &[&str], path: &Path| {
            let out = Command::new("/bin/chmod").args(args).arg(path).output().unwrap();
            assert!(out.status.success(), "chmod {args:?}: {out:?}");
        };
        let _unflag = Unflag {
            tool: "/bin/chmod",
            args: &["-N"],
            paths: vec![root.join("a.txt"), root.join("docs"), root.clone()],
        };
        chmod(&["+a", "everyone deny delete"], &root.join("a.txt"));
        chmod(&["+a", "everyone deny delete_child"], &root.join("docs"));
        let report = scan(&root);
        assert_eq!(
            report.blocking,
            vec![
                cant("a.txt", DeleteBlocker::AclDeniesDelete),
                cant("docs/deep", DeleteBlocker::AclDeniesDelete),
                cant("docs/readme.md", DeleteBlocker::AclDeniesDelete),
            ]
        );
        let err = report.into_inventory().unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(err.message.contains("chmod -N"), "{}", err.message);

        chmod(&["+a", "everyone deny delete"], &root);
        let report = scan(&root);
        assert_eq!(report.blocking, vec![cant(".", DeleteBlocker::AclDeniesDelete)]);
        assert!(report.inventory.entries.is_empty(), "nothing in it is listed");

        let documents = std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Documents"));
        let apple_entry = documents.as_ref().is_some_and(|d| {
            Command::new("/bin/ls")
                .arg("-lde")
                .arg(d)
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("everyone deny delete"))
        });
        if let (true, Some(documents)) = (apple_entry, documents) {
            let report = scan(&documents);
            assert_eq!(report.blocking, vec![cant(".", DeleteBlocker::AclDeniesDelete)]);
            assert!(report.inventory.entries.is_empty());
            let message = report.into_inventory().unwrap_err().message;
            assert!(message.contains("protect a folder inside it instead"), "{message}");
        } else {
            println!("SKIPPED the Documents part: no deny entry on it here");
        }
    }

    /// `chattr +i` and `+a` need root. Skipped otherwise, and on file systems without them.
    #[cfg(target_os = "linux")]
    #[test]
    fn immutable_and_append_only_items_block_on_linux() {
        // SAFETY: geteuid takes no arguments and can't fail.
        if unsafe { libc::geteuid() } != 0 {
            println!("SKIPPED: chattr +i and +a need root");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let root = sample_tree(&t.path().join("Work"));
        let _unflag =
            Unflag { tool: "chattr", args: &["-i", "-a"], paths: vec![root.join("a.txt"), root.join("docs")] };
        let chattr = |flag: &str, path: &Path| Command::new("chattr").arg(flag).arg(path).output();
        if !matches!(chattr("+i", &root.join("a.txt")), Ok(out) if out.status.success()) {
            println!("SKIPPED: this file system has no immutable attribute");
            return;
        }
        assert!(chattr("+a", &root.join("docs")).unwrap().status.success());
        assert_eq!(
            scan(&root).blocking,
            vec![cant("a.txt", DeleteBlocker::Immutable), cant("docs", DeleteBlocker::AppendOnly)]
        );
    }

    /// A folder this account doesn't own and can't write to (here a system folder owned by
    /// root, as `sudo` or Docker leave behind in a user's tree) blocks: cleanup could never
    /// delete what's in it.
    #[test]
    fn a_folder_another_account_owns_and_this_one_cant_change_blocks() {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments and can't fail.
        let me = unsafe { libc::geteuid() };
        let candidates = ["/private/var/empty", "/var/empty", "/usr/share/empty", "/mnt", "/srv", "/opt", "/usr/share"];
        let Some(folder) = candidates
            .iter()
            .map(Path::new)
            .find(|p| fs::symlink_metadata(p).is_ok_and(|md| md.is_dir() && md.uid() != me && md.mode() & 0o002 == 0))
        else {
            println!("SKIPPED: no folder here that another account owns");
            return;
        };
        let policy = ScanPolicy { max_entries: 20, ..ScanPolicy::default() };
        let report = scan_tree(folder, &policy, &CancelToken::new()).unwrap();
        assert!(report.blocking.contains(&cant(".", DeleteBlocker::FolderNotWritable)), "{:?}", report.blocking);
        let message = cant(".", DeleteBlocker::FolderNotWritable).to_string();
        assert!(message.contains("take ownership"), "{message}");
    }
}
