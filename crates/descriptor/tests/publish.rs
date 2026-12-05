//! Publishing launchers: no-replace, read-back verification, name and content checks.

mod common;

use std::fs;

use common::{code, descriptor, dir_link, make_payload, names_in, op, package_id};
use lockwell_core::{ErrorCode, ItemKind};
use lockwell_descriptor::{Descriptor, load, parse, publish, to_bytes};

#[test]
fn publishes_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let d = descriptor(ItemKind::Directory);
    let path = publish(dir.path(), "Personal", &d, op()).unwrap();
    assert_eq!(path, dir.path().join("Personal.lwfolder"));
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes, to_bytes(&d));
    assert_eq!(parse(&bytes).unwrap(), d);
    // No temp file is left behind.
    assert_eq!(names_in(dir.path()), vec!["Personal.lwfolder".to_owned()]);
}

#[test]
fn published_launcher_loads_with_its_payload() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());
    let d = descriptor(ItemKind::File);
    let path = publish(dir.path(), "Passport.pdf", &d, op()).unwrap();
    assert_eq!(path.file_name().unwrap(), "Passport.pdf.lwfile");
    let resolved = load(&path).unwrap();
    assert_eq!(resolved.descriptor, d);
    assert_eq!(resolved.launcher.display_name, "Passport.pdf");
}

#[test]
fn never_overwrites_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("Personal.lwfolder");
    fs::write(&existing, b"keep me").unwrap();
    let modified = fs::metadata(&existing).unwrap().modified().unwrap();
    let err = publish(dir.path(), "Personal", &descriptor(ItemKind::Directory), op()).unwrap_err();
    assert_eq!(err.code, ErrorCode::DestinationExists);
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");
    assert_eq!(fs::metadata(&existing).unwrap().modified().unwrap(), modified);
    assert_eq!(names_in(dir.path()), vec!["Personal.lwfolder".to_owned()]);
}

#[test]
fn never_overwrites_an_existing_launcher_for_another_package() {
    let dir = tempfile::tempdir().unwrap();
    let first = descriptor(ItemKind::Directory);
    let path = publish(dir.path(), "Personal", &first, op()).unwrap();
    let other = Descriptor::new(
        ItemKind::Directory,
        lockwell_core::PackageId::new_random(),
        lockwell_core::EngineVaultId::new_random(),
    );
    assert_eq!(code(publish(dir.path(), "Personal", &other, op())), ErrorCode::DestinationExists);
    // Case variants name the same file on Windows and default macOS volumes.
    #[cfg(windows)]
    assert_eq!(code(publish(dir.path(), "PERSONAL", &other, op())), ErrorCode::DestinationExists);
    assert_eq!(parse(&fs::read(&path).unwrap()).unwrap(), first);
}

#[test]
fn never_replaces_a_directory_or_link() {
    let dir = tempfile::tempdir().unwrap();
    let as_dir = dir.path().join("Folder.lwfolder");
    fs::create_dir(&as_dir).unwrap();
    fs::write(as_dir.join("inside.txt"), b"data").unwrap();
    assert_eq!(
        code(publish(dir.path(), "Folder", &descriptor(ItemKind::Directory), op())),
        ErrorCode::DestinationExists
    );
    assert_eq!(fs::read(as_dir.join("inside.txt")).unwrap(), b"data");

    let target = dir.path().join("target");
    fs::create_dir(&target).unwrap();
    let link = dir.path().join("Linked.lwfolder");
    dir_link(&link, &target);
    assert_eq!(
        code(publish(dir.path(), "Linked", &descriptor(ItemKind::Directory), op())),
        ErrorCode::DestinationExists
    );
    assert!(fs::read_dir(&target).unwrap().next().is_none(), "nothing written through the link");
}

#[test]
fn refuses_bad_names_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    for stem in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "../escape",
        "/abs",
        "C:x",
        r"C:\x",
        r"\\server\share\x",
        "CON",
        "nul",
        "trailing.",
        "trailing ",
        "a:b",
        "what?",
        "tab\tname",
        ".lockwell-data",
        "x.lockwell-tmp-y",
        "x.lockwell-retired-y",
        &"n".repeat(250),
    ] {
        let err = publish(dir.path(), stem, &descriptor(ItemKind::Directory), op()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSelection, "accepted stem {stem:?}");
    }
    assert!(names_in(dir.path()).is_empty());
    assert!(!dir.path().parent().unwrap().join("escape.lwfolder").exists());
}

#[test]
fn refuses_invalid_descriptors_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = descriptor(ItemKind::Directory);
    d.engine = "cryptomator-v9".to_owned();
    assert_eq!(code(publish(dir.path(), "Personal", &d, op())), ErrorCode::Internal);
    d.engine = String::new();
    assert_eq!(code(publish(dir.path(), "Personal", &d, op())), ErrorCode::Internal);
    d.engine = "x".repeat(20_000);
    assert_eq!(code(publish(dir.path(), "Personal", &d, op())), ErrorCode::Internal);
    assert!(names_in(dir.path()).is_empty());
}

#[test]
fn stale_temp_from_same_operation_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join(lockwell_core::layout::temp_name("Personal.lwfolder", op()));
    fs::write(&temp, b"left over from an interrupted attempt").unwrap();
    let path = publish(dir.path(), "Personal", &descriptor(ItemKind::Directory), op()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), to_bytes(&descriptor(ItemKind::Directory)));
    assert_eq!(names_in(dir.path()), vec!["Personal.lwfolder".to_owned()]);
}

#[test]
fn missing_parent_fails_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let err = publish(&missing, "Personal", &descriptor(ItemKind::Directory), op()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidSelection);
    assert!(!missing.exists());
}
