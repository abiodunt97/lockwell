//! Read-only resolution of launchers to packages, including link and junction refusal.

mod common;

use std::fs;

use common::{code, descriptor, dir_link, file_link, make_package, make_payload, package_id, snapshot, vault_id};
use lockwell_core::layout::DESCRIPTOR_MAX_BYTES;
use lockwell_core::{ErrorCode, ItemKind, PackageId, PackageLayout};
use lockwell_descriptor::{MASTERKEY_FILE, VAULT_CONFIG_FILE, load, read_launcher, to_bytes};

#[test]
fn loads_a_complete_package() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
    let resolved = load(&launcher).unwrap();
    assert_eq!(resolved.descriptor, descriptor(ItemKind::Directory));
    assert_eq!(resolved.launcher.display_name, "Personal");
    assert_eq!(resolved.launcher.parent, dir.path());
    assert_eq!(resolved.layout, PackageLayout::new(dir.path(), package_id()));
    assert!(resolved.layout.vault_dir.starts_with(dir.path().join(".lockwell-data")));
    assert!(!resolved.coordination_present);

    fs::create_dir(&resolved.layout.coordination_dir).unwrap();
    assert!(load(&launcher).unwrap().coordination_present);
}

#[test]
fn loads_a_file_package_and_uppercase_extension() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Passport.pdf", ItemKind::File);
    let resolved = load(&launcher).unwrap();
    assert_eq!(resolved.launcher.display_name, "Passport.pdf");
    assert_eq!(resolved.descriptor.kind, ItemKind::File);

    let upper = dir.path().join("Copy.LWFILE");
    fs::copy(&launcher, &upper).unwrap();
    assert_eq!(load(&upper).unwrap().launcher.kind, ItemKind::File);
}

#[test]
fn renamed_launcher_still_resolves() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
    let renamed = dir.path().join("Neutral name.lwfolder");
    fs::rename(&launcher, &renamed).unwrap();
    let resolved = load(&renamed).unwrap();
    assert_eq!(resolved.launcher.display_name, "Neutral name");
    assert_eq!(resolved.layout.package_dir, PackageLayout::new(dir.path(), package_id()).package_dir);
}

#[test]
fn kind_must_match_extension() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());
    let wrong = dir.path().join("Personal.lwfolder");
    fs::write(&wrong, to_bytes(&descriptor(ItemKind::File))).unwrap();
    let err = load(&wrong).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidDescriptor);
    assert!(err.message.contains("kind"));
    let wrong_file = dir.path().join("Passport.lwfile");
    fs::write(&wrong_file, to_bytes(&descriptor(ItemKind::Directory))).unwrap();
    assert_eq!(code(load(&wrong_file)), ErrorCode::InvalidDescriptor);
}

#[test]
fn launcher_must_be_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());

    let as_dir = dir.path().join("Folder.lwfolder");
    fs::create_dir(&as_dir).unwrap();
    assert_eq!(code(load(&as_dir)), ErrorCode::InvalidDescriptor);

    assert_eq!(code(load(&dir.path().join("Missing.lwfolder"))), ErrorCode::InvalidDescriptor);
    assert_eq!(code(load(&dir.path().join("no-such-dir").join("X.lwfolder"))), ErrorCode::InvalidDescriptor);
    assert_eq!(code(load(&dir.path().join("Personal.txt"))), ErrorCode::InvalidDescriptor);
}

#[test]
fn launcher_junction_is_path_unsafe() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());
    let target = dir.path().join("target");
    fs::create_dir(&target).unwrap();
    let link = dir.path().join("Linked.lwfolder");
    dir_link(&link, &target);
    assert_eq!(code(load(&link)), ErrorCode::PathUnsafe);
    assert_eq!(code(read_launcher(&link)), ErrorCode::PathUnsafe);
    // The target is untouched.
    assert!(fs::read_dir(&target).unwrap().next().is_none());
}

#[test]
fn launcher_symlink_is_path_unsafe() {
    let dir = tempfile::tempdir().unwrap();
    let real = make_package(dir.path(), "Real", ItemKind::Directory);
    let link = dir.path().join("Link.lwfolder");
    if file_link(&link, &real) {
        assert_eq!(code(load(&link)), ErrorCode::PathUnsafe);
    }
}

#[test]
fn oversized_and_garbage_launchers() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());
    let big = dir.path().join("Big.lwfolder");
    let mut bytes = to_bytes(&descriptor(ItemKind::Directory));
    bytes.resize(DESCRIPTOR_MAX_BYTES + 1, b' ');
    fs::write(&big, &bytes).unwrap();
    assert_eq!(code(load(&big)), ErrorCode::InvalidDescriptor);

    let huge = dir.path().join("Huge.lwfolder");
    fs::write(&huge, vec![b' '; 4 * 1024 * 1024]).unwrap();
    assert_eq!(code(load(&huge)), ErrorCode::InvalidDescriptor);

    let empty = dir.path().join("Empty.lwfolder");
    fs::write(&empty, b"").unwrap();
    assert_eq!(code(load(&empty)), ErrorCode::InvalidDescriptor);

    let newer = dir.path().join("Newer.lwfolder");
    let text = String::from_utf8(to_bytes(&descriptor(ItemKind::Directory))).unwrap();
    fs::write(&newer, text.replace("\"schemaVersion\": 1", "\"schemaVersion\": 2")).unwrap();
    assert_eq!(code(load(&newer)), ErrorCode::UnsupportedFormat);
}

#[test]
fn missing_payload_parts() {
    // Each case removes one part of a complete package.
    type Remove = fn(&PackageLayout);
    let cases: [(&str, Remove); 5] = [
        ("masterkey", |l| fs::remove_file(l.vault_dir.join(MASTERKEY_FILE)).unwrap()),
        ("vault config", |l| fs::remove_file(l.vault_dir.join(VAULT_CONFIG_FILE)).unwrap()),
        ("vault dir", |l| fs::remove_dir_all(&l.vault_dir).unwrap()),
        ("package dir", |l| fs::remove_dir_all(&l.package_dir).unwrap()),
        ("data root", |l| fs::remove_dir_all(&l.data_root).unwrap()),
    ];
    for (what, remove) in cases {
        let dir = tempfile::tempdir().unwrap();
        let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
        let layout = PackageLayout::new(dir.path(), package_id());
        remove(&layout);
        assert_eq!(code(load(&launcher)), ErrorCode::PayloadMissing, "missing {what}");
        // The launcher alone still reads fine.
        assert!(read_launcher(&launcher).is_ok());
    }
}

#[test]
fn launcher_for_another_package_finds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    make_payload(dir.path(), package_id());
    let other = PackageId::parse("11111111-2222-4333-8444-555555555555").unwrap();
    let launcher = dir.path().join("Other.lwfolder");
    let d = lockwell_descriptor::Descriptor::new(ItemKind::Directory, other, vault_id());
    fs::write(&launcher, to_bytes(&d)).unwrap();
    assert_eq!(code(load(&launcher)), ErrorCode::PayloadMissing);
}

#[test]
fn linked_payload_directories_are_path_unsafe() {
    // Replace one level with a link to a real copy of it. Every level must refuse.
    let levels: [&str; 4] = ["data root", "package dir", "vault dir", "coordination dir"];
    for level in levels {
        let dir = tempfile::tempdir().unwrap();
        let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
        let layout = PackageLayout::new(dir.path(), package_id());
        fs::create_dir(&layout.coordination_dir).unwrap();
        let path = match level {
            "data root" => layout.data_root.clone(),
            "package dir" => layout.package_dir.clone(),
            "vault dir" => layout.vault_dir.clone(),
            _ => layout.coordination_dir.clone(),
        };
        let elsewhere = dir.path().join("elsewhere");
        fs::rename(&path, &elsewhere).unwrap();
        dir_link(&path, &elsewhere);
        let before = snapshot(&elsewhere);
        assert_eq!(code(load(&launcher)), ErrorCode::PathUnsafe, "{level} as a link");
        assert_eq!(snapshot(&elsewhere), before, "{level} target changed");
    }
}

#[test]
fn engine_files_must_be_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
    let layout = PackageLayout::new(dir.path(), package_id());
    let config = layout.vault_dir.join(VAULT_CONFIG_FILE);
    fs::remove_file(&config).unwrap();
    fs::create_dir(&config).unwrap();
    assert_eq!(code(load(&launcher)), ErrorCode::PathUnsafe);

    fs::remove_dir(&config).unwrap();
    let real = dir.path().join("real-config");
    fs::write(&real, b"opaque").unwrap();
    if file_link(&config, &real) {
        assert_eq!(code(load(&launcher)), ErrorCode::PathUnsafe);
    }
}

#[test]
fn payload_dir_that_is_a_file_is_path_unsafe() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = dir.path().join("Personal.lwfolder");
    fs::write(&launcher, to_bytes(&descriptor(ItemKind::Directory))).unwrap();
    fs::write(dir.path().join(".lockwell-data"), b"not a directory").unwrap();
    assert_eq!(code(load(&launcher)), ErrorCode::PathUnsafe);

    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
    let layout = PackageLayout::new(dir.path(), package_id());
    fs::write(&layout.coordination_dir, b"not a directory").unwrap();
    assert_eq!(code(load(&launcher)), ErrorCode::PathUnsafe);
}

#[test]
fn load_never_writes() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = make_package(dir.path(), "Personal", ItemKind::Directory);
    let before = snapshot(dir.path());
    load(&launcher).unwrap();
    read_launcher(&launcher).unwrap();
    assert_eq!(snapshot(dir.path()), before);

    // Failing loads change nothing either.
    let layout = PackageLayout::new(dir.path(), package_id());
    fs::remove_file(layout.vault_dir.join(MASTERKEY_FILE)).unwrap();
    let before = snapshot(dir.path());
    assert_eq!(code(load(&launcher)), ErrorCode::PayloadMissing);
    assert_eq!(code(load(&dir.path().join("Absent.lwfolder"))), ErrorCode::InvalidDescriptor);
    assert_eq!(snapshot(dir.path()), before);
}

#[test]
fn error_messages_carry_no_descriptor_content() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = dir.path().join("Personal.lwfolder");
    let secretish = "s".repeat(5000);
    fs::write(&launcher, format!("{{\"magic\": \"{secretish}\"}}")).unwrap();
    let err = load(&launcher).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidDescriptor);
    assert!(!err.message.contains("ssss"));
}
