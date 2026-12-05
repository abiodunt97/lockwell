//! Finding launchers in one directory that name the same package.

mod common;

use std::fs;

use common::{code, descriptor, dir_link, file_link, make_payload, package_id, snapshot, vault_id};
use lockwell_core::{ErrorCode, ItemKind, PackageId};
use lockwell_descriptor::{Descriptor, find_aliases, scan_aliases, to_bytes};

fn other_id() -> PackageId {
    PackageId::parse("11111111-2222-4333-8444-555555555555").unwrap()
}

#[test]
fn finds_every_valid_launcher_for_the_package() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    make_payload(p, package_id());
    let dir_bytes = to_bytes(&descriptor(ItemKind::Directory));
    let file_bytes = to_bytes(&descriptor(ItemKind::File));
    let other_bytes = to_bytes(&Descriptor::new(ItemKind::Directory, other_id(), vault_id()));

    fs::write(p.join("A.lwfolder"), &dir_bytes).unwrap();
    fs::write(p.join("B copy.lwfolder"), &dir_bytes).unwrap();
    fs::write(p.join("C.LWFOLDER"), &dir_bytes).unwrap();
    fs::write(p.join("D.lwfile"), &file_bytes).unwrap();
    // Not aliases:
    fs::write(p.join("E.lwfolder"), &other_bytes).unwrap();
    fs::write(p.join("F.lwfolder"), b"{not json").unwrap();
    fs::write(p.join("G.lwfolder"), &file_bytes).unwrap(); // kind doesn't match the extension
    fs::write(p.join("H.txt"), &dir_bytes).unwrap();
    fs::write(p.join("I.lwfolder.bak"), &dir_bytes).unwrap();
    fs::create_dir(p.join("J.lwfolder")).unwrap();
    let mut big = dir_bytes.clone();
    big.resize(20_000, b' ');
    fs::write(p.join("K.lwfolder"), &big).unwrap();
    let newer = String::from_utf8(dir_bytes.clone()).unwrap().replace("\"schemaVersion\": 1", "\"schemaVersion\": 7");
    fs::write(p.join("L.lwfolder"), newer).unwrap();
    fs::write(p.join(".lwfolder"), &dir_bytes).unwrap();
    fs::write(p.join("x.lockwell-tmp-y.lwfolder"), &dir_bytes).unwrap();
    let target = p.join("target");
    fs::create_dir(&target).unwrap();
    dir_link(&p.join("M.lwfolder"), &target);
    file_link(&p.join("N.lwfolder"), &p.join("A.lwfolder"));

    let before = snapshot(p);
    let found = find_aliases(p, package_id()).unwrap();
    let names: Vec<String> = found.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["A.lwfolder", "B copy.lwfolder", "C.LWFOLDER", "D.lwfile"]);
    assert!(found.iter().all(|f| f.parent() == Some(p)));
    assert_eq!(snapshot(p), before, "find_aliases wrote something");

    let scan = scan_aliases(p, other_id()).unwrap();
    assert!(scan.complete);
    assert_eq!(scan.aliases, vec![p.join("E.lwfolder")]);
}

#[test]
fn empty_directory_has_no_aliases() {
    let dir = tempfile::tempdir().unwrap();
    assert!(find_aliases(dir.path(), package_id()).unwrap().is_empty());
}

#[test]
fn does_not_recurse() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("Nested.lwfolder"), to_bytes(&descriptor(ItemKind::Directory))).unwrap();
    assert!(find_aliases(dir.path(), package_id()).unwrap().is_empty());
}

#[test]
fn missing_parent_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(code(find_aliases(&dir.path().join("missing"), package_id())), ErrorCode::InvalidSelection);
}
