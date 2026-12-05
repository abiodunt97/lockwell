mod common;

use common::{names_in, op, write};
use lockwell_core::{ErrorCode, OperationId};
use lockwell_storage::probe::{StorageCapabilities, probe_capabilities, require_safe_semantics};
use lockwell_storage::space::{available_bytes, required_bytes_for_protect};

#[test]
fn available_bytes_is_positive() {
    let t = tempfile::tempdir().unwrap();
    assert!(available_bytes(t.path()).unwrap() > 0);
    let f = t.path().join("f");
    write(&f, b"x");
    assert!(available_bytes(&f).unwrap() > 0);
    assert!(available_bytes(&t.path().join("missing")).is_err());
}

#[test]
fn required_bytes_formula() {
    const MIB: u64 = 1024 * 1024;
    assert_eq!(required_bytes_for_protect(0, 0), 64 * MIB);
    // 1 MiB in 1 file: 32 full chunks plus 1 possible partial chunk, 68 header bytes and
    // up to one 4 KiB allocation unit.
    let on_disk = MIB + 33 * 48 + 68 + 4096;
    assert_eq!(required_bytes_for_protect(MIB, 1), on_disk + on_disk / 20 + 64 * MIB);
    assert!(required_bytes_for_protect(10 * MIB, 1) > required_bytes_for_protect(MIB, 1));
    assert!(required_bytes_for_protect(MIB, 1000) > required_bytes_for_protect(MIB, 1));
    assert!(required_bytes_for_protect(MIB, 1) > MIB + 64 * MIB);
    assert_eq!(required_bytes_for_protect(u64::MAX, u64::MAX), u64::MAX);
    assert_eq!(required_bytes_for_protect(u64::MAX, 0), u64::MAX);
}

/// Every file fills at least one allocation unit on disk (4 KiB on NTFS, ext4, APFS and
/// most SMB servers), so a tree of many small files needs far more space than its bytes.
#[test]
fn required_bytes_cover_allocation_units_of_small_files() {
    const FILES: u64 = 100_000;
    // 1 KiB files: each ciphertext file is about 1.1 KiB and still fills a 4 KiB block.
    assert!(required_bytes_for_protect(FILES * 1024, FILES) >= FILES * 4096);
    // Zero-byte files get a header, so they take a block too.
    assert!(required_bytes_for_protect(0, FILES) >= FILES * 4096);
}

#[test]
fn probe_on_local_disk_reports_safe_semantics_and_leaves_nothing() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("user-file.txt"), b"untouched");
    let caps = probe_capabilities(t.path(), op()).unwrap();
    assert!(caps.exclusive_dir_create);
    assert!(caps.no_replace_file_rename);
    assert!(caps.no_replace_dir_rename);
    assert!(caps.atomic_replace_file);
    assert!(caps.preserves_unicode_names);
    assert!(!caps.is_network);
    #[cfg(windows)]
    assert!(caps.case_insensitive, "NTFS directories are case-insensitive by default");
    require_safe_semantics(&caps).unwrap();
    assert_eq!(names_in(t.path()), vec!["user-file.txt"]);
    assert_eq!(std::fs::read(t.path().join("user-file.txt")).unwrap(), b"untouched");
    // The same operation can probe again because nothing was left behind.
    probe_capabilities(t.path(), op()).unwrap();
    let other = OperationId::new_random();
    probe_capabilities(t.path(), other).unwrap();
    assert_eq!(names_in(t.path()), vec!["user-file.txt"]);
}

#[test]
fn probe_needs_a_real_directory() {
    let t = tempfile::tempdir().unwrap();
    assert_eq!(probe_capabilities(&t.path().join("missing"), op()).unwrap_err().code, ErrorCode::PayloadMissing);
    let f = t.path().join("f");
    write(&f, b"x");
    assert_eq!(probe_capabilities(&f, op()).unwrap_err().code, ErrorCode::PathUnsafe);
}

#[test]
fn require_safe_semantics_names_what_is_missing() {
    let all = StorageCapabilities {
        exclusive_dir_create: true,
        no_replace_file_rename: true,
        no_replace_dir_rename: true,
        atomic_replace_file: true,
        case_insensitive: false,
        preserves_unicode_names: false,
        is_network: true,
    };
    require_safe_semantics(&all).unwrap();
    let missing = StorageCapabilities { no_replace_dir_rename: false, atomic_replace_file: false, ..all };
    let err = require_safe_semantics(&missing).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedFs);
    assert!(err.message.contains("folder rename without replacing"), "{}", err.message);
    assert!(err.message.contains("atomic file replace"), "{}", err.message);
    assert!(!err.message.contains("exclusive"), "{}", err.message);
    for flag in 0..4 {
        let mut c = all;
        match flag {
            0 => c.exclusive_dir_create = false,
            1 => c.no_replace_file_rename = false,
            2 => c.no_replace_dir_rename = false,
            _ => c.atomic_replace_file = false,
        }
        assert_eq!(require_safe_semantics(&c).unwrap_err().code, ErrorCode::UnsupportedFs);
    }
}

#[cfg(windows)]
#[test]
fn probe_refuses_a_junction() {
    let t = tempfile::tempdir().unwrap();
    let target = t.path().join("target");
    std::fs::create_dir(&target).unwrap();
    common::junction(&t.path().join("j"), &target);
    assert_eq!(probe_capabilities(&t.path().join("j"), op()).unwrap_err().code, ErrorCode::PathUnsafe);
    assert!(names_in(&target).is_empty());
}
