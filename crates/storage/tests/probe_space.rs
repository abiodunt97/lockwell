mod common;

use common::{names_in, op, write};
use lockwell_core::{ErrorCode, OperationId};
use lockwell_storage::probe::{StorageCapabilities, probe_capabilities, require_safe_semantics};
use lockwell_storage::space::{
    Round, allocation_unit, available_bytes, format_size, required_bytes_for_protect, required_bytes_for_tree,
    required_bytes_with_unit, shortfall_message,
};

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

/// The estimate for a tree uses the volume's own allocation unit (exFAT on most drives
/// has 128 KiB clusters) and counts the vault's entries for every folder (4 units each),
/// so 30,000 folders on ext4 or many small files on exFAT don't run out of space mid-copy.
#[test]
fn required_bytes_for_a_tree_use_the_real_unit_and_count_folders() {
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    // The unit replaces the fixed 4 KiB.
    assert_eq!(required_bytes_with_unit(MIB, 1, 0, 4 * KIB), required_bytes_for_protect(MIB, 1));
    let exfat = required_bytes_with_unit(0, 10_000, 0, 128 * KIB);
    assert!(exfat >= 10_000 * 128 * KIB, "{exfat}");
    // Folders count: 30,000 of them on ext4 take at least 4 blocks each in the vault.
    let folders = required_bytes_with_unit(0, 0, 30_000, 4 * KIB);
    assert!(folders >= 30_000 * 4 * 4 * KIB + 64 * MIB, "{folders}");
    // Below 4 KiB counts as 4 KiB (an SMB server reporting 1 KiB), above 1 MiB as 1 MiB.
    assert_eq!(required_bytes_with_unit(MIB, 3, 2, KIB), required_bytes_with_unit(MIB, 3, 2, 4 * KIB));
    assert_eq!(required_bytes_with_unit(MIB, 3, 2, 32 * MIB), required_bytes_with_unit(MIB, 3, 2, MIB));
    assert_eq!(required_bytes_with_unit(u64::MAX, u64::MAX, u64::MAX, MIB), u64::MAX);

    let t = tempfile::tempdir().unwrap();
    let unit = allocation_unit(t.path()).unwrap();
    assert!(unit >= 512 && unit.is_power_of_two(), "{unit}");
    assert_eq!(
        required_bytes_for_tree(t.path(), MIB, 3, 2),
        required_bytes_with_unit(MIB, 3, 2, unit),
        "the temp folder's volume"
    );
    // `path` must exist. Windows asks the root of the volume a missing path would be on, so
    // only Unix fails for one.
    if cfg!(unix) {
        assert!(allocation_unit(&t.path().join("missing")).is_err());
    }
}

/// Sizes read like the desktop app's: bytes below 1 KiB, then 1 decimal at most. Rounding
/// goes the way the caller asks, and a size that rounds up to 1024 of a unit moves up a unit.
#[test]
fn sizes_read_for_people() {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    for (bytes, up, down) in [
        (0, "0 B", "0 B"),
        (1, "1 B", "1 B"),
        (1023, "1023 B", "1023 B"),
        (KIB, "1 KiB", "1 KiB"),
        (1536, "1.5 KiB", "1.5 KiB"),
        (KIB + 1, "1.1 KiB", "1 KiB"),
        (MIB - 1, "1 MiB", "1023.9 KiB"),
        (64 * MIB, "64 MiB", "64 MiB"),
        (67_161_144, "64.1 MiB", "64 MiB"),
        (66_912_256, "63.9 MiB", "63.8 MiB"),
        (5 * 1024 * MIB + 300 * MIB, "5.3 GiB", "5.2 GiB"),
        (u64::MAX, "16 EiB", "15.9 EiB"),
    ] {
        assert_eq!(format_size(bytes, Round::Up), up, "{bytes} up");
        assert_eq!(format_size(bytes, Round::Down), down, "{bytes} down");
    }
}

/// The space refusal from the audit ("need 67161144 bytes, 66912256 available") says the
/// sizes in units people read, how much to free up, and that a fixed 64 MiB margin is part
/// of the estimate. The need never reads as less than the free space.
#[test]
fn the_space_refusal_explains_the_estimate() {
    let text = shortfall_message("protecting this folder", 67_161_144, 66_912_256);
    assert_eq!(
        text,
        "not enough free space: protecting this folder needs about 64.1 MiB here and 63.8 MiB is free, so free up at \
         least 243.1 KiB. The estimate is the data, the encryption overhead and the space each file and folder takes on \
         this drive, plus 5% and a fixed 64 MiB margin so the drive never fills up completely"
    );
    assert!(!text.contains(';') && !text.contains('\u{2014}') && !text.contains("  "), "{text}");
    // 1 byte short still asks for something, and never "0 B".
    assert!(shortfall_message("restoring", 1025, 1024).contains("free up at least 1 B"));
    // The need rounds up and the free space down, so they never read the same.
    let close = shortfall_message("restoring", 64 * 1024 * 1024 + 1, 64 * 1024 * 1024);
    assert!(close.contains("needs about 64.1 MiB here and 64 MiB is free"), "{close}");
}

/// NFS reports its transfer size (on Linux usually 1 MiB) where other file systems report
/// their block, which made every small file count as 1 MiB. There the estimate uses 4 KiB.
/// Set `LOCKWELL_NFS_DIR` to a writable folder on an NFS mount. Skipped without one.
#[test]
fn nfs_counts_files_in_4_kib_blocks() {
    let Some(dir) = std::env::var_os("LOCKWELL_NFS_DIR") else {
        println!("SKIPPED: set LOCKWELL_NFS_DIR to a folder on an NFS mount");
        return;
    };
    let dir = std::path::Path::new(&dir);
    assert_eq!(allocation_unit(dir).unwrap(), 4096);
    // 50,000 files of 100 KiB: about 5 GiB, not the 50 GiB 1 MiB blocks would make it.
    let required = required_bytes_for_tree(dir, 50_000 * 100 * 1024, 50_000, 500);
    assert_eq!(required, required_bytes_with_unit(50_000 * 100 * 1024, 50_000, 500, 4096));
    assert!(required < 6 * 1024 * 1024 * 1024, "{required}");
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
