mod common;

use std::fs;

use common::{sample_tree, write};
use lockwell_core::{CancelToken, ErrorCode, NoProgress, Progress, ProgressPhase};
use lockwell_storage::hash::{FileDigest, hash_file, hash_inventory_files};
use lockwell_storage::scan::{ScanPolicy, scan_tree};
use sha2::{Digest, Sha256};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn known_vectors() {
    let t = tempfile::tempdir().unwrap();
    let empty = t.path().join("empty");
    write(&empty, b"");
    let d = hash_file(&empty, &CancelToken::new()).unwrap();
    assert_eq!((d.size, d.sha256_hex().as_str()), (0, EMPTY_SHA256));
    let abc = t.path().join("abc");
    write(&abc, b"abc");
    let d = hash_file(&abc, &CancelToken::new()).unwrap();
    assert_eq!((d.size, d.sha256_hex().as_str()), (3, ABC_SHA256));
}

#[test]
fn multi_buffer_file_matches_reference() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("big");
    let data: Vec<u8> = (0..(3 * 1024 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
    write(&p, &data);
    let d = hash_file(&p, &CancelToken::new()).unwrap();
    assert_eq!(d.size, data.len() as u64);
    assert_eq!(d.sha256_hex(), hex::encode(Sha256::digest(&data)));
}

#[test]
fn hash_file_errors() {
    let t = tempfile::tempdir().unwrap();
    assert_eq!(hash_file(&t.path().join("missing"), &CancelToken::new()).unwrap_err().code, ErrorCode::SourceChanged);
    assert_eq!(hash_file(t.path(), &CancelToken::new()).unwrap_err().code, ErrorCode::SourceChanged);
    let f = t.path().join("f");
    write(&f, b"x");
    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(hash_file(&f, &cancel).unwrap_err().code, ErrorCode::Cancelled);
}

#[test]
fn from_hex_is_strict() {
    let d = FileDigest::from_hex(3, ABC_SHA256).unwrap();
    assert_eq!(d.size, 3);
    assert_eq!(d.sha256_hex(), ABC_SHA256);
    assert!(FileDigest::from_hex(3, &ABC_SHA256.to_uppercase()).is_none());
    assert!(FileDigest::from_hex(3, &ABC_SHA256[..63]).is_none());
    assert!(FileDigest::from_hex(3, &format!("{ABC_SHA256}0")).is_none());
    assert!(FileDigest::from_hex(3, &ABC_SHA256.replace('a', "g")).is_none());
    assert!(FileDigest::from_hex(3, "").is_none());
}

#[test]
fn inventory_hashes_use_nfc_keys_and_report_progress() {
    let t = tempfile::tempdir().unwrap();
    sample_tree(t.path());
    write(&t.path().join("e\u{301}t\u{e9}.txt"), b"abc");
    let inv = scan_tree(t.path(), &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
    let mut seen: Vec<Progress> = Vec::new();
    let mut sink = |p: Progress| seen.push(p);
    let hashes = hash_inventory_files(&inv, &mut sink, &CancelToken::new()).unwrap();
    assert_eq!(hashes.len() as u64, inv.files);
    assert_eq!(hashes["\u{e9}t\u{e9}.txt"].sha256_hex(), ABC_SHA256);
    assert!(!hashes.contains_key("e\u{301}t\u{e9}.txt"));
    assert_eq!(hashes["zero.txt"].sha256_hex(), EMPTY_SHA256);
    assert_eq!(hashes["docs/deep/x.dat"], hash_file(&t.path().join("docs/deep/x.dat"), &CancelToken::new()).unwrap());
    assert!(!hashes.contains_key("docs"), "directories aren't hashed");
    assert!(seen.iter().all(|p| p.phase == ProgressPhase::Verifying));
    assert_eq!(seen.first().unwrap().files_done, 0);
    let last = seen.last().unwrap();
    assert_eq!((last.files_done, last.files_total), (inv.files, inv.files));
    assert_eq!((last.bytes_done, last.bytes_total), (inv.bytes, inv.bytes));
}

#[test]
fn inventory_hash_detects_size_change_and_cancel() {
    let t = tempfile::tempdir().unwrap();
    sample_tree(t.path());
    let inv = scan_tree(t.path(), &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap();
    fs::write(t.path().join("a.txt"), b"alpha, longer now").unwrap();
    let err = hash_inventory_files(&inv, &mut NoProgress, &CancelToken::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceChanged);
    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(hash_inventory_files(&inv, &mut NoProgress, &cancel).unwrap_err().code, ErrorCode::Cancelled);
}

/// An unreachable share (os error 53 or 67, which std files under `NotFound`) must give
/// `NETWORK_UNAVAILABLE`, not `SOURCE_CHANGED`.
#[cfg(windows)]
#[test]
fn hash_of_unreachable_share_is_network_unavailable() {
    let p = std::path::Path::new(r"\\127.0.0.1\lockwell-no-such-share-zz9\file.bin");
    let raw = lockwell_storage::fsx::lstat(p).unwrap_err();
    if !lockwell_core::error::is_network_error(&raw) {
        println!("SKIPPED: this machine reports {raw:?} for an unknown share, not a network error");
        return;
    }
    assert_eq!(hash_file(p, &CancelToken::new()).unwrap_err().code, ErrorCode::NetworkUnavailable);
}

#[cfg(windows)]
#[test]
fn hash_refuses_links() {
    let t = tempfile::tempdir().unwrap();
    let target = t.path().join("target");
    write(&target.join("f"), b"x");
    common::junction(&t.path().join("j"), &target);
    assert_eq!(hash_file(&t.path().join("j"), &CancelToken::new()).unwrap_err().code, ErrorCode::PathUnsafe);
    let file_target = t.path().join("ft");
    write(&file_target, b"x");
    if common::try_symlink_file(&t.path().join("fl"), &file_target) {
        assert_eq!(hash_file(&t.path().join("fl"), &CancelToken::new()).unwrap_err().code, ErrorCode::PathUnsafe);
    }
}
