//! Storage that can't be reached must never read as "nothing there".
//!
//! On Windows a share that's gone or unreachable fails with `ERROR_BAD_NET_NAME` (67) or
//! `ERROR_BAD_NETPATH` (53). Rust gives both the kind `NotFound`, while
//! `lockwell_core::error::is_network_error` counts them as network failures. These tests
//! use a share name on this machine that doesn't exist, so the error comes from the real
//! SMB client and nothing can be written anywhere.
#![cfg(windows)]

use std::path::PathBuf;

use lockwell_coordinator::{
    ClaimIds, ClaimPurpose, ClaimStatus, TxnMarker, acquire, clear_stale, clear_txn_marker,
    clear_unreadable_txn_marker, ensure_coordination_dir, inspect, read_heartbeat, read_txn_marker, write_txn_marker,
};
use lockwell_core::error::is_network_error;
use lockwell_core::{ErrorCode, OperationId, OperationKind};

/// `\\localhost\<share that doesn't exist>\<package>\coordination`, or `None` (test
/// skipped) when this machine doesn't report it as a network failure.
fn unreachable_coordination() -> Option<PathBuf> {
    let share = format!(r"\\localhost\lockwell-unreachable-{}", OperationId::new_random());
    let coord = PathBuf::from(share).join("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd").join("coordination");
    match std::fs::symlink_metadata(&coord) {
        Err(e) if is_network_error(&e) => Some(coord),
        other => {
            println!("SKIPPED: the unreachable share didn't fail as a network error here ({other:?})");
            None
        }
    }
}

#[test]
fn unreachable_storage_never_reads_as_free_or_absent() {
    let Some(coord) = unreachable_coordination() else { return };
    assert_eq!(inspect(&coord).unwrap_err().code, ErrorCode::NetworkUnavailable, "inspect");
    assert_eq!(read_txn_marker(&coord).unwrap_err().code, ErrorCode::NetworkUnavailable, "read_txn_marker");
    assert_eq!(read_heartbeat(&coord).unwrap_err().code, ErrorCode::NetworkUnavailable, "read_heartbeat");
}

#[test]
fn clearing_on_unreachable_storage_never_reports_success() {
    let Some(coord) = unreachable_coordination() else { return };
    let op = OperationId::new_random();
    assert_eq!(clear_txn_marker(&coord, op).unwrap_err().code, ErrorCode::NetworkUnavailable);
    assert_eq!(clear_unreadable_txn_marker(&coord).unwrap_err().code, ErrorCode::NetworkUnavailable);
    for observed in [ClaimStatus::Free, ClaimStatus::Incomplete] {
        assert_eq!(clear_stale(&coord, &observed).unwrap_err().code, ErrorCode::NetworkUnavailable, "{observed:?}");
    }
}

#[test]
fn creating_on_unreachable_storage_says_network_not_missing_payload() {
    let Some(coord) = unreachable_coordination() else { return };
    assert_eq!(ensure_coordination_dir(&coord).unwrap_err().code, ErrorCode::NetworkUnavailable);
    let err = acquire(&coord, ClaimPurpose::Session, ClaimIds::default(), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkUnavailable, "{err}");
    let marker = TxnMarker::new(OperationId::new_random(), OperationKind::Protect, "staging", None).unwrap();
    assert_eq!(write_txn_marker(&coord, &marker).unwrap_err().code, ErrorCode::NetworkUnavailable);
}
