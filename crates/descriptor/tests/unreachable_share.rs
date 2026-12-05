//! A launcher on storage that can't be reached gives `NETWORK_UNAVAILABLE`, never
//! `INVALID_DESCRIPTOR` ("not a Lockwell file") or `PAYLOAD_MISSING` ("locate the
//! backing data"). Plan section 11.2 and AC-14: a missing share needs a network error.
//!
//! On Windows a share that's gone or unreachable fails with `ERROR_BAD_NET_NAME` (67) or
//! `ERROR_BAD_NETPATH` (53), and Rust gives both the kind `NotFound`. These tests use a
//! share name on this machine that doesn't exist, so the error comes from the real SMB
//! client and nothing can be written anywhere.
#![cfg(windows)]

mod common;

use std::path::PathBuf;

use common::{descriptor, op, package_id};
use lockwell_core::error::is_network_error;
use lockwell_core::{ErrorCode, ItemKind, OperationId};
use lockwell_descriptor::{find_aliases, load, publish, read_launcher, scan_aliases};

/// `\\localhost\<share that doesn't exist>\Shared`, or `None` (test skipped) when this
/// machine doesn't report it as a network failure.
fn unreachable_parent() -> Option<PathBuf> {
    let share = format!(r"\\localhost\lockwell-unreachable-{}", OperationId::new_random());
    let parent = PathBuf::from(share).join("Shared");
    match std::fs::symlink_metadata(parent.join("Personal.lwfolder")) {
        Err(e) if is_network_error(&e) => Some(parent),
        other => {
            println!("SKIPPED: the unreachable share didn't fail as a network error here ({other:?})");
            None
        }
    }
}

#[test]
fn reading_a_launcher_on_unreachable_storage_is_a_network_error() {
    let Some(parent) = unreachable_parent() else { return };
    let launcher = parent.join("Personal.lwfolder");
    assert_eq!(read_launcher(&launcher).unwrap_err().code, ErrorCode::NetworkUnavailable);
    assert_eq!(load(&launcher).unwrap_err().code, ErrorCode::NetworkUnavailable);
}

#[test]
fn alias_scan_on_unreachable_storage_is_a_network_error() {
    let Some(parent) = unreachable_parent() else { return };
    assert_eq!(find_aliases(&parent, package_id()).unwrap_err().code, ErrorCode::NetworkUnavailable);
    assert_eq!(scan_aliases(&parent, package_id()).unwrap_err().code, ErrorCode::NetworkUnavailable);
}

#[test]
fn publishing_on_unreachable_storage_never_claims_a_known_outcome() {
    let Some(parent) = unreachable_parent() else { return };
    let err = publish(&parent, "Personal", &descriptor(ItemKind::Directory), op()).unwrap_err();
    assert!(matches!(err.code, ErrorCode::WriteOutcomeUnknown | ErrorCode::NetworkUnavailable), "{err}");
}
