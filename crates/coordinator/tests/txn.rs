//! Integration tests for the shared transaction marker.

mod common;

use std::fs;

use common::{dir_link, names, package, try_symlink_file, txn_file};
use lockwell_coordinator::{
    TxnMarker, clear_txn_marker, clear_unreadable_txn_marker, ensure_coordination_dir, read_txn_marker, validate_phase,
    write_txn_marker,
};
use lockwell_core::{APP_VERSION, ErrorCode, OperationId, OperationKind, PackageId};

fn marker(kind: OperationKind, phase: &str) -> TxnMarker {
    TxnMarker::new(OperationId::new_random(), kind, phase, Some(PackageId::new_random())).unwrap()
}

#[test]
fn round_trip_and_phase_updates() {
    let (t, coord) = package();
    assert_eq!(read_txn_marker(&coord).unwrap(), None);
    let m = marker(OperationKind::Protect, "staging");
    write_txn_marker(&coord, &m).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap(), Some(m.clone()));
    assert_eq!(m.schema_version, 1);
    assert_eq!(m.app_version, APP_VERSION);

    for phase in ["verify", "retire-original", "commit_descriptor", "cleanup"] {
        let next = m.with_phase(phase).unwrap();
        write_txn_marker(&coord, &next).unwrap();
        assert_eq!(read_txn_marker(&coord).unwrap(), Some(next));
    }
    // Only the marker is left, no temp files.
    assert_eq!(names(&coord), ["txn.json"]);

    // The file holds no path.
    let text = fs::read_to_string(txn_file(&coord)).unwrap();
    assert!(!text.contains(&t.path().to_string_lossy().replace('\\', "\\\\")));
    assert!(!text.contains("coordination"));
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["appVersion", "kind", "operationId", "packageId", "phase", "schemaVersion"]);

    clear_txn_marker(&coord, m.operation_id).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap(), None);
    assert!(names(&coord).is_empty(), "{:?}", names(&coord));
    // Idempotent.
    clear_txn_marker(&coord, m.operation_id).unwrap();
}

#[test]
fn every_operation_kind_round_trips() {
    let (_t, coord) = package();
    for kind in [
        OperationKind::Protect,
        OperationKind::RemoveProtection,
        OperationKind::ChangePassword,
        OperationKind::Move,
        OperationKind::Duplicate,
        OperationKind::Export,
        OperationKind::Import,
        OperationKind::Delete,
        OperationKind::ClearStaleClaim,
    ] {
        let m = TxnMarker::new(OperationId::new_random(), kind, "start", None).unwrap();
        write_txn_marker(&coord, &m).unwrap();
        let back = read_txn_marker(&coord).unwrap().unwrap();
        assert_eq!(back, m);
        let v: serde_json::Value = serde_json::from_slice(&fs::read(txn_file(&coord)).unwrap()).unwrap();
        assert_eq!(v["kind"], kind.as_str());
        assert!(v.get("packageId").is_none());
        clear_txn_marker(&coord, m.operation_id).unwrap();
    }
}

#[test]
fn phase_validation() {
    let op = OperationId::new_random();
    for ok in ["a", "copying", "retire-original", "step_2", &"x".repeat(64)] {
        assert!(TxnMarker::new(op, OperationKind::Protect, ok, None).is_ok(), "{ok}");
        assert!(validate_phase(ok).is_ok());
    }
    for bad in ["", " ", "has space", "../etc", "C:\\x", "dot.phase", "naïve", "tab\t", &"x".repeat(65)] {
        let err = TxnMarker::new(op, OperationKind::Protect, bad, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal, "{bad:?}");
        assert!(validate_phase(bad).is_err());
    }
    let m = TxnMarker::new(op, OperationKind::Protect, "ok", None).unwrap();
    assert_eq!(m.with_phase("not ok").unwrap_err().code, ErrorCode::Internal);

    // A marker built by hand with a bad phase is refused before anything is written.
    let (_t, coord) = package();
    let bad = TxnMarker { phase: "bad phase".into(), ..m };
    assert_eq!(write_txn_marker(&coord, &bad).unwrap_err().code, ErrorCode::Internal);
    assert!(!coord.exists());
}

#[test]
fn clear_refuses_a_different_operation() {
    let (_t, coord) = package();
    let m = marker(OperationKind::ChangePassword, "rewrap");
    write_txn_marker(&coord, &m).unwrap();
    let before = fs::read(txn_file(&coord)).unwrap();
    let err = clear_txn_marker(&coord, OperationId::new_random()).unwrap_err();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    assert!(err.message.contains(&m.operation_id.to_canonical()), "{}", err.message);
    assert_eq!(fs::read(txn_file(&coord)).unwrap(), before);
    assert_eq!(names(&coord), ["txn.json"]);
}

#[test]
fn write_refuses_to_replace_another_operation_or_change_kind() {
    let (_t, coord) = package();
    let first = marker(OperationKind::Protect, "copying");
    write_txn_marker(&coord, &first).unwrap();
    let before = fs::read(txn_file(&coord)).unwrap();

    let other = marker(OperationKind::Move, "start");
    assert_eq!(write_txn_marker(&coord, &other).unwrap_err().code, ErrorCode::RecoveryRequired);
    let rekind = TxnMarker { kind: OperationKind::Delete, ..first.clone() };
    assert_eq!(write_txn_marker(&coord, &rekind).unwrap_err().code, ErrorCode::Internal);
    assert_eq!(fs::read(txn_file(&coord)).unwrap(), before);
}

#[test]
fn malformed_markers_require_recovery() {
    let good = serde_json::to_value(marker(OperationKind::Protect, "copying")).unwrap();
    let mut cases: Vec<(&str, Vec<u8>, ErrorCode)> = vec![
        ("empty", Vec::new(), ErrorCode::RecoveryRequired),
        ("garbage", b"\x00\x01garbage".to_vec(), ErrorCode::RecoveryRequired),
        ("truncated", b"{\"schemaVersion\":1,\"operationId\":".to_vec(), ErrorCode::RecoveryRequired),
        ("oversized", vec![b' '; 16 * 1024 + 1], ErrorCode::RecoveryRequired),
        ("null", b"null".to_vec(), ErrorCode::RecoveryRequired),
    ];
    let mut edit = |name: &'static str, code: ErrorCode, f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = good.clone();
        f(&mut v);
        cases.push((name, serde_json::to_vec(&v).unwrap(), code));
    };
    edit("unknown field", ErrorCode::RecoveryRequired, &|v| v["innerNames"] = serde_json::json!(["a.txt"]));
    edit("bad phase", ErrorCode::RecoveryRequired, &|v| v["phase"] = "two words".into());
    edit("long phase", ErrorCode::RecoveryRequired, &|v| v["phase"] = "p".repeat(65).into());
    edit("bad kind", ErrorCode::RecoveryRequired, &|v| v["kind"] = "format".into());
    edit("bad op id", ErrorCode::RecoveryRequired, &|v| v["operationId"] = "not-a-uuid".into());
    edit("nil op id", ErrorCode::RecoveryRequired, &|v| {
        v["operationId"] = "00000000-0000-0000-0000-000000000000".into()
    });
    edit("missing kind", ErrorCode::RecoveryRequired, &|v| {
        v.as_object_mut().unwrap().remove("kind");
    });
    edit("schema 2", ErrorCode::UnsupportedFormat, &|v| v["schemaVersion"] = 2.into());
    edit("schema 2 with new field", ErrorCode::UnsupportedFormat, &|v| {
        v["schemaVersion"] = 2.into();
        v["newThing"] = true.into();
    });
    // Version 0 never existed. It's damage, not a newer Lockwell.
    edit("schema 0", ErrorCode::RecoveryRequired, &|v| v["schemaVersion"] = 0.into());
    edit("schema 0 with new field", ErrorCode::RecoveryRequired, &|v| {
        v["schemaVersion"] = 0.into();
        v["newThing"] = true.into();
    });
    edit("schema as string", ErrorCode::RecoveryRequired, &|v| v["schemaVersion"] = "1".into());

    for (name, bytes, code) in cases {
        let (_t, coord) = package();
        ensure_coordination_dir(&coord).unwrap();
        fs::write(txn_file(&coord), &bytes).unwrap();
        let err = read_txn_marker(&coord).unwrap_err();
        assert_eq!(err.code, code, "{name}: {err}");
        assert!(err.message.is_ascii(), "{name}");
        // Neither writing a new marker nor clearing one by ID may destroy it.
        let fresh = marker(OperationKind::Protect, "x");
        assert_eq!(write_txn_marker(&coord, &fresh).unwrap_err().code, code, "{name}");
        assert_eq!(clear_txn_marker(&coord, fresh.operation_id).unwrap_err().code, code, "{name}");
        assert_eq!(fs::read(txn_file(&coord)).unwrap(), bytes, "{name}: marker changed");
    }
}

#[test]
fn marker_that_is_a_folder_requires_recovery() {
    let (_t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    fs::create_dir(txn_file(&coord)).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap_err().code, ErrorCode::RecoveryRequired);
}

#[test]
fn clear_unreadable_only_clears_unreadable_markers() {
    let (_t, coord) = package();
    // Nothing there.
    clear_unreadable_txn_marker(&coord).unwrap();

    // Valid marker: refused.
    let m = marker(OperationKind::Export, "archive");
    write_txn_marker(&coord, &m).unwrap();
    assert_eq!(clear_unreadable_txn_marker(&coord).unwrap_err().code, ErrorCode::ItemBusy);
    assert_eq!(read_txn_marker(&coord).unwrap(), Some(m.clone()));
    clear_txn_marker(&coord, m.operation_id).unwrap();

    // Newer schema: refused.
    let newer = br#"{"schemaVersion":7,"whatever":true}"#;
    fs::write(txn_file(&coord), newer).unwrap();
    assert_eq!(clear_unreadable_txn_marker(&coord).unwrap_err().code, ErrorCode::UnsupportedFormat);
    assert_eq!(fs::read(txn_file(&coord)).unwrap(), newer);

    // Malformed: cleared, nothing left behind.
    fs::write(txn_file(&coord), b"{not json").unwrap();
    clear_unreadable_txn_marker(&coord).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap(), None);
    assert!(names(&coord).is_empty(), "{:?}", names(&coord));

    // A version below 1 can't come from a newer Lockwell, so guided recovery can clear it.
    let mut v = serde_json::to_value(marker(OperationKind::Protect, "copying")).unwrap();
    v["schemaVersion"] = 0.into();
    fs::write(txn_file(&coord), serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap_err().code, ErrorCode::RecoveryRequired);
    clear_unreadable_txn_marker(&coord).unwrap();
    assert_eq!(read_txn_marker(&coord).unwrap(), None);
    assert!(names(&coord).is_empty(), "{:?}", names(&coord));
}

#[test]
fn links_are_never_followed() {
    let (t, coord) = package();
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();

    // txn.json is a directory link.
    ensure_coordination_dir(&coord).unwrap();
    dir_link(&txn_file(&coord), &outside);
    assert_eq!(read_txn_marker(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
    let m = marker(OperationKind::Protect, "x");
    assert_eq!(write_txn_marker(&coord, &m).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(clear_txn_marker(&coord, m.operation_id).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(clear_unreadable_txn_marker(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
    assert!(names(&outside).is_empty());
    #[cfg(windows)]
    fs::remove_dir(txn_file(&coord)).unwrap();
    #[cfg(unix)]
    fs::remove_file(txn_file(&coord)).unwrap();

    // txn.json is a file symlink to a valid marker elsewhere.
    let target = outside.join("marker.json");
    fs::write(&target, m.to_json().unwrap()).unwrap();
    if try_symlink_file(&txn_file(&coord), &target) {
        assert_eq!(read_txn_marker(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(clear_txn_marker(&coord, m.operation_id).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(target.exists());
    }

    // The coordination folder is a link.
    let (t2, coord2) = package();
    let elsewhere = t2.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::write(elsewhere.join("txn.json"), m.to_json().unwrap()).unwrap();
    dir_link(&coord2, &elsewhere);
    assert_eq!(read_txn_marker(&coord2).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(write_txn_marker(&coord2, &m).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(clear_txn_marker(&coord2, m.operation_id).unwrap_err().code, ErrorCode::PathUnsafe);
    assert!(elsewhere.join("txn.json").exists());
}

#[test]
fn missing_coordination_folder_means_no_marker() {
    let (_t, coord) = package();
    assert_eq!(read_txn_marker(&coord).unwrap(), None);
    clear_txn_marker(&coord, OperationId::new_random()).unwrap();
    clear_unreadable_txn_marker(&coord).unwrap();
    assert!(!coord.exists());
}
