//! Property tests: untrusted coordination records never panic the parsers, valid records
//! round trip, and any content in a claim folder counts as a held claim.

mod common;

use std::fs;

use common::{claim_dir, claim_file, package, txn_file};
use lockwell_coordinator::{
    ClaimInfo, ClaimPurpose, ClaimStatus, TxnMarker, ensure_coordination_dir, inspect, read_txn_marker,
};
use lockwell_core::{ClaimToken, ErrorCode, OperationId, OperationKind, PackageId, SessionId};
use proptest::prelude::*;
use serde_json::{Map, Value};

const KINDS: [OperationKind; 9] = [
    OperationKind::Protect,
    OperationKind::RemoveProtection,
    OperationKind::ChangePassword,
    OperationKind::Move,
    OperationKind::Duplicate,
    OperationKind::Export,
    OperationKind::Import,
    OperationKind::Delete,
    OperationKind::ClearStaleClaim,
];

/// Arbitrary JSON values, a few levels deep.
fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_filter("finite", |f| f.is_finite()).prop_map(Value::from),
        ".{0,80}".prop_map(Value::String),
        "[0-9a-f]{64}".prop_map(Value::String),
        "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}".prop_map(Value::String),
        prop::sample::select(vec!["session", "maintenance", "conversion", "protect", "move", "clearStaleClaim"])
            .prop_map(|s| Value::String(s.to_owned())),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(".{0,12}", inner, 0..6).prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// JSON objects built mostly from the real field names, with arbitrary values.
fn record_like() -> impl Strategy<Value = Value> {
    let keys = prop::sample::select(vec![
        "schemaVersion",
        "token",
        "purpose",
        "appVersion",
        "createdAtUnix",
        "deviceLabel",
        "sessionId",
        "operationId",
        "kind",
        "phase",
        "packageId",
        "extra",
    ]);
    prop::collection::vec((keys, json_value()), 0..12).prop_map(|pairs| {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert(k.to_owned(), v);
        }
        Value::Object(m)
    })
}

fn valid_label() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}[A-Za-z0-9]")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn claim_parser_never_panics_on_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = ClaimInfo::from_json(&bytes);
    }

    #[test]
    fn marker_parser_never_panics_on_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        if let Err(e) = TxnMarker::from_json(&bytes) {
            prop_assert!(matches!(e.code, ErrorCode::RecoveryRequired | ErrorCode::UnsupportedFormat));
        }
    }

    #[test]
    fn parsers_never_panic_on_record_like_json(v in record_like()) {
        let bytes = serde_json::to_vec(&v).unwrap();
        if let Ok(info) = ClaimInfo::from_json(&bytes) {
            prop_assert!(info.validate().is_ok());
            prop_assert_eq!(ClaimInfo::from_json(&info.to_json().unwrap()).unwrap(), info);
        }
        match TxnMarker::from_json(&bytes) {
            Ok(m) => {
                prop_assert!(m.validate().is_ok());
                prop_assert_eq!(TxnMarker::from_json(&m.to_json().unwrap()).unwrap(), m);
            }
            Err(e) => prop_assert!(matches!(e.code, ErrorCode::RecoveryRequired | ErrorCode::UnsupportedFormat)),
        }
    }

    #[test]
    fn valid_markers_round_trip(
        phase in "[A-Za-z0-9_-]{1,64}",
        kind in prop::sample::select(KINDS.to_vec()),
        with_package in any::<bool>(),
    ) {
        let package = with_package.then(PackageId::new_random);
        let m = TxnMarker::new(OperationId::new_random(), kind, &phase, package).unwrap();
        prop_assert_eq!(TxnMarker::from_json(&m.to_json().unwrap()).unwrap(), m);
    }

    #[test]
    fn invalid_phases_are_refused(phase in ".{0,80}") {
        let ok = !phase.is_empty()
            && phase.len() <= 64
            && phase.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        prop_assert_eq!(TxnMarker::new(OperationId::new_random(), OperationKind::Move, &phase, None).is_ok(), ok);
    }

    #[test]
    fn valid_claims_round_trip(
        label in valid_label(),
        purpose in prop::sample::select(vec![ClaimPurpose::Session, ClaimPurpose::Maintenance, ClaimPurpose::Conversion]),
        created in any::<u64>(),
        with_session in any::<bool>(),
        with_op in any::<bool>(),
    ) {
        let info = ClaimInfo {
            schema_version: 1,
            token: ClaimToken::new_random(),
            purpose,
            app_version: "1.2.3".into(),
            created_at_unix: created,
            device_label: label,
            session_id: with_session.then(SessionId::new_random),
            operation_id: with_op.then(OperationId::new_random),
        };
        prop_assert!(info.validate().is_ok());
        prop_assert_eq!(ClaimInfo::from_json(&info.to_json().unwrap()).unwrap(), info);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Whatever is in claim.json, the claim never reads as free and inspect never panics.
    #[test]
    fn any_claim_record_counts_as_held(bytes in prop_oneof![
        prop::collection::vec(any::<u8>(), 0..20_000),
        record_like().prop_map(|v| serde_json::to_vec(&v).unwrap()),
    ]) {
        let (_t, coord) = package();
        ensure_coordination_dir(&coord).unwrap();
        fs::create_dir(claim_dir(&coord)).unwrap();
        fs::write(claim_file(&coord), &bytes).unwrap();
        let status = inspect(&coord).unwrap();
        prop_assert!(!status.is_free());
        if let ClaimStatus::Unreadable(reason) = &status {
            prop_assert!(reason.is_ascii());
        }
        if bytes.len() > 16 * 1024 {
            prop_assert!(matches!(status, ClaimStatus::Unreadable(_)));
        }
    }

    /// Whatever is in txn.json, reading it never panics and never reports "no marker".
    #[test]
    fn any_marker_file_blocks_a_normal_unlock(bytes in prop_oneof![
        prop::collection::vec(any::<u8>(), 0..20_000),
        record_like().prop_map(|v| serde_json::to_vec(&v).unwrap()),
    ]) {
        let (_t, coord) = package();
        ensure_coordination_dir(&coord).unwrap();
        fs::write(txn_file(&coord), &bytes).unwrap();
        match read_txn_marker(&coord) {
            Ok(found) => prop_assert!(found.is_some()),
            Err(e) => prop_assert!(matches!(e.code, ErrorCode::RecoveryRequired | ErrorCode::UnsupportedFormat)),
        }
    }
}
