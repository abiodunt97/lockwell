//! Keeps docs/schemas/claim-v1.schema.json and docs/schemas/txn-marker-v1.schema.json in
//! step with the records this crate writes and reads.

use std::path::PathBuf;

use lockwell_coordinator::validate::{MAX_APP_VERSION_CHARS, MAX_DEVICE_LABEL_CHARS, MAX_PHASE_CHARS};
use lockwell_coordinator::{
    CLAIM_SCHEMA_VERSION, ClaimInfo, ClaimPurpose, TXN_SCHEMA_VERSION, TxnMarker, validate_device_label,
};
use lockwell_core::{ClaimToken, OperationId, OperationKind, PackageId, SessionId};
use serde_json::Value;

const UUID_PATTERN: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";

fn schema_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas").join(name)
}

fn schema(name: &str) -> Value {
    let path = schema_path(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

fn strings(v: &Value) -> Vec<String> {
    let mut s: Vec<String> = v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect();
    s.sort();
    s
}

/// Checks shared by both schemas: draft, closed object, required and optional fields.
fn check_shape(s: &Value, minimal: &Value, full: &Value) {
    assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(s["type"], "object");
    assert_eq!(s["additionalProperties"], false);
    assert_eq!(strings(&s["required"]), keys(minimal), "required fields");
    assert_eq!(keys(&s["properties"]), keys(full), "all fields");
    let uuid = &s["$defs"]["canonicalUuid"];
    assert_eq!(uuid["pattern"], UUID_PATTERN);
    assert_eq!(uuid["minLength"], 36);
    assert_eq!(uuid["maxLength"], 36);
    assert_eq!(uuid["not"]["const"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(s["properties"]["appVersion"]["pattern"], format!("^[A-Za-z0-9.+-]{{1,{MAX_APP_VERSION_CHARS}}}$"));
}

fn claim(device_label: Option<&str>, session: bool, op: bool) -> ClaimInfo {
    ClaimInfo {
        schema_version: CLAIM_SCHEMA_VERSION,
        token: ClaimToken::new_random(),
        purpose: ClaimPurpose::Session,
        app_version: "0.1.0".into(),
        created_at_unix: 1,
        device_label: device_label.map(str::to_owned),
        session_id: session.then(SessionId::new_random),
        operation_id: op.then(OperationId::new_random),
    }
}

#[test]
fn claim_schema_matches_claim_info() {
    let s = schema("claim-v1.schema.json");
    let minimal = serde_json::from_slice(&claim(None, false, false).to_json().unwrap()).unwrap();
    let full = serde_json::from_slice(&claim(Some("Laptop"), true, true).to_json().unwrap()).unwrap();
    check_shape(&s, &minimal, &full);

    let p = &s["properties"];
    assert_eq!(p["schemaVersion"]["type"], "integer");
    assert_eq!(p["schemaVersion"]["const"], CLAIM_SCHEMA_VERSION);
    assert_eq!(p["token"]["pattern"], "^[0-9a-f]{64}$");
    let purposes = [ClaimPurpose::Session, ClaimPurpose::Maintenance, ClaimPurpose::Conversion];
    let mut expected: Vec<String> = purposes.iter().map(|p| p.as_str().to_owned()).collect();
    expected.sort();
    assert_eq!(strings(&p["purpose"]["enum"]), expected);
    assert_eq!(p["createdAtUnix"]["type"], "integer");
    assert_eq!(p["createdAtUnix"]["maximum"].as_u64(), Some(u64::MAX));
    assert_eq!(p["deviceLabel"]["maxLength"], MAX_DEVICE_LABEL_CHARS);
    for id in ["sessionId", "operationId"] {
        assert_eq!(p[id]["$ref"], "#/$defs/canonicalUuid");
    }

    for example in s["examples"].as_array().unwrap() {
        let bytes = serde_json::to_vec_pretty(example).unwrap();
        ClaimInfo::from_json(&bytes).unwrap_or_else(|e| panic!("example doesn't parse: {e}"));
    }
}

/// The deviceLabel pattern is a negated character class. Every range in it must be
/// refused by validate_device_label, and the characters just outside each range accepted.
#[test]
fn device_label_pattern_matches_the_validator() {
    let s = schema("claim-v1.schema.json");
    let pattern = s["properties"]["deviceLabel"]["pattern"].as_str().unwrap();
    let class = pattern.strip_prefix("^[^").and_then(|r| r.strip_suffix("]+$")).expect("a negated class");
    let mut ranges = Vec::new();
    let mut rest = class;
    while !rest.is_empty() {
        let (lo, after) = take_escape(rest);
        match after.strip_prefix('-') {
            Some(after_dash) => {
                let (hi, after_hi) = take_escape(after_dash);
                ranges.push((lo, hi));
                rest = after_hi;
            }
            None => {
                ranges.push((lo, lo));
                rest = after;
            }
        }
    }
    assert!(ranges.len() >= 6, "{ranges:?}");
    let inside = |c: char| ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c));
    for (lo, hi) in &ranges {
        for c in [*lo, *hi] {
            assert!(validate_device_label(&format!("a{c}b")).is_err(), "U+{:04X} is allowed", u32::from(c));
        }
        for n in [u32::from(*lo).wrapping_sub(1), u32::from(*hi) + 1] {
            if let Some(c) = char::from_u32(n).filter(|c| !inside(*c) && !c.is_control()) {
                assert!(validate_device_label(&format!("a{c}b")).is_ok(), "U+{n:04X} is refused");
            }
        }
    }
}

/// One `\uXXXX` or `\u{X...}` escape at the start of `s`, and the rest.
fn take_escape(s: &str) -> (char, &str) {
    let hex = s.strip_prefix("\\u").unwrap_or_else(|| panic!("expected \\u in {s:?}"));
    let (digits, rest) = match hex.strip_prefix('{') {
        Some(braced) => braced.split_once('}').unwrap_or_else(|| panic!("unclosed \\u{{ in {s:?}")),
        None => (&hex[..4], &hex[4..]),
    };
    let code = u32::from_str_radix(digits, 16).unwrap();
    (char::from_u32(code).unwrap(), rest)
}

#[test]
fn txn_schema_matches_txn_marker() {
    let s = schema("txn-marker-v1.schema.json");
    let op = OperationId::new_random();
    let minimal =
        serde_json::from_slice(&TxnMarker::new(op, OperationKind::Protect, "x", None).unwrap().to_json().unwrap())
            .unwrap();
    let with_package = TxnMarker::new(op, OperationKind::Protect, "x", Some(PackageId::new_random())).unwrap();
    let full = serde_json::from_slice(&with_package.to_json().unwrap()).unwrap();
    check_shape(&s, &minimal, &full);

    let p = &s["properties"];
    assert_eq!(p["schemaVersion"]["type"], "integer");
    assert_eq!(p["schemaVersion"]["const"], TXN_SCHEMA_VERSION);
    assert_eq!(p["phase"]["pattern"], format!("^[A-Za-z0-9_-]{{1,{MAX_PHASE_CHARS}}}$"));
    for id in ["operationId", "packageId"] {
        assert_eq!(p[id]["$ref"], "#/$defs/canonicalUuid");
    }
    let kinds = [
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
    let mut expected: Vec<String> = kinds.iter().map(|k| k.as_str().to_owned()).collect();
    expected.sort();
    assert_eq!(strings(&p["kind"]["enum"]), expected);
    // Each name is also what serde writes for that kind.
    for kind in kinds {
        assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
    }

    for example in s["examples"].as_array().unwrap() {
        let bytes = serde_json::to_vec_pretty(example).unwrap();
        TxnMarker::from_json(&bytes).unwrap_or_else(|e| panic!("example doesn't parse: {e}"));
    }
}

#[test]
fn schema_text_follows_writing_rules() {
    for name in ["claim-v1.schema.json", "txn-marker-v1.schema.json"] {
        let text = std::fs::read_to_string(schema_path(name)).unwrap();
        assert!(!text.contains('\u{2014}'), "em dash in {name}");
        assert!(!text.contains(';'), "semicolon in {name}");
    }
}
