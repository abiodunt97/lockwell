//! Property tests: the parser never panics, and writing then parsing is lossless.

mod common;

use lockwell_core::layout::{DESCRIPTOR_MAX_BYTES, ENGINE_CRYPTOMATOR_V8};
use lockwell_core::{EngineVaultId, ErrorCode, ItemKind, PackageId};
use lockwell_descriptor::{Descriptor, FIELDS, parse, to_bytes};
use proptest::prelude::*;
use serde_json::{Map, Value};

/// If parsing succeeded, the result must survive a write and a second parse unchanged.
fn check_consistent(bytes: &[u8]) {
    if let Ok(d) = parse(bytes) {
        assert_eq!(parse(&to_bytes(&d)).as_ref(), Ok(&d));
        assert_eq!(d.engine, ENGINE_CRYPTOMATOR_V8);
    }
}

fn arb_key() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => proptest::sample::select(FIELDS.to_vec()).prop_map(str::to_owned),
        1 => ".{0,12}",
    ]
}

fn arb_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_filter("finite", |f| f.is_finite()).prop_map(Value::from),
        ".{0,40}".prop_map(Value::String),
        proptest::sample::select(vec![
            "Lockwell",
            "directory",
            "file",
            "cryptomator-v8",
            "8c3e7ab9-5f94-4b76-a0a5-786cba9888bd",
            "b5d77645-c6e4-4b1a-9b75-292837438940",
            "../../x",
            "",
        ])
        .prop_map(|s| Value::String(s.to_owned())),
        (0u64..4).prop_map(Value::from),
    ]
}

fn arb_json() -> impl Strategy<Value = Value> {
    arb_leaf().prop_recursive(5, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((arb_key(), inner), 0..8)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// A valid descriptor object with some fields replaced, removed or added.
fn arb_near_valid() -> impl Strategy<Value = Value> {
    let valid = serde_json::from_slice::<Value>(common::EXAMPLE.as_bytes()).unwrap();
    proptest::collection::vec((arb_key(), proptest::option::of(arb_json())), 0..4).prop_map(move |edits| {
        let mut object = valid.as_object().cloned().unwrap();
        for (key, value) in edits {
            match value {
                Some(v) => object.insert(key, v),
                None => object.remove(&key),
            };
        }
        Value::Object(object)
    })
}

fn arb_id<T: std::fmt::Debug, F: Fn(&str) -> Option<T>>(make: F) -> impl Strategy<Value = T> {
    any::<[u8; 16]>().prop_filter_map("nil", move |bytes| {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let s = format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]);
        make(&s)
    })
}

fn arb_descriptor() -> impl Strategy<Value = Descriptor> {
    (
        prop_oneof![Just(ItemKind::Directory), Just(ItemKind::File)],
        arb_id(|s| PackageId::parse(s).ok()),
        arb_id(|s| EngineVaultId::parse(s).ok()),
    )
        .prop_map(|(kind, package_id, vault_id)| Descriptor::new(kind, package_id, vault_id))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn never_panics_on_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        check_consistent(&bytes);
    }

    #[test]
    fn never_panics_on_large_bytes(bytes in proptest::collection::vec(any::<u8>(), DESCRIPTOR_MAX_BYTES - 64..DESCRIPTOR_MAX_BYTES + 64)) {
        let result = parse(&bytes);
        if bytes.len() > DESCRIPTOR_MAX_BYTES {
            prop_assert_eq!(result.unwrap_err().code, ErrorCode::InvalidDescriptor);
        }
    }

    #[test]
    fn never_panics_on_json_values(value in arb_json()) {
        check_consistent(&serde_json::to_vec(&value).unwrap());
        check_consistent(&serde_json::to_vec_pretty(&value).unwrap());
    }

    #[test]
    fn never_panics_on_near_valid_objects(value in arb_near_valid()) {
        let bytes = serde_json::to_vec(&value).unwrap();
        let result = parse(&bytes);
        if let Ok(d) = &result {
            // Success means the object had exactly the 6 fields with valid values.
            let object = value.as_object().unwrap();
            prop_assert_eq!(object.len(), FIELDS.len());
            let package_id = d.package_id.to_canonical();
            let vault_id = d.engine_vault_id.to_canonical();
            prop_assert_eq!(object["packageId"].as_str(), Some(package_id.as_str()));
            prop_assert_eq!(object["engineVaultId"].as_str(), Some(vault_id.as_str()));
            prop_assert_eq!(object["kind"].as_str(), Some(d.kind.as_str()));
            prop_assert_eq!(object["schemaVersion"].as_u64(), Some(1));
        }
        check_consistent(&bytes);
    }

    #[test]
    fn never_panics_on_mutated_canonical_bytes(
        d in arb_descriptor(),
        edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>(), 0u8..3), 1..8),
    ) {
        let mut bytes = to_bytes(&d);
        for (index, byte, op) in edits {
            match op {
                0 if !bytes.is_empty() => { let i = index.index(bytes.len()); bytes[i] = byte; }
                1 => { let i = index.index(bytes.len() + 1); bytes.insert(i, byte); }
                _ if !bytes.is_empty() => { let i = index.index(bytes.len()); bytes.remove(i); }
                _ => {}
            }
        }
        check_consistent(&bytes);
    }

    #[test]
    fn round_trip(d in arb_descriptor()) {
        let bytes = to_bytes(&d);
        prop_assert!(bytes.len() < DESCRIPTOR_MAX_BYTES);
        prop_assert_eq!(parse(&bytes), Ok(d.clone()));
        // The canonical form is stable.
        prop_assert_eq!(to_bytes(&parse(&bytes).unwrap()), bytes);
    }

    #[test]
    fn engine_strings_are_escaped(d in arb_descriptor(), engine in "\\PC{0,64}|[\\x00-\\x1f\"\\\\]{0,8}") {
        let d = Descriptor { engine: engine.clone(), ..d };
        let bytes = to_bytes(&d);
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        prop_assert_eq!(value["engine"].as_str(), Some(engine.as_str()));
        let expected = if engine == ENGINE_CRYPTOMATOR_V8 {
            None
        } else if engine.is_empty() {
            Some(ErrorCode::InvalidDescriptor)
        } else {
            Some(ErrorCode::UnsupportedFormat)
        };
        prop_assert_eq!(parse(&bytes).err().map(|e| e.code), expected);
    }
}
