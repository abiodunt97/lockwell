//! Keeps docs/schemas/descriptor-v1.schema.json in step with the parser and the core
//! constants.

mod common;

use std::path::PathBuf;

use lockwell_core::layout::{DESCRIPTOR_MAGIC, DESCRIPTOR_SCHEMA_VERSION, ENGINE_CRYPTOMATOR_V8};
use lockwell_core::{ItemKind, PackageId};
use lockwell_descriptor::{FIELDS, parse};
use serde_json::Value;

fn schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/descriptor-v1.schema.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

#[test]
fn schema_matches_the_parser() {
    let s = schema();
    assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(s["type"], "object");
    assert_eq!(s["additionalProperties"], false);

    let required: Vec<&str> = s["required"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(required, FIELDS);
    let properties = s["properties"].as_object().unwrap();
    let mut names: Vec<&str> = properties.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut fields = FIELDS.to_vec();
    fields.sort_unstable();
    assert_eq!(names, fields);

    assert_eq!(properties["magic"]["const"], DESCRIPTOR_MAGIC);
    assert_eq!(properties["schemaVersion"]["type"], "integer");
    assert_eq!(properties["schemaVersion"]["const"], DESCRIPTOR_SCHEMA_VERSION);
    assert_eq!(properties["engine"]["const"], ENGINE_CRYPTOMATOR_V8);
    let kinds: Vec<&str> = properties["kind"]["enum"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(kinds, [ItemKind::Directory.as_str(), ItemKind::File.as_str()]);

    for id_field in ["packageId", "engineVaultId"] {
        assert_eq!(properties[id_field]["$ref"], "#/$defs/canonicalUuid");
    }
    let uuid = &s["$defs"]["canonicalUuid"];
    assert_eq!(uuid["minLength"], 36);
    assert_eq!(uuid["maxLength"], 36);
    assert_eq!(uuid["pattern"], "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    assert_eq!(uuid["not"]["const"], "00000000-0000-0000-0000-000000000000");
    assert!(PackageId::parse(uuid["not"]["const"].as_str().unwrap()).is_err());
}

#[test]
fn schema_examples_parse() {
    let s = schema();
    for example in s["examples"].as_array().unwrap() {
        let bytes = serde_json::to_vec_pretty(example).unwrap();
        parse(&bytes).unwrap();
    }
    let example = serde_json::to_vec(&s["examples"][0]).unwrap();
    assert_eq!(parse(&example).unwrap(), parse(common::EXAMPLE.as_bytes()).unwrap());
}

#[test]
fn schema_text_follows_writing_rules() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/descriptor-v1.schema.json");
    let text = std::fs::read_to_string(path).unwrap();
    assert!(!text.contains('\u{2014}'), "em dash in the schema");
    assert!(!text.contains(';'), "semicolon in the schema");
}
