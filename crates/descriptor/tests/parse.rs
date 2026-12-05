//! Strict parsing and canonical writing of descriptors.

mod common;

use common::{EXAMPLE, PACKAGE, VAULT, code, descriptor, package_id, vault_id};
use lockwell_core::layout::DESCRIPTOR_MAX_BYTES;
use lockwell_core::{ErrorCode, ItemKind};
use lockwell_descriptor::{Descriptor, FIELDS, parse, to_bytes};

const INVALID: ErrorCode = ErrorCode::InvalidDescriptor;
const UNSUPPORTED: ErrorCode = ErrorCode::UnsupportedFormat;

/// A descriptor with one field's raw JSON value replaced (or removed with `None`).
fn with_field(name: &str, value: Option<&str>) -> String {
    let values = [
        ("magic", "\"Lockwell\""),
        ("schemaVersion", "1"),
        ("kind", "\"directory\""),
        ("packageId", "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\""),
        ("engine", "\"cryptomator-v8\""),
        ("engineVaultId", "\"b5d77645-c6e4-4b1a-9b75-292837438940\""),
    ];
    let parts: Vec<String> = values
        .iter()
        .filter_map(|(k, v)| {
            if *k == name {
                value.map(|replacement| format!("\"{k}\": {replacement}"))
            } else {
                Some(format!("\"{k}\": {v}"))
            }
        })
        .collect();
    format!("{{{}}}", parts.join(", "))
}

fn parse_str(s: &str) -> lockwell_core::LwResult<Descriptor> {
    parse(s.as_bytes())
}

#[test]
fn plan_example_parses() {
    let d = parse_str(EXAMPLE).unwrap();
    assert_eq!(d.kind, ItemKind::Directory);
    assert_eq!(d.package_id, package_id());
    assert_eq!(d.engine, "cryptomator-v8");
    assert_eq!(d.engine_vault_id, vault_id());
}

#[test]
fn to_bytes_is_the_canonical_form() {
    assert_eq!(String::from_utf8(to_bytes(&descriptor(ItemKind::Directory))).unwrap(), EXAMPLE);
    let file = String::from_utf8(to_bytes(&descriptor(ItemKind::File))).unwrap();
    assert!(file.contains("\"kind\": \"file\",\n"));
    assert!(file.ends_with("}\n"));
    assert!(!file.contains('\r'));
}

#[test]
fn round_trip_both_kinds() {
    for kind in [ItemKind::Directory, ItemKind::File] {
        let d = descriptor(kind);
        assert_eq!(parse(&to_bytes(&d)).unwrap(), d);
    }
}

#[test]
fn layout_and_order_dont_matter() {
    let compact = format!(
        "{{\"engineVaultId\":\"{VAULT}\",\"engine\":\"cryptomator-v8\",\"packageId\":\"{PACKAGE}\",\"kind\":\"file\",\"schemaVersion\":1,\"magic\":\"Lockwell\"}}"
    );
    assert_eq!(parse_str(&compact).unwrap().kind, ItemKind::File);
    let spaced = format!("\r\n\t {}\r\n\t ", with_field("kind", Some("\"directory\"")));
    assert!(parse_str(&spaced).is_ok());
    // Escapes decode to the same strings.
    let escaped = with_field("magic", Some("\"Lock\\u0077ell\""));
    assert!(parse_str(&escaped).is_ok());
}

#[test]
fn size_limit() {
    let base = to_bytes(&descriptor(ItemKind::Directory));
    let mut exact = base.clone();
    exact.resize(DESCRIPTOR_MAX_BYTES, b' ');
    assert!(parse(&exact).is_ok(), "a descriptor of exactly the limit is accepted");
    let mut over = base;
    over.resize(DESCRIPTOR_MAX_BYTES + 1, b' ');
    let err = parse(&over).unwrap_err();
    assert_eq!(err.code, INVALID);
    assert!(err.message.contains("limit"));
    assert_eq!(code(parse(&vec![b'{'; 1024 * 1024])), INVALID);
}

#[test]
fn encoding_rules() {
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(EXAMPLE.as_bytes());
    assert_eq!(code(parse(&bom)), INVALID);

    let utf16: Vec<u8> = EXAMPLE.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    assert_eq!(code(parse(&utf16)), INVALID);
    let mut utf16_bom = vec![0xFF, 0xFE];
    utf16_bom.extend_from_slice(&utf16);
    assert_eq!(code(parse(&utf16_bom)), INVALID);

    let mut bad_utf8 = EXAMPLE.as_bytes().to_vec();
    bad_utf8.insert(5, 0xFF);
    assert_eq!(code(parse(&bad_utf8)), INVALID);
    // Invalid UTF-8 inside a string value.
    let mut in_string = with_field("engine", Some("\"cryptomator-v8\"")).into_bytes();
    let at = in_string.windows(6).position(|w| w == b"crypto").unwrap();
    in_string[at] = 0xC3;
    assert_eq!(code(parse(&in_string)), INVALID);
}

#[test]
fn not_one_json_object() {
    for bad in [
        "",
        " ",
        "null",
        "true",
        "1",
        "\"Lockwell\"",
        "[]",
        &format!("[{EXAMPLE}]"),
        &format!("{EXAMPLE}{EXAMPLE}"),
        &format!("{EXAMPLE}x"),
        &EXAMPLE[..EXAMPLE.len() / 2],
        "{",
        "}",
        "{}",
        "{\"magic\": \"Lockwell\",}",
        "{'magic': 'Lockwell'}",
        "{\"magic\": \"Lockwell\" /* comment */}",
        "\u{0}",
    ] {
        assert_eq!(code(parse_str(bad)), INVALID, "accepted {bad:?}");
    }
}

#[test]
fn duplicate_keys_rejected() {
    // Same value twice.
    let twice = format!("{{\"packageId\": \"{PACKAGE}\", {}", &with_field("kind", Some("\"directory\""))[1..]);
    let err = parse_str(&twice).unwrap_err();
    assert_eq!(err.code, INVALID);
    assert!(err.message.contains("more than once"), "{}", err.message);

    // Different values: the parser must not silently pick one.
    let other = "11111111-2222-4333-8444-555555555555";
    let conflicting = format!("{{\"packageId\": \"{other}\", {}", &with_field("kind", Some("\"directory\""))[1..]);
    assert_eq!(code(parse_str(&conflicting)), INVALID);

    // A duplicate spelled with an escape is still a duplicate.
    let escaped = format!("{{\"\\u006dagic\": \"Lockwell\", {}", &with_field("kind", Some("\"directory\""))[1..]);
    assert_eq!(code(parse_str(&escaped)), INVALID);

    // Duplicate schemaVersion with a newer value can't sneak past as UNSUPPORTED_FORMAT.
    let versions = format!("{{\"schemaVersion\": 2, {}", &with_field("kind", Some("\"directory\""))[1..]);
    assert_eq!(code(parse_str(&versions)), INVALID);

    // Duplicates of an unknown key.
    let unknown = format!("{{\"x\": 1, \"x\": 2, {}", &with_field("kind", Some("\"directory\""))[1..]);
    assert_eq!(code(parse_str(&unknown)), INVALID);
}

#[test]
fn unknown_and_missing_fields() {
    let extra = format!("{{\"payloadPath\": \"../../etc\", {}", &with_field("kind", Some("\"directory\""))[1..]);
    let err = parse_str(&extra).unwrap_err();
    assert_eq!(err.code, INVALID);
    assert!(err.message.contains("payloadPath"));
    for name in FIELDS {
        assert_eq!(code(parse_str(&with_field(name, None))), INVALID, "accepted a descriptor without {name}");
    }
    // Field names are case-sensitive.
    let wrong_case = with_field("packageId", None).replace('}', &format!(", \"packageid\": \"{PACKAGE}\"}}"));
    assert_eq!(code(parse_str(&wrong_case)), INVALID);
}

#[test]
fn newer_schema_version_wins_over_unknown_fields() {
    // A newer version may add fields, so it's reported as UNSUPPORTED_FORMAT, not damage.
    let newer = format!("{{\"newField\": true, {}", &with_field("schemaVersion", Some("2"))[1..]);
    assert_eq!(code(parse_str(&newer)), UNSUPPORTED);
    let newer_without_kind = with_field("schemaVersion", Some("2")).replace("\"kind\": \"directory\", ", "");
    assert_eq!(code(parse_str(&newer_without_kind)), UNSUPPORTED);
    // But it still has to be a Lockwell descriptor.
    let not_ours = with_field("magic", Some("\"Other\"")).replace("\"schemaVersion\": 1", "\"schemaVersion\": 2");
    assert_eq!(code(parse_str(&not_ours)), INVALID);
}

#[test]
fn magic_rules() {
    for bad in ["\"lockwell\"", "\"LOCKWELL\"", "\"Lockwell \"", "\" Lockwell\"", "\"\"", "1", "null", "[\"Lockwell\"]"]
    {
        assert_eq!(code(parse_str(&with_field("magic", Some(bad)))), INVALID, "accepted magic {bad}");
    }
}

#[test]
fn schema_version_rules() {
    for newer in ["2", "3", "100", "4294967296", "18446744073709551615", "99999999999999999999999999999"] {
        assert_eq!(code(parse_str(&with_field("schemaVersion", Some(newer)))), UNSUPPORTED, "version {newer}");
    }
    for bad in ["0", "-1", "-0", "1.0", "1.5", "1e0", "1E0", "2.0", "\"1\"", "\"2\"", "true", "null", "[1]", "{}"] {
        assert_eq!(code(parse_str(&with_field("schemaVersion", Some(bad)))), INVALID, "version {bad}");
    }
}

#[test]
fn kind_rules() {
    assert_eq!(parse_str(&with_field("kind", Some("\"file\""))).unwrap().kind, ItemKind::File);
    for bad in ["\"Directory\"", "\"FILE\"", "\"dir\"", "\"folder\"", "\"\"", "1", "null", "true", "[\"file\"]"] {
        assert_eq!(code(parse_str(&with_field("kind", Some(bad)))), INVALID, "accepted kind {bad}");
    }
}

#[test]
fn engine_rules() {
    for other in ["\"cryptomator-v9\"", "\"cryptomator-v7\"", "\"CRYPTOMATOR-V8\"", "\"veracrypt\"", "\" \""] {
        assert_eq!(code(parse_str(&with_field("engine", Some(other)))), UNSUPPORTED, "engine {other}");
    }
    for bad in ["\"\"", "8", "null", "true", "[\"cryptomator-v8\"]", "{}"] {
        assert_eq!(code(parse_str(&with_field("engine", Some(bad)))), INVALID, "engine {bad}");
    }
    // An unknown engine is reported before its vault ID is judged, since another engine
    // may use another ID format.
    let other_engine = with_field("engine", Some("\"future\"")).replace(VAULT, "vault-7");
    assert_eq!(code(parse_str(&other_engine)), UNSUPPORTED);
}

#[test]
fn ids_must_be_canonical() {
    let bad_ids = [
        "\"../../x\"",
        "\"..\\\\..\\\\x\"",
        "\"/etc/passwd\"",
        "\"C:\\\\Windows\\\\System32\"",
        "\"\\\\\\\\server\\\\share\\\\x\"",
        "\"file:///etc/passwd\"",
        "\"https://example.com/x\"",
        "\"8C3E7AB9-5F94-4B76-A0A5-786CBA9888BD\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888BD\"",
        "\"00000000-0000-0000-0000-000000000000\"",
        "\"{8c3e7ab9-5f94-4b76-a0a5-786cba9888bd}\"",
        "\"urn:uuid:8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\"",
        "\"8c3e7ab95f944b76a0a5786cba9888bd\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\\n\"",
        "\" 8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888b\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bdd\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888b/\"",
        "\"8c3e7ab9-5f94-4b76-a0a5-786cba98\\u0000bd\"",
        "\"../../../../../../../../../../etc/pa\"",
        "\"\"",
        "null",
        "1",
        "[\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\"]",
    ];
    for field in ["packageId", "engineVaultId"] {
        for bad in bad_ids {
            let err = parse_str(&with_field(field, Some(bad))).unwrap_err();
            assert_eq!(err.code, INVALID, "accepted {field} {bad}");
        }
    }
}

#[test]
fn deep_nesting_doesnt_overflow() {
    let deep = format!("{}{}", "[".repeat(8000), "]".repeat(8000));
    let doc = format!("{{\"x\": {deep}, {}", &with_field("kind", Some("\"directory\""))[1..]);
    assert!(doc.len() <= DESCRIPTOR_MAX_BYTES);
    assert_eq!(code(parse_str(&doc)), INVALID);
    let unclosed = "[".repeat(DESCRIPTOR_MAX_BYTES);
    assert_eq!(code(parse_str(&unclosed)), INVALID);
    let objects = "{\"a\":".repeat(3000);
    assert_eq!(code(parse_str(&objects)), INVALID);
}

#[test]
fn messages_dont_repeat_content() {
    let key = "k".repeat(10_000);
    let doc = format!("{{\"{key}\": 1, {}", &with_field("kind", Some("\"directory\""))[1..]);
    let err = parse_str(&doc).unwrap_err();
    assert_eq!(err.code, INVALID);
    assert!(err.message.len() < 200, "message too long: {} bytes", err.message.len());

    let value = "v".repeat(10_000);
    let err = parse_str(&format!("\"{value}\"")).unwrap_err();
    assert!(err.message.len() < 200 && !err.message.contains("vvvv"));
    let err = parse_str(&with_field("kind", Some(&format!("\"{value}\"")))).unwrap_err();
    assert!(!err.message.contains("vvvv"));
}

#[test]
fn descriptor_new_uses_the_supported_engine() {
    let d = Descriptor::new(ItemKind::File, package_id(), vault_id());
    assert_eq!(d.engine, lockwell_core::layout::ENGINE_CRYPTOMATOR_V8);
}
