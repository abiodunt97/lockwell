//! Descriptor schema version 1: strict parsing and canonical writing.
//!
//! The rules match `docs/package-format-v1.md` section 4 and the JSON Schema in
//! `docs/schemas/descriptor-v1.schema.json`. In short: at most
//! [`DESCRIPTOR_MAX_BYTES`] bytes, UTF-8 without a byte order mark, one JSON object with
//! exactly the 6 fields in [`FIELDS`], no duplicate keys, canonical UUIDs.
//!
//! The parser checks in this order, so the error code is predictable:
//!
//! 1. size, byte order mark, UTF-8, JSON syntax, a single top-level object, duplicate keys
//!    (`INVALID_DESCRIPTOR`)
//! 2. `magic` is exactly `Lockwell` (`INVALID_DESCRIPTOR`)
//! 3. `schemaVersion` is the integer 1. A larger integer gives `UNSUPPORTED_FORMAT`
//!    before any other field is looked at, because a newer version may define other fields.
//!    Anything else (0, negative, a fraction, a string, missing) gives `INVALID_DESCRIPTOR`
//! 4. no unknown fields, no missing fields, `kind` is `directory` or `file`
//!    (`INVALID_DESCRIPTOR`)
//! 5. `engine` is `cryptomator-v8`. Another non-empty string gives `UNSUPPORTED_FORMAT`
//!    before `engineVaultId` is checked, because another engine may use another ID format.
//!    An empty string or a non-string gives `INVALID_DESCRIPTOR`
//! 6. `packageId` and `engineVaultId` are canonical UUIDs (`INVALID_DESCRIPTOR`)
//!
//! Error messages never repeat descriptor content, so a hostile file can't flood logs.

use std::collections::HashMap;
use std::fmt;

use lockwell_core::layout::{DESCRIPTOR_MAGIC, DESCRIPTOR_MAX_BYTES, DESCRIPTOR_SCHEMA_VERSION, ENGINE_CRYPTOMATOR_V8};
use lockwell_core::{EngineVaultId, ErrorCode, IdError, ItemKind, LwError, LwResult, PackageId};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

pub const FIELD_MAGIC: &str = "magic";
pub const FIELD_SCHEMA_VERSION: &str = "schemaVersion";
pub const FIELD_KIND: &str = "kind";
pub const FIELD_PACKAGE_ID: &str = "packageId";
pub const FIELD_ENGINE: &str = "engine";
pub const FIELD_ENGINE_VAULT_ID: &str = "engineVaultId";

/// Every field of a version 1 descriptor, in the order [`to_bytes`] writes them.
pub const FIELDS: [&str; 6] =
    [FIELD_MAGIC, FIELD_SCHEMA_VERSION, FIELD_KIND, FIELD_PACKAGE_ID, FIELD_ENGINE, FIELD_ENGINE_VAULT_ID];

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// A validated version 1 launcher descriptor.
///
/// [`parse`] only returns descriptors that pass every rule. The fields are public so callers
/// can build one for [`to_bytes`] and [`crate::publish`]. A hand-built value with another
/// `engine` is written as given, but [`crate::publish`] refuses to publish anything that
/// [`parse`] wouldn't accept back unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Descriptor {
    /// What the package holds. Must match the launcher extension.
    pub kind: ItemKind,
    /// Names the payload directory `<parent>/.lockwell-data/<packageId>`.
    pub package_id: PackageId,
    /// Vault format family. Always [`ENGINE_CRYPTOMATOR_V8`] in a parsed descriptor.
    pub engine: String,
    /// The vault ID the engine is expected to report after authentication. Only an
    /// expectation until the password is verified (plan section 5.1).
    pub engine_vault_id: EngineVaultId,
}

impl Descriptor {
    /// A descriptor for the only engine this build supports, `cryptomator-v8`.
    pub fn new(kind: ItemKind, package_id: PackageId, engine_vault_id: EngineVaultId) -> Self {
        Self { kind, package_id, engine: ENGINE_CRYPTOMATOR_V8.to_owned(), engine_vault_id }
    }
}

fn invalid(message: impl Into<String>) -> LwError {
    LwError::new(ErrorCode::InvalidDescriptor, message)
}

fn unsupported(message: impl Into<String>) -> LwError {
    LwError::new(ErrorCode::UnsupportedFormat, message)
}

// ---------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------

/// The top-level object as a list of (decoded key, exact value text) pairs, in file order.
/// Keeping the list (not a map) is what lets [`parse`] see duplicate keys.
struct RawObject(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for RawObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(RawObjectVisitor)
    }
}

struct RawObjectVisitor;

impl<'de> Visitor<'de> for RawObjectVisitor {
    type Value = RawObject;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RawObject, A::Error> {
        let mut fields = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value::<Box<RawValue>>()?;
            fields.push((key, value));
        }
        Ok(RawObject(fields))
    }
}

type Fields<'a> = HashMap<&'a str, &'a RawValue>;

/// Parse and validate a descriptor. Never panics, whatever the input.
///
/// Errors: `UNSUPPORTED_FORMAT` for a `schemaVersion` integer above 1 or an unknown
/// non-empty `engine` string, `INVALID_DESCRIPTOR` for everything else. See the module
/// documentation for the order of the checks.
pub fn parse(bytes: &[u8]) -> LwResult<Descriptor> {
    if bytes.len() > DESCRIPTOR_MAX_BYTES {
        return Err(invalid(format!(
            "descriptor is {} bytes, more than the {DESCRIPTOR_MAX_BYTES} byte limit",
            bytes.len()
        )));
    }
    if bytes.starts_with(UTF8_BOM) {
        return Err(invalid("descriptor starts with a byte order mark"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| invalid(format!("descriptor isn't valid UTF-8 (first bad byte at offset {})", e.valid_up_to())))?;
    let object: RawObject = serde_json::from_str(text)
        .map_err(|e| invalid(format!("descriptor isn't a single JSON object ({})", describe_json_error(&e))))?;
    let fields = index_fields(&object)?;

    let magic = string_field(&fields, FIELD_MAGIC)?;
    if magic != DESCRIPTOR_MAGIC {
        return Err(invalid(format!(
            "{FIELD_MAGIC} isn't \"{DESCRIPTOR_MAGIC}\", so this isn't a Lockwell descriptor"
        )));
    }

    let version = fields.get(FIELD_SCHEMA_VERSION).ok_or_else(|| missing(FIELD_SCHEMA_VERSION))?;
    match check_version(version.get()) {
        VersionCheck::Supported => {}
        VersionCheck::Newer => {
            return Err(unsupported(format!(
                "descriptor {FIELD_SCHEMA_VERSION} is newer than {DESCRIPTOR_SCHEMA_VERSION}, the only version this build reads"
            )));
        }
        VersionCheck::Invalid => {
            return Err(invalid(format!("{FIELD_SCHEMA_VERSION} must be the integer {DESCRIPTOR_SCHEMA_VERSION}")));
        }
    }

    // File order, so the message names the first unknown field.
    if let Some((key, _)) = object.0.iter().find(|(key, _)| !FIELDS.contains(&key.as_str())) {
        return Err(invalid(format!("unknown field {}", show_key(key))));
    }
    if let Some(name) = FIELDS.iter().find(|name| !fields.contains_key(*name)) {
        return Err(missing(name));
    }

    let kind = match string_field(&fields, FIELD_KIND)?.as_str() {
        "directory" => ItemKind::Directory,
        "file" => ItemKind::File,
        _ => return Err(invalid(format!("{FIELD_KIND} must be \"directory\" or \"file\""))),
    };

    let engine = string_field(&fields, FIELD_ENGINE)?;
    if engine.is_empty() {
        return Err(invalid(format!("{FIELD_ENGINE} is empty")));
    }
    if engine != ENGINE_CRYPTOMATOR_V8 {
        return Err(unsupported(format!(
            "{FIELD_ENGINE} isn't \"{ENGINE_CRYPTOMATOR_V8}\", the only engine this build supports"
        )));
    }

    let package_id =
        PackageId::parse(&string_field(&fields, FIELD_PACKAGE_ID)?).map_err(|e| bad_id(FIELD_PACKAGE_ID, &e))?;
    let engine_vault_id = EngineVaultId::parse(&string_field(&fields, FIELD_ENGINE_VAULT_ID)?)
        .map_err(|e| bad_id(FIELD_ENGINE_VAULT_ID, &e))?;

    Ok(Descriptor { kind, package_id, engine, engine_vault_id })
}

/// Map each decoded key to its value. Keys are compared after JSON unescaping, so
/// `"magic"` and `"magic"` count as the same key.
fn index_fields(object: &RawObject) -> LwResult<Fields<'_>> {
    let mut fields = Fields::with_capacity(object.0.len());
    for (key, value) in &object.0 {
        if fields.insert(key.as_str(), value.as_ref()).is_some() {
            return Err(invalid(format!("field {} appears more than once", show_key(key))));
        }
    }
    Ok(fields)
}

fn missing(name: &str) -> LwError {
    invalid(format!("the {name} field is missing"))
}

fn string_field(fields: &Fields<'_>, name: &str) -> LwResult<String> {
    let raw = fields.get(name).ok_or_else(|| missing(name))?;
    serde_json::from_str::<String>(raw.get()).map_err(|_| invalid(format!("{name} must be a string")))
}

fn bad_id(name: &str, err: &IdError) -> LwError {
    invalid(format!("{name} isn't a canonical lowercase UUID: {err}"))
}

enum VersionCheck {
    Supported,
    Newer,
    Invalid,
}

/// Classify the exact JSON text of `schemaVersion`. Only an integer literal counts:
/// `1.0`, `1e0` and `"1"` are invalid. A positive integer above the supported version,
/// even one too large for `u64`, is newer.
fn check_version(raw: &str) -> VersionCheck {
    let text = raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    let is_integer_literal = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    // JSON forbids leading zeros, so this can't trigger after serde_json accepted the text.
    // Kept so the function is correct on its own.
    if !is_integer_literal || (text.len() > 1 && text.starts_with('0')) {
        return VersionCheck::Invalid;
    }
    let supported = u64::from(DESCRIPTOR_SCHEMA_VERSION);
    match text.parse::<u64>() {
        Ok(v) if v == supported => VersionCheck::Supported,
        Ok(v) if v > supported => VersionCheck::Newer,
        Ok(_) => VersionCheck::Invalid,
        // Only digits and no leading zero, so the only failure is a value above u64::MAX.
        Err(_) => VersionCheck::Newer,
    }
}

/// A key for an error message: known field names as they are, anything else escaped and
/// shortened so a hostile key can't flood a log.
fn show_key(key: &str) -> String {
    const MAX_CHARS: usize = 32;
    if FIELDS.contains(&key) {
        return key.to_owned();
    }
    let mut shown: String = key.chars().take(MAX_CHARS).collect::<String>().escape_debug().collect();
    if key.chars().count() > MAX_CHARS {
        shown.push_str("...");
    }
    format!("\"{shown}\"")
}

/// Describe a JSON error by category and position only. serde_json's own message can
/// quote input text.
fn describe_json_error(err: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let what = match err.classify() {
        Category::Syntax => "syntax error",
        Category::Eof => "unexpected end of input",
        Category::Data => "the top level isn't an object",
        Category::Io => "read error",
    };
    format!("{what} at line {}, column {}", err.line(), err.column())
}

// ---------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------

/// Canonical bytes of a descriptor: UTF-8 JSON, 2-space indentation, the fields in
/// [`FIELDS`] order, `\n` line endings and a trailing newline. The same descriptor always
/// gives the same bytes on every platform. `parse(&to_bytes(d)) == Ok(d)` for every
/// descriptor that [`parse`] can return.
pub fn to_bytes(d: &Descriptor) -> Vec<u8> {
    let values = [
        json_string(DESCRIPTOR_MAGIC),
        DESCRIPTOR_SCHEMA_VERSION.to_string(),
        json_string(d.kind.as_str()),
        json_string(&d.package_id.to_canonical()),
        json_string(&d.engine),
        json_string(&d.engine_vault_id.to_canonical()),
    ];
    let mut out = String::with_capacity(256);
    out.push_str("{\n");
    for (i, (name, value)) in FIELDS.iter().zip(values.iter()).enumerate() {
        out.push_str("  ");
        out.push_str(&json_string(name));
        out.push_str(": ");
        out.push_str(value);
        if i + 1 < FIELDS.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("}\n");
    out.into_bytes()
}

/// A JSON string literal. Escapes `"`, `\` and control characters, writes everything else
/// as UTF-8.
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if c < '\u{20}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_classification() {
        assert!(matches!(check_version("1"), VersionCheck::Supported));
        assert!(matches!(check_version(" 1\n"), VersionCheck::Supported));
        assert!(matches!(check_version("2"), VersionCheck::Newer));
        assert!(matches!(check_version("18446744073709551616"), VersionCheck::Newer));
        assert!(matches!(check_version("0"), VersionCheck::Invalid));
        assert!(matches!(check_version("01"), VersionCheck::Invalid));
        assert!(matches!(check_version("-1"), VersionCheck::Invalid));
        assert!(matches!(check_version("1.0"), VersionCheck::Invalid));
        assert!(matches!(check_version("1e0"), VersionCheck::Invalid));
        assert!(matches!(check_version("\"1\""), VersionCheck::Invalid));
        assert!(matches!(check_version(""), VersionCheck::Invalid));
    }

    #[test]
    fn json_string_escapes() {
        assert_eq!(json_string("a\"b\\c\n\u{1}\u{7f}é"), "\"a\\\"b\\\\c\\n\\u0001\u{7f}é\"");
    }

    #[test]
    fn show_key_shortens_unknown_keys() {
        assert_eq!(show_key("magic"), "magic");
        let long = "x".repeat(1000);
        assert!(show_key(&long).len() < 50);
        assert_eq!(show_key("a\nb"), "\"a\\nb\"");
    }
}
