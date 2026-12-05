//! The encrypted app metadata of a protected file (plan section 10).
//!
//! A protected file's vault holds:
//!
//! ```text
//! content/<original file name>   the file, the only folder a mount shows
//! .lockwell/item.json            {"schemaVersion":1,"kind":"file","primaryName":"...","createdAtUnix":N}
//! ```
//!
//! The original name lives only here, inside the vault, encrypted. It's never written to the
//! descriptor or the shared marker. Parsing is strict: exactly these 4 fields, schema version
//! 1, kind `file`, and a primary name that is NFC, portable, not reserved and not a launcher
//! name. Anything else is `UNSUPPORTED_FORMAT`, and no message repeats the document.

use std::fmt;

use lockwell_core::layout::is_reserved_name;
use lockwell_core::{ErrorCode, ItemKind, LwError, LwResult};
use lockwell_engine_api::{
    FILE_CONTENT_DIR, ITEM_METADATA_PATH, VaultEngine, VaultHandle, is_portable_vault_path, metadata_json_problem,
};
use lockwell_storage::names::{check_portable_name, nfc};
use serde::{Deserialize, Serialize};

/// The only `schemaVersion` of `.lockwell/item.json` this build writes and reads.
pub const FILE_ITEM_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    schema_version: u32,
    kind: ItemKind,
    primary_name: String,
    created_at_unix: u64,
}

/// What `.lockwell/item.json` says about a protected file. `Debug` never shows the name.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct FileItem {
    /// The original file name, NFC. The file is `content/<primary_name>` in the vault.
    pub primary_name: String,
    pub created_at_unix: u64,
}

impl fmt::Debug for FileItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileItem")
            .field("primary_name", &format_args!("<{} bytes>", self.primary_name.len()))
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

impl FileItem {
    /// Metadata for a file named `name` (any Unicode form, stored as NFC).
    /// `INVALID_SELECTION` for a name that can't be a protected file's name.
    pub(crate) fn new(name: &str, created_at_unix: u64) -> LwResult<Self> {
        let primary_name = nfc(name);
        if !is_primary_name(&primary_name) {
            return Err(LwError::new(
                ErrorCode::InvalidSelection,
                "the file name can't be kept inside a protected file",
            ));
        }
        Ok(Self { primary_name, created_at_unix })
    }

    /// Vault path of the file: `content/<primary_name>`.
    pub(crate) fn content_path(&self) -> String {
        content_path(&self.primary_name)
    }

    /// The document written to `.lockwell/item.json`.
    pub(crate) fn to_json(&self) -> LwResult<String> {
        let wire = Wire {
            schema_version: FILE_ITEM_SCHEMA_VERSION,
            kind: ItemKind::File,
            primary_name: self.primary_name.clone(),
            created_at_unix: self.created_at_unix,
        };
        let json = serde_json::to_string(&wire).map_err(|_| LwError::internal("couldn't encode the file metadata"))?;
        if let Some(problem) = metadata_json_problem(&json) {
            return Err(LwError::internal(format!("the file metadata breaks the document rule: {problem}")));
        }
        Ok(json)
    }

    /// Parse `.lockwell/item.json` strictly. `UNSUPPORTED_FORMAT` for anything unexpected.
    pub(crate) fn parse(json: &str) -> LwResult<Self> {
        let damaged =
            |what: &str| LwError::new(ErrorCode::UnsupportedFormat, format!("the protected file's metadata {what}"));
        if metadata_json_problem(json).is_some() {
            return Err(damaged("isn't a valid document"));
        }
        // serde messages can quote the content, so only the kind of problem is reported.
        let wire: Wire = serde_json::from_str(json).map_err(|_| damaged("has unexpected content"))?;
        if wire.schema_version != FILE_ITEM_SCHEMA_VERSION {
            return Err(damaged("was written by a newer or unknown version"));
        }
        if wire.kind != ItemKind::File {
            return Err(damaged("doesn't describe a protected file"));
        }
        if !is_primary_name(&wire.primary_name) {
            return Err(damaged("names a file that can't be restored safely"));
        }
        Ok(Self { primary_name: wire.primary_name, created_at_unix: wire.created_at_unix })
    }
}

/// Vault path `content/<name>`.
pub(crate) fn content_path(name: &str) -> String {
    format!("{FILE_CONTENT_DIR}/{name}")
}

/// True for a name a protected file can have: NFC, portable, a valid vault name, not
/// reserved by Lockwell and not a launcher name.
pub(crate) fn is_primary_name(name: &str) -> bool {
    nfc(name) == name
        && check_portable_name(name).is_ok()
        && is_portable_vault_path(&content_path(name))
        && !is_reserved_name(name)
        && !name.rsplit_once('.').is_some_and(|(_, ext)| ItemKind::from_extension(ext).is_some())
}

/// Read and parse `.lockwell/item.json` from an open vault. A vault without it isn't a
/// protected file: `UNSUPPORTED_FORMAT`.
pub(crate) fn read_file_item(engine: &mut dyn VaultEngine, handle: &VaultHandle) -> LwResult<FileItem> {
    match engine.read_metadata(handle, ITEM_METADATA_PATH)? {
        Some(json) => FileItem::parse(&json),
        None => Err(LwError::new(ErrorCode::UnsupportedFormat, "the protected file's metadata is missing")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_round_trips_and_keeps_the_name_out_of_debug() {
        let item = FileItem::new("Passport.pdf", 1_733_300_000).unwrap();
        let json = item.to_json().unwrap();
        assert_eq!(
            json,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1733300000}"#
        );
        assert_eq!(FileItem::parse(&json).unwrap(), item);
        assert_eq!(item.content_path(), "content/Passport.pdf");
        assert!(!format!("{item:?}").contains("Passport"));
        // Names are stored as NFC, whatever form the file system gave.
        let decomposed = FileItem::new("Cafe\u{301}.txt", 1).unwrap();
        assert_eq!(decomposed.primary_name, "Caf\u{e9}.txt");
        // Spaces and no extension are fine.
        assert!(FileItem::new("Tax return 2024", 1).is_ok());
    }

    #[test]
    fn names_that_cant_be_kept_are_refused() {
        for bad in
            ["", "a:b", "con.txt", "trailing.", "x.lwfile", "x.LWFOLDER", ".lockwell-data", "a.lockwell-tmp-1", "a/b"]
        {
            assert_eq!(FileItem::new(bad, 1).unwrap_err().code, ErrorCode::InvalidSelection, "{bad:?}");
        }
    }

    #[test]
    fn parsing_is_strict_and_never_quotes_the_document() {
        for bad in [
            r#"{"schemaVersion":2,"kind":"file","primaryName":"a.txt","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"directory","primaryName":"a.txt","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"a.txt"}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"a.txt","createdAtUnix":1,"extra":true}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"a.txt","primaryName":"b.txt","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"../secret-name.txt","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"secret-name.lwfile","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"Café","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"","createdAtUnix":1}"#,
            r#"{"schemaVersion":1,"kind":"file","primaryName":"a.txt","createdAtUnix":-1}"#,
            "[]",
            "",
        ] {
            let error = FileItem::parse(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsupportedFormat, "{bad}");
            assert!(!error.message.contains("secret-name"), "{}", error.message);
        }
    }
}
