//! Item kinds, access modes and operation kinds.

use serde::{Deserialize, Serialize};

/// What a protected package holds. Must match the launcher extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    /// A protected folder. Launcher extension `.lwfolder`.
    Directory,
    /// A protected individual file. Launcher extension `.lwfile`.
    File,
}

impl ItemKind {
    /// Launcher extension without the leading dot.
    pub const fn extension(self) -> &'static str {
        match self {
            ItemKind::Directory => "lwfolder",
            ItemKind::File => "lwfile",
        }
    }

    /// Map a launcher extension (without dot) to a kind. ASCII case-insensitive, because
    /// Windows and default macOS volumes treat `Personal.LWFOLDER` and `Personal.lwfolder`
    /// as the same name.
    pub fn from_extension(ext: &str) -> Option<ItemKind> {
        if ext.eq_ignore_ascii_case("lwfolder") {
            Some(ItemKind::Directory)
        } else if ext.eq_ignore_ascii_case("lwfile") {
            Some(ItemKind::File)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            ItemKind::Directory => "directory",
            ItemKind::File => "file",
        }
    }
}

/// Mount access mode for an unlock session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessMode {
    ReadWrite,
    ReadOnly,
}

/// Kinds of durable operations. Recorded in local journals and shared transaction markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OperationKind {
    Protect,
    RemoveProtection,
    ChangePassword,
    Move,
    Duplicate,
    Export,
    Import,
    Delete,
    ClearStaleClaim,
}

impl OperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationKind::Protect => "protect",
            OperationKind::RemoveProtection => "removeProtection",
            OperationKind::ChangePassword => "changePassword",
            OperationKind::Move => "move",
            OperationKind::Duplicate => "duplicate",
            OperationKind::Export => "export",
            OperationKind::Import => "import",
            OperationKind::Delete => "delete",
            OperationKind::ClearStaleClaim => "clearStaleClaim",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_mapping() {
        assert_eq!(ItemKind::from_extension("lwfolder"), Some(ItemKind::Directory));
        assert_eq!(ItemKind::from_extension("LWFOLDER"), Some(ItemKind::Directory));
        assert_eq!(ItemKind::from_extension("lwfile"), Some(ItemKind::File));
        assert_eq!(ItemKind::from_extension("lw"), None);
        assert_eq!(ItemKind::Directory.extension(), "lwfolder");
        assert_eq!(serde_json::to_string(&ItemKind::Directory).unwrap(), "\"directory\"");
    }
}
