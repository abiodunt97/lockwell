//! Error taxonomy (plan section 11.2).
//!
//! Every failure that reaches a user maps to one [`ErrorCode`]. Each code has a short user
//! action and a retry policy. Messages carried by [`LwError`] must never contain passwords,
//! keys, decrypted inner file names or raw engine exceptions.

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidSelection,
    UnsupportedFs,
    PathUnsafe,
    DestinationExists,
    InsufficientSpace,
    PermissionDenied,
    NetworkUnavailable,
    InvalidDescriptor,
    PayloadMissing,
    VaultIdMismatch,
    UnsupportedFormat,
    DependencyMissing,
    AuthFailedOrKeyMetadataInvalid,
    ItemBusy,
    SourceChanged,
    VerificationFailed,
    MountFailed,
    OpenHandles,
    WriteOutcomeUnknown,
    PlaintextCleanupIncomplete,
    RecoveryRequired,
    Cancelled,
    /// Not in the plan's list: an internal invariant was broken (a bug). Always fails closed.
    Internal,
}

/// How a caller may retry after an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RetryPolicy {
    /// Retrying the same request is safe and may succeed.
    Safe,
    /// Retry only after the user changes something (frees space, closes files, picks another name).
    AfterUserAction,
    /// Don't retry the normal operation. Run the guided recovery flow instead.
    RecoveryOnly,
    /// Retrying can't help.
    Never,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 23] = [
        ErrorCode::InvalidSelection,
        ErrorCode::UnsupportedFs,
        ErrorCode::PathUnsafe,
        ErrorCode::DestinationExists,
        ErrorCode::InsufficientSpace,
        ErrorCode::PermissionDenied,
        ErrorCode::NetworkUnavailable,
        ErrorCode::InvalidDescriptor,
        ErrorCode::PayloadMissing,
        ErrorCode::VaultIdMismatch,
        ErrorCode::UnsupportedFormat,
        ErrorCode::DependencyMissing,
        ErrorCode::AuthFailedOrKeyMetadataInvalid,
        ErrorCode::ItemBusy,
        ErrorCode::SourceChanged,
        ErrorCode::VerificationFailed,
        ErrorCode::MountFailed,
        ErrorCode::OpenHandles,
        ErrorCode::WriteOutcomeUnknown,
        ErrorCode::PlaintextCleanupIncomplete,
        ErrorCode::RecoveryRequired,
        ErrorCode::Cancelled,
        ErrorCode::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidSelection => "INVALID_SELECTION",
            ErrorCode::UnsupportedFs => "UNSUPPORTED_FS",
            ErrorCode::PathUnsafe => "PATH_UNSAFE",
            ErrorCode::DestinationExists => "DESTINATION_EXISTS",
            ErrorCode::InsufficientSpace => "INSUFFICIENT_SPACE",
            ErrorCode::PermissionDenied => "PERMISSION_DENIED",
            ErrorCode::NetworkUnavailable => "NETWORK_UNAVAILABLE",
            ErrorCode::InvalidDescriptor => "INVALID_DESCRIPTOR",
            ErrorCode::PayloadMissing => "PAYLOAD_MISSING",
            ErrorCode::VaultIdMismatch => "VAULT_ID_MISMATCH",
            ErrorCode::UnsupportedFormat => "UNSUPPORTED_FORMAT",
            ErrorCode::DependencyMissing => "DEPENDENCY_MISSING",
            ErrorCode::AuthFailedOrKeyMetadataInvalid => "AUTH_FAILED_OR_KEY_METADATA_INVALID",
            ErrorCode::ItemBusy => "ITEM_BUSY",
            ErrorCode::SourceChanged => "SOURCE_CHANGED",
            ErrorCode::VerificationFailed => "VERIFICATION_FAILED",
            ErrorCode::MountFailed => "MOUNT_FAILED",
            ErrorCode::OpenHandles => "OPEN_HANDLES",
            ErrorCode::WriteOutcomeUnknown => "WRITE_OUTCOME_UNKNOWN",
            ErrorCode::PlaintextCleanupIncomplete => "PLAINTEXT_CLEANUP_INCOMPLETE",
            ErrorCode::RecoveryRequired => "RECOVERY_REQUIRED",
            ErrorCode::Cancelled => "CANCELLED",
            ErrorCode::Internal => "INTERNAL",
        }
    }

    /// Short action shown to the user. Never mentions secrets.
    pub const fn user_action(self) -> &'static str {
        match self {
            ErrorCode::InvalidSelection => {
                "Pick a regular folder or file that isn't a drive root, a system folder or already protected."
            }
            ErrorCode::UnsupportedFs => {
                "This storage location doesn't support the operations Lockwell needs. Use a local drive or a supported SMB share."
            }
            ErrorCode::PathUnsafe => {
                "The item contains links, special files or names that can't be protected safely. Remove or rename them and try again."
            }
            ErrorCode::DestinationExists => {
                "Something with that name already exists. Choose a different name or location."
            }
            ErrorCode::InsufficientSpace => "Free up space on the storage location and try again.",
            ErrorCode::PermissionDenied => {
                "Your account can't read, create, rename or delete items here. Check the folder or share permissions."
            }
            ErrorCode::NetworkUnavailable => {
                "The storage location can't be reached. Check the network or NAS connection and retry."
            }
            ErrorCode::InvalidDescriptor => "This protected item's launcher file is damaged or not a Lockwell file.",
            ErrorCode::PayloadMissing => {
                "The encrypted data for this item wasn't found next to it. Use Locate backing data or restore it from a backup."
            }
            ErrorCode::VaultIdMismatch => {
                "The encrypted data doesn't belong to this launcher. Use Locate backing data to pick the right one."
            }
            ErrorCode::UnsupportedFormat => "This item was made by a newer or unknown version. Update Lockwell.",
            ErrorCode::DependencyMissing => {
                "A required component isn't installed. Open Lockwell settings to install or repair it."
            }
            ErrorCode::AuthFailedOrKeyMetadataInvalid => {
                "The password is wrong or the item's key file is damaged. Try again or use your recovery key."
            }
            ErrorCode::ItemBusy => "This item is in use or being changed on this or another device. Try again later.",
            ErrorCode::SourceChanged => {
                "Files changed while Lockwell was working. Close every program using them and start again."
            }
            ErrorCode::VerificationFailed => {
                "The encrypted copy didn't match the original. Nothing was deleted. Try again."
            }
            ErrorCode::MountFailed => "The unlocked view couldn't be opened. Check Lockwell settings and try again.",
            ErrorCode::OpenHandles => "Close the files and programs using this item, then lock it again.",
            ErrorCode::WriteOutcomeUnknown => {
                "Lockwell can't confirm that the last changes were saved. Reconnect the storage and run recovery."
            }
            ErrorCode::PlaintextCleanupIncomplete => {
                "The encrypted copy is safe, but some original files are still there. Run recovery to finish the cleanup."
            }
            ErrorCode::RecoveryRequired => {
                "This item needs recovery before it can be used. Open Lockwell to run the guided recovery."
            }
            ErrorCode::Cancelled => "The operation was cancelled.",
            ErrorCode::Internal => "Something unexpected went wrong. No data was deleted. Please report this issue.",
        }
    }

    pub const fn retry_policy(self) -> RetryPolicy {
        match self {
            ErrorCode::NetworkUnavailable | ErrorCode::ItemBusy | ErrorCode::MountFailed => RetryPolicy::Safe,
            ErrorCode::InsufficientSpace
            | ErrorCode::PermissionDenied
            | ErrorCode::DestinationExists
            | ErrorCode::OpenHandles
            | ErrorCode::SourceChanged
            | ErrorCode::PathUnsafe
            | ErrorCode::DependencyMissing
            | ErrorCode::AuthFailedOrKeyMetadataInvalid
            | ErrorCode::VerificationFailed
            | ErrorCode::PayloadMissing
            | ErrorCode::VaultIdMismatch
            | ErrorCode::Cancelled
            | ErrorCode::InvalidSelection => RetryPolicy::AfterUserAction,
            ErrorCode::WriteOutcomeUnknown | ErrorCode::PlaintextCleanupIncomplete | ErrorCode::RecoveryRequired => {
                RetryPolicy::RecoveryOnly
            }
            ErrorCode::UnsupportedFs
            | ErrorCode::InvalidDescriptor
            | ErrorCode::UnsupportedFormat
            | ErrorCode::Internal => RetryPolicy::Never,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Lockwell error: a code plus a short, non-secret diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct LwError {
    pub code: ErrorCode,
    /// Non-secret diagnostic detail. May include outer paths. Never passwords, keys or inner names.
    pub message: String,
}

pub type LwResult<T> = Result<T, LwError>;

impl LwError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    /// Map an I/O error to a code. `fallback` is used when the error kind says nothing specific.
    /// Callers whose step may have partly completed on remote storage (rename, write, flush,
    /// close) must map network failures to [`ErrorCode::WriteOutcomeUnknown`] themselves.
    pub fn from_io(fallback: ErrorCode, context: &str, err: &io::Error) -> Self {
        let code = classify_io(err).unwrap_or(fallback);
        Self::new(code, format!("{context}: {}", describe_io(err)))
    }

    pub fn user_action(&self) -> &'static str {
        self.code.user_action()
    }
}

/// Classify an I/O error into a Lockwell code if it clearly maps to one.
pub fn classify_io(err: &io::Error) -> Option<ErrorCode> {
    use io::ErrorKind as K;
    if is_network_error(err) {
        return Some(ErrorCode::NetworkUnavailable);
    }
    match err.kind() {
        K::PermissionDenied | K::ReadOnlyFilesystem => Some(ErrorCode::PermissionDenied),
        K::StorageFull | K::QuotaExceeded | K::FileTooLarge => Some(ErrorCode::InsufficientSpace),
        K::AlreadyExists | K::DirectoryNotEmpty => Some(ErrorCode::DestinationExists),
        K::ResourceBusy | K::ExecutableFileBusy => Some(ErrorCode::ItemBusy),
        K::Interrupted => None,
        _ => None,
    }
}

/// True when the error indicates lost or unreachable network storage.
pub fn is_network_error(err: &io::Error) -> bool {
    use io::ErrorKind as K;
    if matches!(
        err.kind(),
        K::HostUnreachable
            | K::NetworkUnreachable
            | K::NetworkDown
            | K::ConnectionReset
            | K::ConnectionAborted
            | K::NotConnected
            | K::TimedOut
            | K::StaleNetworkFileHandle
            | K::BrokenPipe
    ) {
        return true;
    }
    #[cfg(windows)]
    if let Some(raw) = err.raw_os_error() {
        // ERROR_REM_NOT_LIST 51, ERROR_BAD_NETPATH 53, ERROR_NETWORK_BUSY 54, ERROR_DEV_NOT_EXIST 55,
        // ERROR_UNEXP_NET_ERR 59, ERROR_NETNAME_DELETED 64, ERROR_BAD_NET_NAME 67,
        // ERROR_SEM_TIMEOUT 121, ERROR_NETWORK_UNREACHABLE 1231, ERROR_HOST_UNREACHABLE 1232,
        // ERROR_CONNECTION_ABORTED 1236, ERROR_NO_NETWORK 1222, ERROR_NOT_CONNECTED 2250,
        // ERROR_CONNECTION_UNAVAIL 1201, ERROR_BAD_NET_RESP 58, ERROR_UNEXP_NET_ERR 59
        return matches!(raw, 51 | 53 | 54 | 55 | 58 | 59 | 64 | 67 | 121 | 1201 | 1222 | 1231 | 1232 | 1236 | 2250);
    }
    false
}

fn describe_io(err: &io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => format!("{:?} (os error {code})", err.kind()),
        None => format!("{:?}", err.kind()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_serialize_as_plan_names() {
        for code in ErrorCode::ALL {
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
        }
    }

    #[test]
    fn user_actions_follow_writing_rules() {
        for code in ErrorCode::ALL {
            let text = code.user_action();
            assert!(!text.is_empty());
            assert!(!text.contains('\u{2014}'), "em dash in {code}");
            assert!(!text.contains(';'), "semicolon in {code}");
            assert!(!text.to_lowercase().contains("password") || code == ErrorCode::AuthFailedOrKeyMetadataInvalid);
        }
    }

    #[test]
    fn io_classification() {
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(classify_io(&e), Some(ErrorCode::PermissionDenied));
        let e = io::Error::from(io::ErrorKind::StorageFull);
        assert_eq!(classify_io(&e), Some(ErrorCode::InsufficientSpace));
        let e = io::Error::from(io::ErrorKind::TimedOut);
        assert_eq!(classify_io(&e), Some(ErrorCode::NetworkUnavailable));
        let e = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(classify_io(&e), None);
    }

    #[test]
    fn display_contains_code() {
        let e = LwError::new(ErrorCode::ItemBusy, "claim held");
        assert_eq!(e.to_string(), "ITEM_BUSY: claim held");
    }
}
