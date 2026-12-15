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

    /// Short action shown to the user, in the desktop app and on the command line. Never
    /// mentions secrets. It names only what exists: the app's Recovery page and the real
    /// commands, never a feature that's only planned.
    pub const fn user_action(self) -> &'static str {
        match self {
            ErrorCode::InvalidSelection => {
                "Check what you picked. Lockwell protects regular folders and files that aren't a drive root, a system folder or already protected."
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
                "The encrypted data for this item wasn't found in the .lockwell-data folder next to its launcher. Put the launcher back next to that folder, or restore both from a backup."
            }
            ErrorCode::VaultIdMismatch => {
                "The encrypted data next to this launcher belongs to another item. Open the item from its own launcher, or restore the launcher and its .lockwell-data folder together from a backup."
            }
            ErrorCode::UnsupportedFormat => "This item was made by a newer or unknown version. Update Lockwell.",
            ErrorCode::DependencyMissing => DEPENDENCY_MISSING_ACTION,
            ErrorCode::AuthFailedOrKeyMetadataInvalid => {
                "The password is wrong or the item's key file is damaged. Try again. If the password is right, restore the item's .lockwell-data folder from a backup."
            }
            ErrorCode::ItemBusy => {
                "Something is using this item, on this computer or another one. The details say what. Close it there, then try again. If Lockwell stopped while the item was unlocked (a crash, a power cut, a forced restart), clear the claim it left: in the Lockwell app, or with lockwell recover-claim and the item's launcher."
            }
            ErrorCode::SourceChanged => {
                "Files changed while Lockwell was working. Close every program using them and start again."
            }
            ErrorCode::VerificationFailed => {
                "The encrypted copy didn't match the original. Nothing was deleted. Try again."
            }
            ErrorCode::MountFailed => MOUNT_FAILED_ACTION,
            ErrorCode::OpenHandles => "Close the files and programs using this item, then lock it again.",
            ErrorCode::WriteOutcomeUnknown => {
                "Lockwell can't confirm that the last changes were saved. Reconnect the storage, check the files you changed last and try again. If the operation is listed under Recovery in the Lockwell app or by lockwell pending, finish it there or with lockwell recover."
            }
            ErrorCode::PlaintextCleanupIncomplete => {
                "The encrypted copy is safe, but some original files are still there. Finish the cleanup under Recovery in the Lockwell app, or with lockwell pending and lockwell recover."
            }
            ErrorCode::RecoveryRequired => {
                "This item needs recovery before it can be used. The details say which kind. Finish an interrupted operation under Recovery in the Lockwell app, or with lockwell pending and lockwell recover. Clear a claim left behind with lockwell recover-claim and the item's launcher."
            }
            ErrorCode::Cancelled => "The operation was cancelled.",
            ErrorCode::Internal => {
                "Something unexpected went wrong. Check under Recovery in the Lockwell app, or with lockwell pending, whether an operation needs to be finished. Please report this issue."
            }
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

/// [`ErrorCode::DependencyMissing`]'s action when the missing part is Lockwell's own: its Java
/// runtime, its engine worker or its controller. The driver that shows unlocked files has its
/// own action, [`MOUNT_PROVIDER_MISSING_ACTION`], so this one never sends the user to a driver
/// they already have.
const DEPENDENCY_MISSING_ACTION: &str = "A part of Lockwell is missing or couldn't start. Try again. If it keeps happening, restart the computer, then reinstall Lockwell.";

/// [`ErrorCode::DependencyMissing`]'s action when this computer has no driver that can show
/// unlocked files ([`user_action_for`]). Only the Mac's desktop app can set one up itself.
#[cfg(windows)]
const MOUNT_PROVIDER_MISSING_ACTION: &str = "A component Lockwell needs is missing. To unlock items, install WinFsp from https://winfsp.dev/rel/. If it's installed, reinstall Lockwell.";
#[cfg(target_os = "macos")]
const MOUNT_PROVIDER_MISSING_ACTION: &str = "A component Lockwell needs is missing. To unlock items, Lockwell needs macFUSE: unlock the item in the Lockwell app, which offers to set it up. If it's set up, reinstall Lockwell.";
#[cfg(not(any(windows, target_os = "macos")))]
const MOUNT_PROVIDER_MISSING_ACTION: &str = "A component Lockwell needs is missing. To unlock items, install FUSE 3 (the fuse3 package of your distribution). If it's installed, reinstall Lockwell.";

/// The action for an error with this code and message. The same as [`ErrorCode::user_action`],
/// except for a `DEPENDENCY_MISSING` error about the driver that shows unlocked files: every
/// such message ends in [`MOUNT_PROVIDER_NEEDED`], and its action names the driver. A missing
/// Java runtime or worker gets [`ErrorCode::user_action`]'s "reinstall Lockwell" instead.
///
/// A `VERIFICATION_FAILED` error about a file that's damaged inside the encrypted copy ends in
/// [`DAMAGED_ITEM`], and its action says how to get the rest back. Trying again never helps.
pub fn user_action_for(code: ErrorCode, message: &str) -> &'static str {
    if code == ErrorCode::DependencyMissing && message.contains(MOUNT_PROVIDER_NEEDED) {
        MOUNT_PROVIDER_MISSING_ACTION
    } else if code == ErrorCode::ItemBusy && message.contains(OPEN_IN_A_PROGRAM) {
        "Close the programs that use it, then try again."
    } else if code == ErrorCode::UnsupportedFormat && message.contains(OTHER_VERSION_RUNNING) {
        "Lock your items and stop the Lockwell that's running, then try again. Signing out and in again does both."
    } else if code == ErrorCode::VerificationFailed && message.contains(DAMAGED_ITEM) {
        "Something inside the item is damaged, and the encrypted copy was kept. Get the rest back: remove protection again and leave out what's damaged (the Lockwell app offers it, or lockwell restore --skip-damaged), or unlock the item and copy what you need. Look for the damaged file in a backup."
    } else {
        code.user_action()
    }
}

/// In the details of an `ITEM_BUSY` error when a program on this computer has a file or folder
/// open, so no claim and no other device is in the way.
pub const OPEN_IN_A_PROGRAM: &str = "open in another program";

/// In the details of an error when this program and the controller that runs are of different
/// Lockwell versions.
pub const OTHER_VERSION_RUNNING: &str = "another version of Lockwell is running in the background";

/// How the details of an error end when a file or folder inside an item can't be decrypted,
/// so nothing that reads the whole item can go on. The error names the entry.
pub const DAMAGED_ITEM: &str = "it's damaged inside the encrypted copy";

/// [`ErrorCode::MountFailed`]'s action: the driver that shows unlocked files, not Lockwell's
/// settings, is what can be checked.
#[cfg(windows)]
const MOUNT_FAILED_ACTION: &str = "The unlocked view couldn't be opened. Try again. If it keeps failing, reinstall WinFsp from https://winfsp.dev/rel/.";
#[cfg(target_os = "macos")]
const MOUNT_FAILED_ACTION: &str = "The unlocked view couldn't be opened. Try again. If it keeps failing, check that macFUSE is turned on in System Settings, General, Login Items & Extensions.";
#[cfg(not(any(windows, target_os = "macos")))]
const MOUNT_FAILED_ACTION: &str = "The unlocked view couldn't be opened. Try again. If it keeps failing, check that FUSE 3 (the fuse3 package) is installed and that your account can use /dev/fuse.";

/// The details of a `DEPENDENCY_MISSING` error when this computer has no driver that can
/// show unlocked files: which one Lockwell needs here and where to get it.
#[cfg(windows)]
pub const MOUNT_PROVIDER_NEEDED: &str =
    "Lockwell needs WinFsp to show unlocked files. Install it from https://winfsp.dev/rel/, then try again";
#[cfg(target_os = "macos")]
pub const MOUNT_PROVIDER_NEEDED: &str =
    "Lockwell needs macFUSE to show unlocked files. Unlock the item in the Lockwell app, which offers to set it up";
#[cfg(not(any(windows, target_os = "macos")))]
pub const MOUNT_PROVIDER_NEEDED: &str = "Lockwell needs FUSE 3 to show unlocked files. Install the fuse3 package of your \
     distribution (for example sudo apt install fuse3 or sudo dnf install fuse3), then try again";

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The longest [`InnerPath`] kept, in characters. Longer ones are cut and end in `...`.
pub const MAX_INNER_PATH_CHARS: usize = 1024;

/// A path inside a protected item that an error is about, such as the file whose name
/// can't be restored. It may hold decrypted names, so it's only ever shown to the user:
/// its `Debug` form hides it, it has no `Display`, and [`LwError`] never serializes it, so
/// it can't reach a log, a journal or an error message by accident. Control characters are
/// replaced by U+FFFD, so it can't move a terminal's cursor.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InnerPath(String);

impl InnerPath {
    pub fn new(path: &str) -> Self {
        let mut kept = String::new();
        for (count, ch) in path.chars().enumerate() {
            if count == MAX_INNER_PATH_CHARS {
                kept.push_str("...");
                break;
            }
            kept.push(if ch.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                ch
            });
        }
        Self(kept)
    }

    /// The path, for showing to the user only.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InnerPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InnerPath(<hidden>)")
    }
}

/// A Lockwell error: a code plus a short, non-secret diagnostic message, and sometimes the
/// path inside the item it's about.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct LwError {
    pub code: ErrorCode,
    /// Non-secret diagnostic detail. May include outer paths. Never passwords, keys or inner names.
    pub message: String,
    /// The path inside the item the error is about, when the engine named it (a name that
    /// can't be restored, for example). Shown to the user, never logged, never serialized.
    #[serde(skip)]
    entry: Option<InnerPath>,
}

pub type LwResult<T> = Result<T, LwError>;

impl LwError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), entry: None }
    }

    /// The same error, about `entry`, a path inside the item.
    pub fn with_entry(mut self, entry: InnerPath) -> Self {
        self.entry = Some(entry);
        self
    }

    /// The path inside the item this error is about, if the engine named one.
    pub fn entry(&self) -> Option<&InnerPath> {
        self.entry.as_ref()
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

    /// The action shown with this error ([`user_action_for`]).
    pub fn user_action(&self) -> &'static str {
        user_action_for(self.code, &self.message)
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
    fn an_inner_path_is_shown_but_never_logged_or_serialized() {
        let error = LwError::new(ErrorCode::PathUnsafe, "a name isn't portable")
            .with_entry(InnerPath::new("Minutes/Meeting 12:08.txt"));
        assert_eq!(error.entry().map(InnerPath::as_str), Some("Minutes/Meeting 12:08.txt"));
        for shown in [format!("{error}"), format!("{error:?}"), serde_json::to_string(&error).unwrap()] {
            assert!(!shown.contains("Meeting"), "{shown}");
        }
        let back: LwError = serde_json::from_str(&serde_json::to_string(&error).unwrap()).unwrap();
        assert!(back.entry().is_none());
        assert_eq!(InnerPath::new("a\u{1b}[2Jb\nc").as_str(), "a\u{fffd}[2Jb\u{fffd}c");
        let long = InnerPath::new(&"x".repeat(MAX_INNER_PATH_CHARS + 10));
        assert_eq!(long.as_str().chars().count(), MAX_INNER_PATH_CHARS + 3);
        assert!(long.as_str().ends_with("..."));
    }

    /// Audit 2026-12-09: no action names a feature that doesn't exist, and every one that
    /// sends the user to recovery names the real commands.
    #[test]
    fn user_actions_name_only_what_exists() {
        for code in ErrorCode::ALL {
            let text = code.user_action();
            for planned in ["Locate backing data", "recovery key", "Open Lockwell settings", "Check Lockwell settings"]
            {
                assert!(!text.contains(planned), "{code} names {planned}: {text}");
            }
        }
        for code in [ErrorCode::WriteOutcomeUnknown, ErrorCode::PlaintextCleanupIncomplete, ErrorCode::RecoveryRequired]
        {
            let text = code.user_action();
            assert!(text.contains("lockwell pending") && text.contains("lockwell recover"), "{code}: {text}");
        }
        assert!(ErrorCode::RecoveryRequired.user_action().contains("lockwell recover-claim"));
        let driver = if cfg!(windows) {
            "WinFsp"
        } else if cfg!(target_os = "macos") {
            "macFUSE"
        } else {
            "fuse3"
        };
        let no_driver = LwError::new(
            ErrorCode::DependencyMissing,
            format!("no local mount provider is available. {MOUNT_PROVIDER_NEEDED}"),
        );
        for text in [no_driver.user_action(), ErrorCode::MountFailed.user_action(), MOUNT_PROVIDER_NEEDED] {
            assert!(text.contains(driver), "{text}");
        }
        if cfg!(windows) {
            assert!(MOUNT_PROVIDER_NEEDED.contains("https://winfsp.dev/rel/"));
        }
    }

    /// A missing Java runtime once said to install WinFsp, which the user already had. Only
    /// an error about the driver names it. Every other missing part says to reinstall.
    #[test]
    fn only_a_missing_driver_names_the_driver() {
        let java = LwError::new(ErrorCode::DependencyMissing, "the bundled Java runtime wasn't found next to Lockwell");
        let worker = LwError::new(ErrorCode::DependencyMissing, "the engine worker didn't start correctly (INTERNAL)");
        for error in [&java, &worker] {
            assert_eq!(error.user_action(), DEPENDENCY_MISSING_ACTION);
        }
        assert_eq!(ErrorCode::DependencyMissing.user_action(), DEPENDENCY_MISSING_ACTION);
        for driver in ["WinFsp", "macFUSE", "FUSE"] {
            assert!(!DEPENDENCY_MISSING_ACTION.contains(driver), "{driver}");
        }
        assert!(DEPENDENCY_MISSING_ACTION.contains("reinstall Lockwell"));
        let no_driver =
            LwError::new(ErrorCode::DependencyMissing, format!("no supported mount provider. {MOUNT_PROVIDER_NEEDED}"));
        assert_eq!(no_driver.user_action(), MOUNT_PROVIDER_MISSING_ACTION);
        // The driver's sentence only changes the action of a DEPENDENCY_MISSING error.
        let busy = LwError::new(ErrorCode::ItemBusy, MOUNT_PROVIDER_NEEDED);
        assert_eq!(busy.user_action(), ErrorCode::ItemBusy.user_action());
    }

    /// Audit 2026-12-15: "try again" never helps with a damaged file or another version's
    /// controller, and an internal error can't promise that nothing was deleted.
    #[test]
    fn actions_fit_what_happened() {
        let damaged = LwError::new(ErrorCode::VerificationFailed, format!("engine: reading a file. {DAMAGED_ITEM}"));
        assert!(damaged.user_action().contains("--skip-damaged") && !damaged.user_action().contains("Try again"));
        let other = LwError::new(ErrorCode::UnsupportedFormat, format!("{OTHER_VERSION_RUNNING}, so nothing was done"));
        assert_ne!(other.user_action(), ErrorCode::UnsupportedFormat.user_action());
        assert!(!ErrorCode::Internal.user_action().contains("No data was deleted"));
        assert!(ErrorCode::ItemBusy.user_action().contains("lockwell recover-claim"));
        let open = LwError::new(ErrorCode::ItemBusy, format!("C:\\a.txt is {OPEN_IN_A_PROGRAM}"));
        assert_eq!(open.user_action(), "Close the programs that use it, then try again.");
    }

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
        for text in [MOUNT_PROVIDER_MISSING_ACTION, MOUNT_PROVIDER_NEEDED] {
            assert!(!text.contains('\u{2014}') && !text.contains(';'), "{text}");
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
