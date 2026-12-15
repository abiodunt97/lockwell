//! Typed, versioned controller protocol (plan sections 4.4 and 12.2).
//!
//! Every frame holds 1 JSON object (framing in [`crate::framing`]).
//!
//! Client to controller, 1 request per frame:
//!
//! ```json
//! {"v":2,"id":7,"command":{"openProtectedItem":{"path":"Z:\\Shared\\Personal.lwfolder","readOnly":false}}}
//! ```
//!
//! Controller to client: 0 or more events, then exactly 1 final `ok` or `error` message, all
//! carrying the request `id`:
//!
//! ```json
//! {"v":2,"id":7,"message":{"event":{"progress":{"operationId":"...","progress":{...}}}}}
//! {"v":2,"id":7,"message":{"ok":{"unlocked":{"session":{...}}}}}
//! {"v":2,"id":7,"message":{"error":{"code":"ITEM_BUSY","userAction":"...","retry":"safe","message":"..."}}}
//! ```
//!
//! Long operations (protect, change password, remove protection, recover) first send an
//! `operationStarted` event with the controller operation ID. That ID is what `cancel`
//! takes, and every progress event and the final message carry it. Durable operations also
//! report the journal operation ID, which is what `listPendingOperations` shows and
//! `recover` takes.
//!
//! Commands are an externally tagged enum on purpose: serde reads its fields straight from
//! the frame without buffering them first, so a password string is copied exactly once,
//! from the frame buffer (which is wiped) into a [`Secret`]. Internally tagged or untagged
//! enums would buffer every string into an intermediate value first. A password that
//! contains characters JSON must escape (`"`, `\` or control characters) also passes
//! through serde_json's scratch buffer, which isn't wiped. That's a known limitation.
//!
//! The desktop app keeps the same single copy on its side. Its windows send each command
//! to the desktop process as raw JSON bytes (a Tauri raw request, with the progress channel
//! in a header), and [`decode_command`] reads them straight into the [`Command`]. Tauri
//! never turns them into a JSON value. What can't be wiped there: the password field's
//! value and the JSON text built from it are JavaScript strings, the WebView and Tauri copy
//! the request bytes into buffers of their own and free them without wiping, and the
//! frontend can only zero its own byte array after sending. See `docs/limitations.md`.

use std::path::PathBuf;

use lockwell_coordinator::{ClaimInfo, ClaimPurpose, ClaimStatus};
use lockwell_core::EngineVaultId;
use lockwell_core::{
    ErrorCode, InnerPath, ItemKind, ItemState, LwError, OperationId, OperationKind, PackageId, Progress, RetryPolicy,
    Secret, SessionId,
};
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// The only protocol version this build speaks. Raise it with every change that an older or
/// newer build can't read: the types refuse unknown and missing fields. 2 since 2026-12-15
/// (version 1 had the inactivity lock's fields, and none of the claim recovery's newer ones).
pub const PROTOCOL_VERSION: u32 = 2;

/// Longest list sent in one reply. Longer lists are cut and flagged. Lists are cut by size
/// too ([`MAX_LIST_BYTES`]), so a reply always fits in 1 frame.
pub const MAX_LIST_ENTRIES: usize = 100;

/// Longest warning list sent in one reply.
pub const MAX_WARNINGS: usize = 50;

/// Most unreadable journal records sent in one reply. Each carries a path and a message,
/// so the list is kept short enough to fit in 1 frame next to the pending operations.
pub const MAX_UNREADABLE_ENTRIES: usize = 20;

/// Most bytes of JSON the lists in 1 reply may take together. Paths can be long, so a count
/// alone doesn't keep a reply in 1 frame: lists are cut by size too
/// ([`truncate_to_fit`]). The rest of the frame is left for the reply around them.
pub const MAX_LIST_BYTES: usize = lockwell_core::layout::IPC_MAX_FRAME_BYTES - 4096;

// ---------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------

/// One client request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    /// Protocol version. Must be [`PROTOCOL_VERSION`].
    pub v: u32,
    /// Chosen by the client, echoed in every message that answers this request.
    pub id: u64,
    pub command: Command,
}

impl Request {
    pub fn new(id: u64, command: Command) -> Self {
        Self { v: PROTOCOL_VERSION, id, command }
    }
}

/// Every command the controller accepts. Nothing else is ever executed.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Command {
    Ping {},
    /// Validate a folder before the protect dialog asks for a password.
    PreflightProtect(PathArgs),
    /// Long operation.
    ProtectFolder(ProtectArgs),
    /// Validate a single file before the protect dialog asks for a password.
    PreflightProtectFile(PathArgs),
    /// Long operation. Protects a single file: its launcher is `<file name>.lwfile`.
    ProtectFile(ProtectArgs),
    /// Read a launcher without a password.
    InspectItem(PathArgs),
    /// Double-click route for folders and files. Without a password: `alreadyUnlocked` (the
    /// item opens again from the existing mount, no second worker) or `needsPassword`.
    OpenProtectedItem(OpenArgs),
    Lock(LockArgs),
    LockAll {},
    ListSessions {},
    /// What locks nobody asked for (after sleep, a lost claim, a maintenance step, a
    /// shutdown) have to tell the user: lost changes, or a session that ended without a clean
    /// lock. Kept until dismissed.
    ListLockNotices {},
    /// The user saw the notice of 1 item.
    DismissLockNotice(DismissLockNoticeArgs),
    /// Long operation.
    ChangePassword(ChangePasswordArgs),
    /// Long operation.
    RemoveProtection(RemoveProtectionArgs),
    ListKnownItems {},
    ListPendingOperations {},
    /// Long operation.
    Recover(RecoverArgs),
    GetSettings {},
    UpdateSettings(SettingsUpdate),
    /// Delete the local catalogue rows. Never touches protected packages.
    ClearCatalogue {},
    /// Ask a running long operation to stop at its next safe point.
    Cancel(CancelArgs),
    /// Lock every session, then exit. Refused while anything stays unlocked or runs.
    Shutdown {},
    /// Guided stale claim recovery (plan 7.2), step 1: read the claim of a launcher.
    /// Refuses what `clearStaleClaim` would refuse. Changes nothing.
    InspectClaim(PathArgs),
    /// Guided stale claim recovery, step 2: clear the claim the user was shown, after they
    /// confirmed that no device has the item open.
    ClearStaleClaim(ClearStaleClaimArgs),
    /// The item's password reminder, for a password prompt that shows it on request.
    ShowReminder(PathArgs),
    /// Set, change or remove the item's password reminder. Needs the item's password.
    SetReminder(SetReminderArgs),
    /// Guided clear of the claim that lets only 1 protect run at a time in a folder, step 1:
    /// read the claim of the folder at `path` (the one that holds `.lockwell-data`). Refuses
    /// what `clearConversionClaim` would refuse, apart from a claim that's too recent.
    /// Changes nothing.
    InspectConversionClaim(PathArgs),
    /// Step 2: clear the claim the user was shown, after they confirmed that no device is
    /// protecting anything in the folder. `path` is the folder, `confirmed` that confirmation.
    ClearConversionClaim(ClearStaleClaimArgs),
}

impl Command {
    /// Wire names of every command, in declaration order.
    pub const NAMES: [&'static str; 28] = [
        "ping",
        "preflightProtect",
        "protectFolder",
        "preflightProtectFile",
        "protectFile",
        "inspectItem",
        "openProtectedItem",
        "lock",
        "lockAll",
        "listSessions",
        "listLockNotices",
        "dismissLockNotice",
        "changePassword",
        "removeProtection",
        "listKnownItems",
        "listPendingOperations",
        "recover",
        "getSettings",
        "updateSettings",
        "clearCatalogue",
        "cancel",
        "shutdown",
        "inspectClaim",
        "clearStaleClaim",
        "showReminder",
        "setReminder",
        "inspectConversionClaim",
        "clearConversionClaim",
    ];

    /// Wire name of this command.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Ping {} => "ping",
            Command::PreflightProtect(_) => "preflightProtect",
            Command::ProtectFolder(_) => "protectFolder",
            Command::PreflightProtectFile(_) => "preflightProtectFile",
            Command::ProtectFile(_) => "protectFile",
            Command::InspectItem(_) => "inspectItem",
            Command::OpenProtectedItem(_) => "openProtectedItem",
            Command::Lock(_) => "lock",
            Command::LockAll {} => "lockAll",
            Command::ListSessions {} => "listSessions",
            Command::ListLockNotices {} => "listLockNotices",
            Command::DismissLockNotice(_) => "dismissLockNotice",
            Command::ChangePassword(_) => "changePassword",
            Command::RemoveProtection(_) => "removeProtection",
            Command::ListKnownItems {} => "listKnownItems",
            Command::ListPendingOperations {} => "listPendingOperations",
            Command::Recover(_) => "recover",
            Command::GetSettings {} => "getSettings",
            Command::UpdateSettings(_) => "updateSettings",
            Command::ClearCatalogue {} => "clearCatalogue",
            Command::Cancel(_) => "cancel",
            Command::Shutdown {} => "shutdown",
            Command::InspectClaim(_) => "inspectClaim",
            Command::ClearStaleClaim(_) => "clearStaleClaim",
            Command::ShowReminder(_) => "showReminder",
            Command::SetReminder(_) => "setReminder",
            Command::InspectConversionClaim(_) => "inspectConversionClaim",
            Command::ClearConversionClaim(_) => "clearConversionClaim",
        }
    }

    /// True for a name this build knows.
    pub fn is_known(name: &str) -> bool {
        !name.is_empty() && Self::NAMES.contains(&name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathArgs {
    pub path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectArgs {
    pub path: PathBuf,
    #[serde(with = "secret_serde")]
    pub password: Secret,
    #[serde(with = "secret_serde")]
    pub confirmation: Secret,
    /// Keep the retired original after the encrypted copy is verified. The result is then
    /// "Encrypted copy created. Original still exists.", not full protection.
    pub keep_original: bool,
    /// Neutral launcher name instead of the folder or file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_stem: Option<String>,
    /// The user confirmed that programs writing to the folder or file are closed and that
    /// backups and snapshots may still hold plaintext.
    pub acknowledged_quiescence: bool,
    /// A password reminder kept with the item. Not encrypted: anyone who can see the item's
    /// folder can read it. Refused when it holds the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminder: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenArgs {
    pub path: PathBuf,
    #[serde(default, with = "secret_serde::option", skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    #[serde(default)]
    pub read_only: bool,
    /// For an item in a sync folder while `syncFolders` is `ask`: true allows editing,
    /// false opens read-only, and the choice is remembered for the item. Absent uses the
    /// item's last choice (read-only the first time). Ignored otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_edit: Option<bool>,
    /// Once the item is open, show it: a folder in the file manager, a protected file with
    /// its default app (a program or script never starts, its folder is shown instead).
    /// False starts nothing, for the CLI's `--no-launch` and for tests. Defaults to true.
    #[serde(default = "launch_by_default")]
    pub launch: bool,
}

fn launch_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockArgs {
    pub session_id: SessionId,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DismissLockNoticeArgs {
    pub package_id: PackageId,
    /// The `atUnix` of the notice that was shown. A notice that changed since stays.
    pub at_unix: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordArgs {
    pub path: PathBuf,
    #[serde(with = "secret_serde")]
    pub old: Secret,
    #[serde(with = "secret_serde")]
    pub new: Secret,
    #[serde(with = "secret_serde")]
    pub confirmation: Secret,
    /// The password reminder for the new password. It replaces the old one. Absent removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminder: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetReminderArgs {
    pub path: PathBuf,
    #[serde(with = "secret_serde")]
    pub password: Secret,
    /// The new reminder. Absent removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminder: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveProtectionArgs {
    pub path: PathBuf,
    #[serde(with = "secret_serde")]
    pub password: Secret,
    /// Name of the restored folder next to the launcher. Defaults to the display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_name: Option<String>,
    /// After a verified restore, delete the launcher and the encrypted package.
    pub delete_package: bool,
    /// The user confirmed that this creates plaintext.
    pub acknowledged_plaintext: bool,
    /// Restore what can be read and leave out files and folders that are damaged inside the
    /// encrypted copy. The encrypted copy is always kept then: it's refused together with
    /// `deletePackage`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_damaged: bool,
}

/// The user's choice in the guided recovery dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryChoice {
    Automatic,
    RollBack,
    RollForward,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoverArgs {
    /// Journal operation ID from `listPendingOperations`.
    pub operation_id: OperationId,
    #[serde(default, with = "secret_serde::option", skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    #[serde(default, with = "secret_serde::option", skip_serializing_if = "Option::is_none")]
    pub replacement_password: Option<Secret>,
    pub decision: RecoveryChoice,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_on_session_lock: Option<bool>,
    /// Keep the unencrypted original after a lock by default (ADR-010).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_original: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_folders: Option<SyncFolderPolicy>,
    /// Allow Touch ID unlock in the macOS desktop app (ADR-005).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touch_id_unlock: Option<bool>,
}

/// How items in a folder that a sync service copies to other devices are unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SyncFolderPolicy {
    /// Read-only, so 2 devices can never make conflicting changes. The default.
    #[default]
    ReadOnly,
    /// The unlock dialog asks, starting on the item's last choice (read-only the first time).
    Ask,
    /// Editing allowed, with a warning on every unlock.
    Allow,
}

impl SyncFolderPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncFolderPolicy::ReadOnly => "readOnly",
            SyncFolderPolicy::Ask => "ask",
            SyncFolderPolicy::Allow => "allow",
        }
    }

    pub fn parse(text: &str) -> Option<SyncFolderPolicy> {
        match text {
            "readOnly" => Some(SyncFolderPolicy::ReadOnly),
            "ask" => Some(SyncFolderPolicy::Ask),
            "allow" => Some(SyncFolderPolicy::Allow),
            _ => None,
        }
    }
}

/// An item in a sync folder, for the unlock dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncView {
    /// The sync service, such as OneDrive.
    pub service: String,
    pub policy: SyncFolderPolicy,
    /// Whether an unlock without a choice opens read-only: always under `readOnly`, the
    /// item's last choice under `ask`, never under `allow`.
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelArgs {
    /// Controller operation ID from the `operationStarted` event.
    pub operation_id: OperationId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearStaleClaimArgs {
    pub path: PathBuf,
    /// The claim from `inspectClaim`, sent back unchanged. The controller clears the claim
    /// only while it's still exactly this one.
    pub observed: ObservedClaim,
    /// The user confirmed that no device has the item open and that no device still shows
    /// its unlocked drive or folder. Without it nothing is cleared.
    pub confirmed: bool,
    /// The operation ID of `interruptedOperation` from `inspectClaim`, when there was one:
    /// its marker is cleared too, and only while it's still this operation's. Never sent with
    /// `clearConversionClaim`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted_operation: Option<OperationId>,
}

// ---------------------------------------------------------------------------------------
// Secret fields
// ---------------------------------------------------------------------------------------

/// Serde adapter for [`Secret`] fields. Serializes from `&Secret` and deserializes the JSON
/// string straight into a `Secret` (an owned `String` is moved in, a borrowed one is copied
/// once). `Secret` has no `Serialize` or `Deserialize` of its own and its `Debug` is
/// redacted, so a password never shows up in `Debug` output of these types.
pub mod secret_serde {
    use std::fmt;

    use lockwell_core::Secret;
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(secret: &Secret, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(secret.expose_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Secret, D::Error> {
        deserializer.deserialize_string(SecretVisitor)
    }

    pub(super) struct SecretVisitor;

    impl<'de> de::Visitor<'de> for SecretVisitor {
        type Value = Secret;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a password string")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Secret, E> {
            Ok(Secret::from_string(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Secret, E> {
            Ok(Secret::from_string(v))
        }
    }

    /// The same for `Option<Secret>`.
    pub mod option {
        use std::fmt;

        use lockwell_core::Secret;
        use serde::{Deserializer, Serializer, de};

        pub fn serialize<S: Serializer>(secret: &Option<Secret>, serializer: S) -> Result<S::Ok, S::Error> {
            match secret {
                Some(s) => serializer.serialize_some(s.expose_str()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Secret>, D::Error> {
            deserializer.deserialize_option(OptionVisitor)
        }

        struct OptionVisitor;

        impl<'de> de::Visitor<'de> for OptionVisitor {
            type Value = Option<Secret>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a password string or null")
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_string(super::SecretVisitor).map(Some)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Controller to client
// ---------------------------------------------------------------------------------------

/// One frame from the controller.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerFrame {
    pub v: u32,
    pub id: u64,
    pub message: ServerMessage,
}

impl ServerFrame {
    pub fn new(id: u64, message: ServerMessage) -> Self {
        Self { v: PROTOCOL_VERSION, id, message }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServerMessage {
    Event(Event),
    Ok(Box<Reply>),
    Error(Box<ErrorReply>),
}

/// The long operations that report progress and can be cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LongOperation {
    Protect,
    ChangePassword,
    RemoveProtection,
    Recover,
}

impl LongOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            LongOperation::Protect => "protect",
            LongOperation::ChangePassword => "changePassword",
            LongOperation::RemoveProtection => "removeProtection",
            LongOperation::Recover => "recover",
        }
    }
}

/// Sent before the final message of a long operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Event {
    /// First event of every long operation.
    OperationStarted { operation_id: OperationId, kind: LongOperation },
    /// Counts only. Never names from inside a vault.
    Progress { operation_id: OperationId, progress: Progress },
}

impl Event {
    pub fn operation_id(&self) -> OperationId {
        match self {
            Event::OperationStarted { operation_id, .. } | Event::Progress { operation_id, .. } => *operation_id,
        }
    }
}

/// Successful results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Reply {
    Pong {
        app_version: String,
        protocol_version: u32,
    },
    Preflight(PreflightView),
    Protected(ProtectedView),
    Item(ItemView),
    /// The package was already unlocked here. It was opened again from its mount, unless
    /// the request said not to launch anything.
    AlreadyUnlocked {
        session: SessionView,
    },
    /// The item is locked. Ask for the password, then send `openProtectedItem` again.
    NeedsPassword {
        item: ItemView,
    },
    Unlocked {
        session: SessionView,
    },
    Locked {
        session_id: SessionId,
        /// Files whose last changes didn't reach storage (a full disk, a share that went away
        /// while they were saved). The item is locked and its vault is consistent, but those
        /// changes are lost, so tell the user. Left out when 0. Names are never known here.
        #[serde(default, skip_serializing_if = "is_zero")]
        failed_writes: u64,
        /// The item's claim had been cleared or taken over on another device before this lock,
        /// so that device may have it open now. Changes saved here after that may conflict
        /// with its changes, so tell the user. Left out when false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        claim_taken_over: bool,
    },
    LockAll(LockAllView),
    Sessions {
        sessions: Vec<SessionView>,
        /// The list was cut to fit in 1 frame ([`MAX_LIST_BYTES`]), so a session missing from
        /// it may still be unlocked.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
    },
    /// The notices of locks nobody asked for, oldest first.
    LockNotices {
        notices: Vec<LockNotice>,
        /// The list was cut to fit in 1 frame. The rest shows once these are dismissed.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
    },
    LockNoticeDismissed {},
    PasswordChanged(PasswordChangedView),
    ProtectionRemoved(RemovedView),
    KnownItems {
        items: Vec<KnownItem>,
        truncated: bool,
    },
    PendingOperations {
        operations: Vec<PendingView>,
        /// Journal files that couldn't be read, at most [`MAX_UNREADABLE_ENTRIES`]. They're
        /// never deleted and never hide the operations that could be read.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unreadable: Vec<UnreadableRecordView>,
        /// Either list was cut.
        truncated: bool,
    },
    Recovered(RecoveredView),
    Settings(SettingsView),
    CatalogueCleared {},
    /// The operation will stop at its next safe point. Its own final message says how it
    /// ended.
    CancelRequested {
        operation_id: OperationId,
    },
    ShuttingDown {},
    /// Answer to `inspectClaim`.
    ClaimInspected(ClaimRecoveryView),
    /// Answer to `clearStaleClaim`.
    ClaimCleared(ClaimClearedView),
    /// The item's password reminder, if it has one.
    Reminder {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reminder: Option<String>,
    },
    /// The reminder was saved (or removed, when absent).
    ReminderSet {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reminder: Option<String>,
    },
    /// Answer to `inspectConversionClaim`.
    ConversionClaimInspected(ConversionClaimView),
    /// Answer to `clearConversionClaim`.
    ConversionClaimCleared(ConversionClaimClearedView),
}

/// Why a well-formed request was refused before it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Rejection {
    UnsupportedVersion,
    UnknownCommand,
    InvalidArguments,
}

/// Failure result. Always carries the core code, its user action and a non-secret message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorReply {
    pub code: ErrorCode,
    pub user_action: String,
    pub retry: RetryPolicy,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<Rejection>,
    /// Controller operation ID of the long operation that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// Sessions that couldn't be locked (shutdown).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub still_unlocked: Vec<StillUnlocked>,
    /// Long operations still running (shutdown). A boxed slice rather than a `Vec`, so the
    /// reply stays small enough to return by value.
    #[serde(default, skip_serializing_if = "<[OperationId]>::is_empty")]
    pub running_operations: Box<[OperationId]>,
    /// The path inside the item the error is about, when the engine named one: the file or
    /// folder whose name can't be restored, for example. It may hold decrypted names, so
    /// clients show it to the user and never log it.
    /// Boxed, like `running_operations`, so a reply stays small enough to return by value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Box<InnerPath>>,
}

impl ErrorReply {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            code,
            user_action: lockwell_core::error::user_action_for(code, &message).to_owned(),
            retry: code.retry_policy(),
            message,
            rejection: None,
            operation_id: None,
            still_unlocked: Vec::new(),
            running_operations: Box::default(),
            entry: None,
        }
    }

    pub fn from_error(err: &LwError) -> Self {
        Self { entry: err.entry().cloned().map(Box::new), ..Self::new(err.code, err.message.clone()) }
    }

    pub fn rejected(rejection: Rejection, code: ErrorCode, message: impl Into<String>) -> Self {
        Self { rejection: Some(rejection), ..Self::new(code, message) }
    }

    pub fn with_operation(mut self, operation_id: OperationId) -> Self {
        self.operation_id = Some(operation_id);
        self
    }

    /// Back to a core error (code, message and entry), for callers that use `LwResult`.
    pub fn to_lw_error(&self) -> LwError {
        let error = LwError::new(self.code, self.message.clone());
        match &self.entry {
            Some(entry) => error.with_entry(InnerPath::new(entry.as_str())),
            None => error,
        }
    }
}

impl From<LwError> for ErrorReply {
    fn from(err: LwError) -> Self {
        Self::from_error(&err)
    }
}

// ---------------------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreflightView {
    pub source: PathBuf,
    pub parent: PathBuf,
    pub name: String,
    pub kind: ItemKind,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Accepted metadata losses, at most [`MAX_WARNINGS`].
    pub warnings: Vec<String>,
    pub warnings_total: u64,
    pub required_bytes: u64,
    pub available_bytes: u64,
    pub is_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum OriginalView {
    Deleted {},
    /// Encrypted copy created. Original still exists at this path. Not full protection.
    Retained {
        path: PathBuf,
        /// Set when Lockwell was asked to delete the original and kept it, or part of it,
        /// because it changed while Lockwell worked or couldn't be read: what was kept and
        /// why, for the user. What's at `path` may then be the only copy of the newest
        /// changes, so never tell the user to delete it without showing this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        changed: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedView {
    pub operation_id: OperationId,
    pub journal_operation_id: OperationId,
    pub launcher: PathBuf,
    pub package_id: PackageId,
    pub engine_vault_id: EngineVaultId,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub original: OriginalView,
    pub warnings: Vec<String>,
    pub warnings_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ClaimState {
    Free,
    Held,
    /// A claim folder without a record. The owner is unknown. Counts as held.
    Incomplete,
    /// A claim record that can't be read. The owner is unknown. Counts as held.
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimView {
    pub state: ClaimState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<ClaimPurpose>,
    pub description: String,
    /// This computer made the claim (its device label matches), and the item isn't unlocked
    /// here now: it's left over from a crash, a power cut or a forced restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub this_device: bool,
}

/// A claim exactly as it was read from the share, for the guided stale claim recovery. A
/// held claim carries its whole record, token included. The token proves nothing by
/// itself (anyone who can read the share can read it). It only lets the controller tell
/// whether the claim changed after the user saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum ObservedClaim {
    Free {},
    Held {
        record: ClaimInfo,
    },
    /// A claim folder without a record. The owner is unknown.
    Incomplete {},
    /// A claim record that can't be read, with the reason (which ends with a fingerprint of
    /// the content).
    Unreadable {
        reason: String,
    },
}

impl From<ClaimStatus> for ObservedClaim {
    fn from(status: ClaimStatus) -> Self {
        match status {
            ClaimStatus::Free => ObservedClaim::Free {},
            ClaimStatus::Held(record) => ObservedClaim::Held { record },
            ClaimStatus::Incomplete => ObservedClaim::Incomplete {},
            ClaimStatus::Unreadable(reason) => ObservedClaim::Unreadable { reason },
        }
    }
}

impl From<ObservedClaim> for ClaimStatus {
    fn from(observed: ObservedClaim) -> Self {
        match observed {
            ObservedClaim::Free {} => ClaimStatus::Free,
            ObservedClaim::Held { record } => ClaimStatus::Held(record),
            ObservedClaim::Incomplete {} => ClaimStatus::Incomplete,
            ObservedClaim::Unreadable { reason } => ClaimStatus::Unreadable(reason),
        }
    }
}

/// The claim of an item, for the guided stale claim recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimRecoveryView {
    pub launcher: PathBuf,
    pub display_name: String,
    pub package_id: PackageId,
    /// Show it to the user, then send it back unchanged with `clearStaleClaim`.
    pub claim: ObservedClaim,
    /// Short description of the claim for people.
    pub description: String,
    /// When the device holding the claim last wrote its heartbeat (Unix seconds, by that
    /// device's clock). Devices with the item unlocked write it every 30 seconds. Absent
    /// when there's none. A recent one makes `clearStaleClaim` refuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_unix: Option<u64>,
    /// Why the package's operation marker can't be read, when it's damaged. `clearStaleClaim`
    /// then clears it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub damaged_marker: Option<String>,
    /// This computer made the claim (its device label matches).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub this_device: bool,
    /// An operation on the item that didn't finish, and that this computer has no record of:
    /// it ran on another computer, or the item came from a backup. Only that computer can
    /// finish it. Send its ID back with `clearStaleClaim` to clear its marker too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted_operation: Option<MarkerView>,
    /// Files and folders next to the launcher that `interruptedOperation` left. They may hold
    /// unencrypted files, or the only whole copy. Clearing never touches them. At most
    /// [`MAX_LIST_ENTRIES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leftovers: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimClearedView {
    pub launcher: PathBuf,
    pub display_name: String,
    pub package_id: PackageId,
    /// False when the claim was already gone, so there was nothing to clear.
    pub cleared: bool,
}

/// The claim that lets only 1 protect run at a time in a folder, for its guided clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConversionClaimView {
    /// The folder protects run in: the one that holds `.lockwell-data`.
    pub folder: PathBuf,
    /// Show it to the user, then send it back unchanged with `clearConversionClaim`.
    pub claim: ObservedClaim,
    /// Short description of the claim for people.
    pub description: String,
    /// An unfinished protect in this computer's journal that ran in a folder that's gone,
    /// with this claim's token: the folder was renamed or moved here. Clearing the claim
    /// points that protect at this folder, so the user sees it first. Left out otherwise, and
    /// by older controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_protect: Option<MovedProtectView>,
}

/// A protect whose folder was renamed or moved ([`ConversionClaimView::moved_protect`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MovedProtectView {
    pub operation_id: OperationId,
    /// Where the journal says the protect ran.
    pub recorded_folder: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConversionClaimClearedView {
    pub folder: PathBuf,
    /// False when the claim was already gone, so there was nothing to clear.
    pub cleared: bool,
}

/// An incomplete operation found in the package's shared marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkerView {
    pub operation_id: OperationId,
    pub kind: OperationKind,
    pub phase: String,
    /// This computer has no record of the operation, so `listPendingOperations` doesn't list
    /// it and `recover` can't finish it here. `inspectClaim` and `clearStaleClaim` can clear it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemView {
    pub launcher: PathBuf,
    pub display_name: String,
    pub kind: ItemKind,
    pub package_id: PackageId,
    pub claim: ClaimView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<MarkerView>,
    /// The session holding this package on this client, if it's unlocked here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocked_session: Option<SessionId>,
    /// The item has a password reminder. `showReminder` reads it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_reminder: bool,
    /// The item is in a sync folder, and how it unlocks there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionView {
    pub session_id: SessionId,
    pub package_id: PackageId,
    pub kind: ItemKind,
    pub launcher: PathBuf,
    pub display_name: String,
    pub mount_point: PathBuf,
    /// A protected file: the file on the mount, when it was there as a regular file at the
    /// unlock. Absent for a folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_file: Option<PathBuf>,
    /// A message about how the item was opened, for example that a program wasn't started
    /// and its folder was shown instead. Absent when there's nothing to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    pub read_only: bool,
    pub unlocked_at_unix: u64,
    /// A lock attempt is running right now.
    pub locking: bool,
    /// The last lock attempt left the item "Still unlocked / needs attention".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_attention: Option<ErrorCode>,
    /// With `needs_attention`: why, and what to do, for the user. Left out otherwise, and by
    /// controllers older than this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_attention_message: Option<String>,
}

/// A session that stayed unlocked after a lock attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StillUnlocked {
    pub session_id: SessionId,
    pub display_name: String,
    pub code: ErrorCode,
    pub user_action: String,
    pub message: String,
}

impl StillUnlocked {
    pub fn new(session_id: SessionId, display_name: impl Into<String>, err: &LwError) -> Self {
        Self {
            session_id,
            display_name: display_name.into(),
            code: err.code,
            user_action: err.user_action().to_owned(),
            message: err.message.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockAllView {
    pub locked: Vec<SessionId>,
    pub still_unlocked: Vec<StillUnlocked>,
    /// Locked items whose last changes to some files didn't reach storage (see
    /// [`Reply::Locked`]). Left out when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_writes: Vec<FailedWrites>,
    /// Sessions that ended without a clean lock: their drive is gone, but whether every
    /// change reached storage isn't known, or their claim couldn't be released. They aren't
    /// unlocked any more. The message says what to do. Left out when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ended: Vec<EndedSession>,
    /// Locked items whose claim had been cleared or taken over on another device before the
    /// lock (see [`Reply::Locked`]). Left out when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_taken_over: Vec<ClaimTakenOver>,
}

/// A locked item whose claim another device had cleared or taken over before the lock
/// ([`LockAllView::claim_taken_over`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimTakenOver {
    pub session_id: SessionId,
    pub display_name: String,
}

/// A session that ended without a clean lock ([`LockAllView::ended`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndedSession {
    pub session_id: SessionId,
    pub display_name: String,
    pub code: ErrorCode,
    pub user_action: String,
    pub message: String,
}

impl EndedSession {
    pub fn new(session_id: SessionId, display_name: impl Into<String>, err: &LwError) -> Self {
        Self {
            session_id,
            display_name: display_name.into(),
            code: err.code,
            user_action: err.user_action().to_owned(),
            message: err.message.clone(),
        }
    }
}

/// What a lock nobody asked for has to tell the user about 1 item. Names from inside a
/// vault never appear: the message says how many files, never which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockNotice {
    pub package_id: PackageId,
    pub launcher: PathBuf,
    pub display_name: String,
    pub message: String,
    /// When the latest of its locks happened, in seconds since the Unix epoch.
    pub at_unix: u64,
}

/// A locked item whose last changes to `failed_writes` files didn't reach storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FailedWrites {
    pub session_id: SessionId,
    pub display_name: String,
    pub failed_writes: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordChangedView {
    pub operation_id: OperationId,
    pub journal_operation_id: OperationId,
    /// The old password no longer opens the live key file. Old backups and snapshots may
    /// still accept it.
    pub old_password_rejected: bool,
    /// Something to tell the user, such as a reminder that couldn't be saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum PackageView {
    Deleted {},
    /// The encrypted copy still exists next to the restored folder or file.
    Retained {
        launcher: PathBuf,
        package_dir: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemovedView {
    pub operation_id: OperationId,
    pub journal_operation_id: OperationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<PackageId>,
    pub restored: PathBuf,
    pub package: PackageView,
    /// A protected file whose unlocked folder held other files too: the new folder next to
    /// the restored file that holds them (`<file name>.lockwell-extra-files`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_files: Option<PathBuf>,
    /// Files and folders left out because they're damaged (`skipDamaged`). Absent when none were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub damaged: Option<DamagedView>,
}

/// What a remove protection with `skipDamaged` left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DamagedView {
    pub total: u64,
    /// Their paths inside the item, cut to what fits in the reply. Decrypted names: shown to
    /// the user, never logged.
    pub names: Vec<InnerPath>,
}

/// A row of the local catalogue. Not authoritative: the launcher on disk is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KnownItem {
    pub package_id: PackageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_vault_id: Option<EngineVaultId>,
    pub kind: ItemKind,
    pub launcher: PathBuf,
    pub display_name: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingView {
    pub operation_id: OperationId,
    pub kind: OperationKind,
    pub phase: String,
    pub parent: PathBuf,
    pub description: String,
    pub needs_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<ErrorCode>,
}

/// A journal file that couldn't be read, with the reason. It needs a person to look at it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnreadableRecordView {
    pub path: PathBuf,
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveredView {
    pub operation_id: OperationId,
    pub journal_operation_id: OperationId,
    pub state: ItemState,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsView {
    pub lock_on_session_lock: bool,
    /// True when `lock_on_session_lock` can take effect: the controller locks every item once
    /// it notices that the computer woke from sleep. A screen that's only locked isn't noticed
    /// (docs/limitations.md). A client shows the setting off while this is false.
    pub session_events_supported: bool,
    /// Keep the unencrypted original after a lock. Off by default: the original is deleted
    /// once the encrypted copy is verified (ADR-010). The lock dialogs pre-select from it and
    /// the CLI follows it when neither --keep-original nor --delete-original is given.
    pub keep_original: bool,
    /// How items in folders that a sync service copies to other devices are unlocked.
    #[serde(default)]
    pub sync_folders: SyncFolderPolicy,
    /// The macOS desktop app may keep an item's password sealed for Touch ID, if the user
    /// asks for it per item (ADR-005). Off by default, and off when a reply leaves it out.
    #[serde(default)]
    pub touch_id_unlock: bool,
    /// Set when the saved settings aren't known (the local catalogue was damaged and made
    /// again, or can't be opened): what to tell the user. `keep_original` is then on until the
    /// user saves it again. Left out otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_notice: Option<String>,
}

impl Default for SettingsView {
    fn default() -> Self {
        Self {
            lock_on_session_lock: true,
            session_events_supported: false,
            keep_original: false,
            sync_folders: SyncFolderPolicy::ReadOnly,
            touch_id_unlock: false,
            settings_notice: None,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------

/// Why a request frame couldn't be turned into a [`Request`].
#[derive(Debug)]
pub enum DecodeError {
    /// Not a JSON object with whole-number `v` and `id` and a command. The connection is
    /// closed.
    Malformed(&'static str),
    /// A well-formed frame that is refused. Answered with `error`, the connection stays.
    Rejected { id: u64, error: Box<ErrorReply> },
}

/// Lenient first look at a frame. Ignores everything but the version, the ID and the
/// command name, without copying any other string.
#[derive(Deserialize)]
struct RequestProbe {
    #[serde(default)]
    v: Option<u64>,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    command: Option<CommandName>,
}

/// The name of a command: the single key of the command object.
struct CommandName(String);

impl<'de> Deserialize<'de> for CommandName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameVisitor;

        impl<'de> Visitor<'de> for NameVisitor {
            type Value = CommandName;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a command object with exactly 1 key")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CommandName, A::Error> {
                let Some(name) = map.next_key::<String>()? else {
                    return Err(de::Error::custom("empty command object"));
                };
                map.next_value::<IgnoredAny>()?;
                if map.next_key::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("command object with more than 1 key"));
                }
                Ok(CommandName(name))
            }
        }

        deserializer.deserialize_map(NameVisitor)
    }
}

/// Decode one request frame. Checks the version and the command name before the full
/// parse, so a newer client gets a typed answer instead of a closed connection. Error
/// messages never repeat values from the frame.
pub fn decode_request(bytes: &[u8]) -> Result<Request, DecodeError> {
    let probe: RequestProbe =
        serde_json::from_slice(bytes).map_err(|_| DecodeError::Malformed("the frame isn't a JSON request object"))?;
    let (Some(v), Some(id)) = (probe.v, probe.id) else {
        return Err(DecodeError::Malformed("the request has no version or ID"));
    };
    if v != u64::from(PROTOCOL_VERSION) {
        return Err(DecodeError::Rejected {
            id,
            error: Box::new(ErrorReply::rejected(
                Rejection::UnsupportedVersion,
                ErrorCode::UnsupportedFormat,
                format!(
                    "{} (protocol version {PROTOCOL_VERSION}, not {v}), so nothing was done",
                    lockwell_core::error::OTHER_VERSION_RUNNING
                ),
            )),
        });
    }
    let Some(CommandName(name)) = probe.command else {
        return Err(DecodeError::Malformed("the request has no command"));
    };
    if !Command::is_known(&name) {
        let shown = if name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            format!("'{name}'")
        } else {
            "with an invalid name".to_owned()
        };
        return Err(DecodeError::Rejected {
            id,
            error: Box::new(ErrorReply::rejected(
                Rejection::UnknownCommand,
                ErrorCode::UnsupportedFormat,
                format!("the command {shown} isn't supported by this controller"),
            )),
        });
    }
    serde_json::from_slice::<Request>(bytes).map_err(|e| DecodeError::Rejected {
        id,
        // serde messages can quote values, passwords included, so only the position is used.
        error: Box::new(ErrorReply::rejected(
            Rejection::InvalidArguments,
            ErrorCode::Internal,
            format!("the arguments of '{name}' aren't valid (line {}, column {})", e.line(), e.column()),
        )),
    })
}

/// Decode a bare command object, such as `{"lock":{"sessionId":"..."}}`. The desktop app
/// sends its requests to its own process this way, as raw bytes, so the passwords go from
/// those bytes straight into [`Secret`]s like they do from a controller frame. The error
/// never repeats values from the bytes, only where parsing stopped.
pub fn decode_command(bytes: &[u8]) -> Result<Command, ErrorReply> {
    serde_json::from_slice::<Command>(bytes).map_err(|e| {
        ErrorReply::rejected(
            Rejection::InvalidArguments,
            ErrorCode::InvalidSelection,
            format!("the request isn't a valid Lockwell command (line {}, column {})", e.line(), e.column()),
        )
    })
}

/// Only the request ID of a frame, for a request that's refused without being read. The
/// rest of the frame (passwords included) is skipped, never copied.
pub fn request_id(bytes: &[u8]) -> Option<u64> {
    #[derive(Deserialize)]
    struct IdProbe {
        #[serde(default)]
        id: Option<u64>,
    }
    serde_json::from_slice::<IdProbe>(bytes).ok()?.id
}

/// Cut a list to `max` entries. Returns the list and whether anything was dropped.
pub fn truncate_list<T>(mut items: Vec<T>, max: usize) -> (Vec<T>, bool) {
    let truncated = items.len() > max;
    items.truncate(max);
    (items, truncated)
}

/// Cut a list to at most `max` entries whose JSON takes at most `budget` bytes, separators
/// included. Returns the list, whether anything was dropped, and the bytes the kept entries
/// take, so several lists can share 1 budget.
pub fn truncate_to_fit<T: Serialize>(mut items: Vec<T>, max: usize, budget: usize) -> (Vec<T>, bool, usize) {
    let mut used = 0;
    let mut keep = 0;
    for item in items.iter().take(max) {
        let size = json_size(item).saturating_add(1);
        if used + size > budget {
            break;
        }
        used += size;
        keep += 1;
    }
    let truncated = items.len() > keep;
    items.truncate(keep);
    (items, truncated, used)
}

/// The length of `value` as JSON, counted without building it. A value that can't be
/// encoded counts as too large for any budget.
pub(crate) fn json_size<T: Serialize>(value: &T) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(data.len());
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery staple";

    fn secret(s: &str) -> Secret {
        Secret::from_string(s.to_owned())
    }

    fn path() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\data\Personal.lwfolder")
        } else {
            PathBuf::from("/data/Personal.lwfolder")
        }
    }

    fn file_path() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\data\Tax return 2025.pdf")
        } else {
            PathBuf::from("/data/Tax return 2025.pdf")
        }
    }

    fn every_command() -> Vec<Command> {
        let op = OperationId::new_random();
        vec![
            Command::Ping {},
            Command::PreflightProtect(PathArgs { path: path() }),
            Command::ProtectFolder(ProtectArgs {
                path: path(),
                password: secret(PW),
                confirmation: secret(PW),
                keep_original: false,
                display_stem: Some("Neutral".into()),
                acknowledged_quiescence: true,
                reminder: None,
            }),
            Command::PreflightProtectFile(PathArgs { path: file_path() }),
            Command::ProtectFile(ProtectArgs {
                path: file_path(),
                password: secret(PW),
                confirmation: secret(PW),
                keep_original: true,
                display_stem: None,
                acknowledged_quiescence: true,
                reminder: None,
            }),
            Command::InspectItem(PathArgs { path: path() }),
            Command::OpenProtectedItem(OpenArgs {
                path: path(),
                password: Some(secret(PW)),
                read_only: true,
                launch: false,
                sync_edit: None,
            }),
            Command::Lock(LockArgs { session_id: SessionId::new_random() }),
            Command::LockAll {},
            Command::ListSessions {},
            Command::ListLockNotices {},
            Command::DismissLockNotice(DismissLockNoticeArgs {
                package_id: PackageId::new_random(),
                at_unix: 1_700_000_000,
            }),
            Command::ChangePassword(ChangePasswordArgs {
                path: path(),
                old: secret(PW),
                new: secret("another long passphrase"),
                confirmation: secret("another long passphrase"),
                reminder: None,
            }),
            Command::RemoveProtection(RemoveProtectionArgs {
                path: path(),
                password: secret(PW),
                destination_name: Some("Restored".into()),
                delete_package: true,
                acknowledged_plaintext: true,
                skip_damaged: false,
            }),
            Command::ListKnownItems {},
            Command::ListPendingOperations {},
            Command::Recover(RecoverArgs {
                operation_id: op,
                password: Some(secret(PW)),
                replacement_password: None,
                decision: RecoveryChoice::RollForward,
            }),
            Command::GetSettings {},
            Command::UpdateSettings(SettingsUpdate {
                lock_on_session_lock: Some(false),
                keep_original: Some(true),
                sync_folders: None,
                touch_id_unlock: Some(true),
            }),
            Command::ClearCatalogue {},
            Command::Cancel(CancelArgs { operation_id: op }),
            Command::Shutdown {},
            Command::InspectClaim(PathArgs { path: path() }),
            Command::ClearStaleClaim(ClearStaleClaimArgs {
                path: path(),
                observed: ObservedClaim::Held { record: held_record() },
                confirmed: true,
                interrupted_operation: None,
            }),
            Command::ShowReminder(PathArgs { path: path() }),
            Command::SetReminder(SetReminderArgs {
                path: path(),
                password: Secret::from_string(PW.into()),
                reminder: Some("synthetic reminder".into()),
            }),
            Command::InspectConversionClaim(PathArgs { path: folder() }),
            Command::ClearConversionClaim(ClearStaleClaimArgs {
                path: folder(),
                observed: ObservedClaim::Unreadable { reason: "claim record isn't valid".into() },
                confirmed: true,
                interrupted_operation: None,
            }),
        ]
    }

    fn folder() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\data")
        } else {
            PathBuf::from("/data")
        }
    }

    fn held_record() -> ClaimInfo {
        ClaimInfo::from_json(
            format!(
                r#"{{"schemaVersion":1,"token":"{}","purpose":"session","appVersion":"0.1.0","createdAtUnix":1764882191,
                "deviceLabel":"Desk PC","sessionId":"{}"}}"#,
                "ab".repeat(32),
                SessionId::new_random()
            )
            .as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn an_observed_claim_comes_back_exactly_as_it_was_read() {
        let statuses = [
            ClaimStatus::Free,
            ClaimStatus::Held(held_record()),
            ClaimStatus::Incomplete,
            ClaimStatus::Unreadable("claim record isn't valid, content fingerprint 0123abcd".into()),
        ];
        for status in statuses {
            let observed = ObservedClaim::from(status.clone());
            let wire = serde_json::to_string(&observed).unwrap();
            let back: ObservedClaim = serde_json::from_str(&wire).unwrap();
            assert_eq!(ClaimStatus::from(back), status, "{wire}");
        }
        // The record keeps its camelCase fields, the token included, so the controller can
        // tell whether the claim changed after the user saw it.
        let json = serde_json::to_value(ObservedClaim::Held { record: held_record() }).unwrap();
        assert_eq!(json["held"]["record"]["token"], "ab".repeat(32));
        assert_eq!(json["held"]["record"]["createdAtUnix"], 1764882191);
        assert_eq!(json["held"]["record"]["deviceLabel"], "Desk PC");
        // Unknown fields are refused, like everywhere else in the protocol.
        let mut extra = json.clone();
        extra["held"]["record"]["expiresAtUnix"] = 1.into();
        assert!(serde_json::from_value::<ObservedClaim>(extra).is_err());
        let reply = Reply::ClaimInspected(ClaimRecoveryView {
            launcher: path(),
            display_name: "Personal".into(),
            package_id: PackageId::new_random(),
            claim: ObservedClaim::Incomplete {},
            description: "a claim exists but its record is missing".into(),
            last_seen_unix: Some(1_700_000_000),
            damaged_marker: None,
            this_device: true,
            interrupted_operation: Some(MarkerView {
                operation_id: OperationId::new_random(),
                kind: OperationKind::ChangePassword,
                phase: "staged".into(),
                elsewhere: true,
            }),
            leftovers: vec![path()],
        });
        let back: Reply = serde_json::from_value(serde_json::to_value(&reply).unwrap()).unwrap();
        assert_eq!(back, reply);
        for reply in [
            Reply::ConversionClaimInspected(ConversionClaimView {
                folder: folder(),
                claim: ObservedClaim::Held { record: held_record() },
                description: "claimed for a conversion".into(),
                moved_protect: Some(MovedProtectView {
                    operation_id: OperationId::new_random(),
                    recorded_folder: folder(),
                }),
            }),
            Reply::ConversionClaimCleared(ConversionClaimClearedView { folder: folder(), cleared: true }),
            Reply::LockNotices {
                notices: vec![LockNotice {
                    package_id: PackageId::new_random(),
                    launcher: path(),
                    display_name: "Personal".into(),
                    message: "Personal was locked, but the last changes to 2 files couldn't be saved.".into(),
                    at_unix: 1_700_000_000,
                }],
                truncated: false,
            },
            Reply::LockNoticeDismissed {},
            Reply::LockAll(LockAllView {
                ended: vec![EndedSession::new(
                    SessionId::new_random(),
                    "Personal",
                    &LwError::new(ErrorCode::RecoveryRequired, "check the files, then run lockwell recover-claim"),
                )],
                ..LockAllView::default()
            }),
        ] {
            let back: Reply = serde_json::from_value(serde_json::to_value(&reply).unwrap()).unwrap();
            assert_eq!(back, reply);
        }
    }

    #[test]
    fn names_cover_every_command_exactly() {
        let commands = every_command();
        let wire = Command::NAMES;
        assert_eq!(commands.len(), wire.len());
        for (cmd, expected) in commands.iter().zip(&wire) {
            assert_eq!(cmd.name(), *expected);
            let json = serde_json::to_value(cmd).unwrap();
            let obj = json.as_object().unwrap();
            assert_eq!(obj.len(), 1);
            assert_eq!(obj.keys().next().unwrap(), expected, "wire key of {expected}");
        }
        assert!(!Command::is_known(""));
        assert!(!Command::is_known("rm"));
    }

    #[test]
    fn every_command_round_trips_through_a_frame() {
        for (i, cmd) in every_command().into_iter().enumerate() {
            let name = cmd.name();
            let before = format!("{:?}", cmd);
            let bytes = serde_json::to_vec(&Request::new(i as u64, cmd)).unwrap();
            let back = decode_request(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(back.v, PROTOCOL_VERSION);
            assert_eq!(back.id, i as u64);
            assert_eq!(back.command.name(), name);
            assert_eq!(format!("{:?}", back.command), before, "{name}");
        }
    }

    #[test]
    fn passwords_survive_the_round_trip_exactly() {
        let tricky = "pass \"quoted\" back\\slash \u{e9}\u{301} \u{1F512} end";
        let cmd = Command::ChangePassword(ChangePasswordArgs {
            path: path(),
            old: secret(PW),
            new: secret(tricky),
            confirmation: secret(tricky),
            reminder: None,
        });
        let bytes = serde_json::to_vec(&Request::new(1, cmd)).unwrap();
        let Command::ChangePassword(args) = decode_request(&bytes).unwrap().command else { panic!() };
        assert_eq!(args.old.expose_str(), PW);
        assert_eq!(args.new.expose_str(), tricky);
        assert!(args.new.ct_eq(&args.confirmation));
    }

    #[test]
    fn debug_output_never_shows_passwords() {
        for cmd in every_command() {
            let text = format!("{cmd:?} {:#?}", Request::new(3, Command::Ping {}));
            assert!(!text.contains(PW), "{text}");
            assert!(!text.contains("another long passphrase"), "{text}");
        }
        let cmd = Command::OpenProtectedItem(OpenArgs {
            path: path(),
            password: Some(secret(PW)),
            read_only: false,
            launch: true,
            sync_edit: None,
        });
        let text = format!("{:?}", Request::new(9, cmd));
        assert!(text.contains("REDACTED"), "{text}");
        assert!(!text.contains(PW));
    }

    #[test]
    fn optional_password_may_be_absent_or_null() {
        let p = serde_json::to_string(&path()).unwrap();
        for body in [format!(r#"{{"path":{p}}}"#), format!(r#"{{"path":{p},"password":null,"readOnly":true}}"#)] {
            let frame = format!(r#"{{"v":2,"id":2,"command":{{"openProtectedItem":{body}}}}}"#);
            let Command::OpenProtectedItem(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
            assert!(args.password.is_none());
        }
        let frame = format!(r#"{{"v":2,"id":2,"command":{{"openProtectedItem":{{"path":{p},"password":"pw"}}}}}}"#);
        let Command::OpenProtectedItem(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
        assert_eq!(args.password.unwrap().expose_str(), "pw");
        assert!(!args.read_only);
    }

    #[test]
    fn wrong_version_is_a_typed_rejection() {
        let err = decode_request(br#"{"v":1,"id":5,"command":{"ping":{}}}"#).unwrap_err();
        let DecodeError::Rejected { id, error } = err else { panic!("{err:?}") };
        assert_eq!(id, 5);
        assert_eq!(error.rejection, Some(Rejection::UnsupportedVersion));
        assert_eq!(error.code, ErrorCode::UnsupportedFormat);
        assert!(error.message.contains("another version of Lockwell"), "{}", error.message);
        assert!(error.user_action.contains("stop the Lockwell that's running"), "{}", error.user_action);
        // A newer client's unknown command is still answered with the version problem.
        let err = decode_request(br#"{"v":0,"id":6,"command":{"teleport":{}}}"#).unwrap_err();
        assert!(
            matches!(err, DecodeError::Rejected { ref error, .. } if error.rejection == Some(Rejection::UnsupportedVersion))
        );
    }

    #[test]
    fn unknown_command_is_a_typed_rejection() {
        let err = decode_request(br#"{"v":2,"id":7,"command":{"formatDisk":{"drive":"C"}}}"#).unwrap_err();
        let DecodeError::Rejected { id, error } = err else { panic!("{err:?}") };
        assert_eq!(id, 7);
        assert_eq!(error.rejection, Some(Rejection::UnknownCommand));
        assert!(error.message.contains("formatDisk"));
        let err = decode_request(br#"{"v":2,"id":8,"command":{"bad name; rm -rf":{}}}"#).unwrap_err();
        let DecodeError::Rejected { error, .. } = err else { panic!() };
        assert!(!error.message.contains("rm -rf"), "{}", error.message);
    }

    #[test]
    fn invalid_arguments_never_echo_values() {
        // The password ended up in a boolean field by mistake.
        let frame = r#"{"v":2,"id":9,"command":{"openProtectedItem":{"path":"x","readOnly":"hunter2-secret"}}}"#;
        let DecodeError::Rejected { error, .. } = decode_request(frame.as_bytes()).unwrap_err() else { panic!() };
        assert_eq!(error.rejection, Some(Rejection::InvalidArguments));
        assert!(!error.message.contains("hunter2"), "{}", error.message);
        // Unknown fields are refused.
        let frame = r#"{"v":2,"id":9,"command":{"ping":{"extra":1}}}"#;
        assert!(matches!(decode_request(frame.as_bytes()), Err(DecodeError::Rejected { .. })));
        let frame = r#"{"v":2,"id":9,"command":{"ping":{}},"extra":true}"#;
        assert!(matches!(decode_request(frame.as_bytes()), Err(DecodeError::Rejected { .. })));
        // Bad identifiers are refused.
        let frame = r#"{"v":2,"id":9,"command":{"lock":{"sessionId":"../../etc"}}}"#;
        assert!(matches!(decode_request(frame.as_bytes()), Err(DecodeError::Rejected { .. })));
    }

    #[test]
    fn malformed_frames_are_not_answered() {
        for frame in [
            &b"not json"[..],
            b"[1,2,3]",
            b"{}",
            br#"{"v":2}"#,
            br#"{"v":2,"id":-1,"command":{"ping":{}}}"#,
            br#"{"v":"1","id":1,"command":{"ping":{}}}"#,
            br#"{"v":2,"id":1}"#,
            br#"{"v":2,"id":1,"command":{}}"#,
            br#"{"v":2,"id":1,"command":{"ping":{},"lockAll":{}}}"#,
            br#"{"v":2,"id":1,"command":{"ping":{}}"#,
            b"\xff\xfe",
        ] {
            assert!(
                matches!(decode_request(frame), Err(DecodeError::Malformed(_))),
                "{:?}",
                String::from_utf8_lossy(frame)
            );
        }
    }

    #[test]
    fn server_frames_round_trip() {
        let op = OperationId::new_random();
        let frames = vec![
            ServerMessage::Event(Event::OperationStarted { operation_id: op, kind: LongOperation::Protect }),
            ServerMessage::Event(Event::Progress {
                operation_id: op,
                progress: Progress {
                    phase: lockwell_core::ProgressPhase::Encrypting,
                    files_done: 1,
                    files_total: 2,
                    bytes_done: 3,
                    bytes_total: 4,
                },
            }),
            ServerMessage::Ok(Box::new(Reply::Pong { app_version: "0.1.0".into(), protocol_version: 1 })),
            ServerMessage::Ok(Box::new(Reply::Settings(SettingsView::default()))),
            ServerMessage::Ok(Box::new(Reply::Protected(ProtectedView {
                operation_id: op,
                journal_operation_id: OperationId::new_random(),
                launcher: path(),
                package_id: PackageId::new_random(),
                engine_vault_id: EngineVaultId::new_random(),
                files: 1,
                dirs: 2,
                bytes: 3,
                original: OriginalView::Retained { path: path(), changed: Some("kept".into()) },
                warnings: vec!["w".into()],
                warnings_total: 1,
            }))),
            ServerMessage::Error(Box::new(
                ErrorReply::from_error(&LwError::new(ErrorCode::OpenHandles, "busy")).with_operation(op),
            )),
        ];
        for message in frames {
            let before = format!("{message:?}");
            let bytes = serde_json::to_vec(&ServerFrame::new(4, message)).unwrap();
            let back: ServerFrame = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(back.id, 4);
            assert_eq!(format!("{:?}", back.message), before);
        }
    }

    #[test]
    fn error_replies_carry_code_action_and_message() {
        let reply = ErrorReply::from_error(&LwError::new(ErrorCode::ItemBusy, "claim held"));
        let json = serde_json::to_value(&reply).unwrap();
        assert_eq!(json["code"], "ITEM_BUSY");
        assert_eq!(json["userAction"], ErrorCode::ItemBusy.user_action());
        assert_eq!(json["message"], "claim held");
        assert_eq!(json["retry"], "safe");
        assert!(json.get("stillUnlocked").is_none());
        assert_eq!(reply.to_lw_error(), LwError::new(ErrorCode::ItemBusy, "claim held"));
        assert!(!serde_json::to_string(&reply).unwrap().contains("entry"), "left out when there's none");
    }

    /// The entry an engine error names reaches the client in `entry`, and back into its
    /// core error, but never into the message or the reply's `Debug` form.
    #[test]
    fn an_error_about_an_entry_carries_it_to_the_client() {
        let error = LwError::new(ErrorCode::PathUnsafe, "engine: a name isn't portable")
            .with_entry(InnerPath::new("Minutes/Meeting 12:08.txt"));
        let reply = ErrorReply::from(error.clone());
        let json = serde_json::to_value(&reply).unwrap();
        assert_eq!(json["entry"], "Minutes/Meeting 12:08.txt");
        assert!(!json["message"].as_str().unwrap().contains("Meeting"));
        assert!(!format!("{reply:?}").contains("Meeting"));
        let back: ErrorReply = serde_json::from_value(json).unwrap();
        assert_eq!(back.to_lw_error(), error);
    }

    #[test]
    fn truncate_list_flags_cuts() {
        assert_eq!(truncate_list(vec![1, 2, 3], 5), (vec![1, 2, 3], false));
        assert_eq!(truncate_list(vec![1, 2, 3], 2), (vec![1, 2], true));
    }

    #[test]
    fn lists_are_cut_by_size_as_well_as_count() {
        // "aaa" is 5 bytes of JSON, 6 with its separator.
        let words = || vec!["aaa".to_owned(), "bbb".to_owned(), "ccc".to_owned()];
        assert_eq!(truncate_to_fit(words(), 10, 100), (words(), false, 18));
        assert_eq!(truncate_to_fit(words(), 2, 100), (words()[..2].to_vec(), true, 12));
        assert_eq!(truncate_to_fit(words(), 10, 17), (words()[..2].to_vec(), true, 12));
        assert_eq!(truncate_to_fit(words(), 10, 5), (Vec::new(), true, 0));
        assert_eq!(truncate_to_fit(Vec::<String>::new(), 10, 0), (Vec::new(), false, 0));
        assert_eq!(json_size(&"aaa"), 5);
    }

    #[test]
    fn request_id_reads_only_the_id() {
        let frame = serde_json::to_vec(&Request::new(42, every_command().remove(2))).unwrap();
        assert_eq!(request_id(&frame), Some(42));
        assert_eq!(request_id(br#"{"v":9,"id":7,"command":{"future":{"x":1}}}"#), Some(7));
        assert_eq!(request_id(br#"{"v":2,"command":{"ping":{}}}"#), None);
        assert_eq!(request_id(b"not json"), None);
    }

    #[test]
    fn pending_replies_list_unreadable_records_only_when_there_are_some() {
        let empty = Reply::PendingOperations { operations: Vec::new(), unreadable: Vec::new(), truncated: false };
        let json = serde_json::to_value(&empty).unwrap();
        assert!(json["pendingOperations"].get("unreadable").is_none(), "{json}");
        // A reply without the field (an older controller) still reads.
        let old: Reply = serde_json::from_str(r#"{"pendingOperations":{"operations":[],"truncated":false}}"#).unwrap();
        assert_eq!(old, empty);
        let record = UnreadableRecordView {
            path: path(),
            code: ErrorCode::RecoveryRequired,
            message: "journal record unreadable".into(),
        };
        let listed = Reply::PendingOperations { operations: Vec::new(), unreadable: vec![record], truncated: false };
        let back: Reply = serde_json::from_value(serde_json::to_value(&listed).unwrap()).unwrap();
        assert_eq!(back, listed);
    }

    #[test]
    fn launch_defaults_to_true_and_can_be_turned_off() {
        let p = serde_json::to_string(&path()).unwrap();
        let frame = format!(r#"{{"v":2,"id":2,"command":{{"openProtectedItem":{{"path":{p}}}}}}}"#);
        let Command::OpenProtectedItem(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
        assert!(args.launch, "an older client still gets the file manager");
        let frame = format!(r#"{{"v":2,"id":2,"command":{{"openProtectedItem":{{"path":{p},"launch":false}}}}}}"#);
        let Command::OpenProtectedItem(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
        assert!(!args.launch);
        // Strict like every other field: a string isn't a flag.
        let frame = format!(r#"{{"v":2,"id":2,"command":{{"openProtectedItem":{{"path":{p},"launch":"no"}}}}}}"#);
        let DecodeError::Rejected { error, .. } = decode_request(frame.as_bytes()).unwrap_err() else { panic!() };
        assert_eq!(error.rejection, Some(Rejection::InvalidArguments));
    }

    #[test]
    fn keep_original_is_off_by_default_and_parsed_strictly() {
        // The default: the original is deleted after verification (ADR-010).
        assert!(!SettingsView::default().keep_original);
        let view: SettingsView = serde_json::from_value(serde_json::json!({
            "lockOnSessionLock": true,
            "sessionEventsSupported": false, "keepOriginal": true,
        }))
        .unwrap();
        assert!(view.keep_original);
        assert_eq!(serde_json::to_value(&view).unwrap()["keepOriginal"], true);
        // A round trip, and an update that leaves it out doesn't change it.
        let frame = br#"{"v":2,"id":4,"command":{"updateSettings":{"keepOriginal":true}}}"#;
        let Command::UpdateSettings(update) = decode_request(frame).unwrap().command else { panic!() };
        assert_eq!(update, SettingsUpdate { keep_original: Some(true), ..Default::default() });
        assert_eq!(serde_json::to_string(&update).unwrap(), r#"{"keepOriginal":true}"#);
        let frame = br#"{"v":2,"id":4,"command":{"updateSettings":{"lockOnSessionLock":false}}}"#;
        let Command::UpdateSettings(update) = decode_request(frame).unwrap().command else { panic!() };
        assert_eq!(update.keep_original, None);
        // A bad value or a misspelt name is refused, never read as "off".
        for bad in [
            &br#"{"v":2,"id":4,"command":{"updateSettings":{"keepOriginal":"yes"}}}"#[..],
            br#"{"v":2,"id":4,"command":{"updateSettings":{"keepOriginal":1}}}"#,
            br#"{"v":2,"id":4,"command":{"updateSettings":{"keepOriginals":true}}}"#,
            // There's no idle timer, so a client that still sets one is told, not ignored.
            br#"{"v":2,"id":4,"command":{"updateSettings":{"idleTimeoutSecs":600}}}"#,
        ] {
            let DecodeError::Rejected { error, .. } = decode_request(bad).unwrap_err() else { panic!() };
            assert_eq!(error.rejection, Some(Rejection::InvalidArguments));
        }
        let missing = serde_json::json!({
            "lockOnSessionLock": true,
            "sessionEventsSupported": false,
        });
        assert!(serde_json::from_value::<SettingsView>(missing).is_err(), "a reply always says which policy applies");
    }

    /// Failed writes are left out of a lock reply when there are none, so a reply only carries
    /// them when the user must be told.
    #[test]
    fn lock_replies_carry_failed_writes_only_when_there_are_some() {
        let session_id = SessionId::new_random();
        let locked = |failed_writes, claim_taken_over| Reply::Locked { session_id, failed_writes, claim_taken_over };
        let clean = serde_json::to_value(locked(0, false)).unwrap();
        assert_eq!(clean, serde_json::json!({ "locked": { "sessionId": session_id } }));
        let lost = serde_json::to_value(locked(2, false)).unwrap();
        assert_eq!(lost, serde_json::json!({ "locked": { "sessionId": session_id, "failedWrites": 2 } }));
        assert_eq!(serde_json::from_value::<Reply>(lost).unwrap(), locked(2, false));
        assert_eq!(serde_json::from_value::<Reply>(clean).unwrap(), locked(0, false));
        // Audit 2026-12-09 finding 4: a takeover is said only when it happened.
        let taken = serde_json::to_value(locked(0, true)).unwrap();
        assert_eq!(taken, serde_json::json!({ "locked": { "sessionId": session_id, "claimTakenOver": true } }));
        assert_eq!(serde_json::from_value::<Reply>(taken).unwrap(), locked(0, true));

        let mut all = LockAllView { locked: vec![session_id], ..LockAllView::default() };
        assert_eq!(
            serde_json::to_value(Reply::LockAll(all.clone())).unwrap(),
            serde_json::json!({ "lockAll": { "locked": [session_id], "stillUnlocked": [] } })
        );
        all.failed_writes.push(FailedWrites { session_id, display_name: "Personal".into(), failed_writes: 1 });
        let value = serde_json::to_value(Reply::LockAll(all.clone())).unwrap();
        assert_eq!(
            value["lockAll"]["failedWrites"],
            serde_json::json!([{ "sessionId": session_id, "displayName": "Personal", "failedWrites": 1 }])
        );
        assert_eq!(serde_json::from_value::<Reply>(value).unwrap(), Reply::LockAll(all.clone()));
        all.claim_taken_over.push(ClaimTakenOver { session_id, display_name: "Personal".into() });
        let value = serde_json::to_value(Reply::LockAll(all.clone())).unwrap();
        assert_eq!(
            value["lockAll"]["claimTakenOver"],
            serde_json::json!([{ "sessionId": session_id, "displayName": "Personal" }])
        );
        assert_eq!(serde_json::from_value::<Reply>(value).unwrap(), Reply::LockAll(all));
    }

    #[test]
    fn touch_id_unlock_is_off_unless_a_reply_says_otherwise() {
        assert!(!SettingsView::default().touch_id_unlock);
        let without: SettingsView = serde_json::from_value(serde_json::json!({
            "lockOnSessionLock": true,
            "sessionEventsSupported": false, "keepOriginal": false,
        }))
        .unwrap();
        assert!(!without.touch_id_unlock);
        let update: SettingsUpdate = serde_json::from_value(serde_json::json!({ "touchIdUnlock": true })).unwrap();
        assert_eq!(update.touch_id_unlock, Some(true));
        assert_eq!(serde_json::to_value(SettingsUpdate::default()).unwrap(), serde_json::json!({}));
    }

    #[test]
    fn file_commands_have_their_own_names_and_strict_arguments() {
        let p = serde_json::to_string(&file_path()).unwrap();
        let frame = format!(r#"{{"v":2,"id":3,"command":{{"preflightProtectFile":{{"path":{p}}}}}}}"#);
        let Command::PreflightProtectFile(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
        assert_eq!(args.path, file_path());
        let frame = format!(
            r#"{{"v":2,"id":3,"command":{{"protectFile":{{"path":{p},"password":"{PW}","confirmation":"{PW}","keepOriginal":false,"acknowledgedQuiescence":true}}}}}}"#
        );
        let Command::ProtectFile(args) = decode_request(frame.as_bytes()).unwrap().command else { panic!() };
        assert!(args.password.ct_eq(&args.confirmation));
        assert!(!args.keep_original && args.acknowledged_quiescence);
        // An unknown field is refused, and the password isn't echoed.
        let frame = format!(
            r#"{{"v":2,"id":3,"command":{{"protectFile":{{"path":{p},"password":"{PW}","confirmation":"{PW}","keepOriginal":false,"acknowledgedQuiescence":true,"kind":"file"}}}}}}"#
        );
        let DecodeError::Rejected { error, .. } = decode_request(frame.as_bytes()).unwrap_err() else { panic!() };
        assert_eq!(error.rejection, Some(Rejection::InvalidArguments));
        assert!(!error.message.contains(PW), "{}", error.message);
    }

    #[test]
    fn file_sessions_and_restores_carry_their_extra_paths_only_when_set() {
        let session = SessionView {
            session_id: SessionId::new_random(),
            package_id: PackageId::new_random(),
            kind: ItemKind::File,
            launcher: file_path(),
            display_name: "Tax return 2025.pdf".into(),
            mount_point: path(),
            primary_file: Some(file_path()),
            notice: Some("The protected file opened in its folder.".into()),
            read_only: false,
            unlocked_at_unix: 1,
            locking: false,
            needs_attention: None,
            needs_attention_message: None,
        };
        let reply = Reply::Unlocked { session: session.clone() };
        let json = serde_json::to_value(&reply).unwrap();
        assert_eq!(json["unlocked"]["session"]["kind"], "file");
        assert!(json["unlocked"]["session"]["primaryFile"].is_string(), "{json}");
        assert_eq!(serde_json::from_value::<Reply>(json).unwrap(), reply);
        let folder = SessionView { kind: ItemKind::Directory, primary_file: None, notice: None, ..session };
        let json = serde_json::to_value(&folder).unwrap();
        assert!(json.get("primaryFile").is_none() && json.get("notice").is_none(), "{json}");
        assert!(json.get("needsAttentionMessage").is_none(), "{json}");
        // Audit 2026-12-09: a session that needs attention says why.
        let attention = SessionView {
            needs_attention: Some(ErrorCode::RecoveryRequired),
            needs_attention_message: Some("Another device took it over.".into()),
            ..folder
        };
        let json = serde_json::to_value(&attention).unwrap();
        assert_eq!(json["needsAttentionMessage"], "Another device took it over.");
        assert_eq!(serde_json::from_value::<SessionView>(json).unwrap(), attention);
        let removed = RemovedView {
            operation_id: OperationId::new_random(),
            journal_operation_id: OperationId::new_random(),
            package_id: None,
            restored: file_path(),
            package: PackageView::Deleted {},
            extra_files: Some(path()),
            damaged: Some(DamagedView { total: 3, names: vec![InnerPath::new("a/b.txt")] }),
        };
        let json = serde_json::to_value(&removed).unwrap();
        assert!(json["extraFiles"].is_string(), "{json}");
        assert_eq!(json["damaged"], serde_json::json!({"total": 3, "names": ["a/b.txt"]}));
        assert_eq!(serde_json::from_value::<RemovedView>(json).unwrap(), removed);
        let none = RemovedView { extra_files: None, ..removed };
        assert!(serde_json::to_value(&none).unwrap().get("extraFiles").is_none());
    }

    #[test]
    fn decode_command_reads_a_bare_command_and_never_echoes_values() {
        let bytes = format!(r#"{{"openProtectedItem":{{"path":"C:\\data\\Personal.lwfolder","password":"{PW}"}}}}"#);
        let Command::OpenProtectedItem(args) = decode_command(bytes.as_bytes()).unwrap() else {
            panic!("expected openProtectedItem");
        };
        assert_eq!(args.password.unwrap().expose_str(), PW);
        for bad in [
            format!(r#"{{"openProtectedItem":{{"path":"x","password":"{PW}","extra":"{PW}"}}}}"#),
            format!(r#"{{"openProtectedItem":{{"path":"x","password":{PW}}}}}"#),
            format!(r#"{{"{PW}":{{}}}}"#),
            String::new(),
        ] {
            let error = decode_command(bad.as_bytes()).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidSelection);
            assert_eq!(error.rejection, Some(Rejection::InvalidArguments));
            assert!(!error.message.contains("correct horse"), "{}", error.message);
        }
    }
}
