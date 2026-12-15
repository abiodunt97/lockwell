//! Wire types of the engine worker protocol, version 1 (`docs/engine-worker-protocol.md`).
//!
//! Field names are exactly the documented camelCase names. Requests are only serialized
//! (the controller never reads them back). Responses and events are deserialized and, for
//! tests and the fake worker, also serialized.
//!
//! Password fields borrow a core [`Secret`] through [`SecretStr`]. [`encode_request`]
//! serializes straight into a [`Zeroizing`] line buffer that wipes every allocation it
//! used, so no `String` copy of a password is ever made on the Rust side.

use std::fmt;
use std::io::{self, Write};

use lockwell_core::layout::WORKER_MAX_LINE_BYTES;
use lockwell_core::{EngineVaultId, ErrorCode, InnerPath, LwError, LwResult, OperationId, Secret};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use unicode_normalization::is_nfc;
use zeroize::Zeroizing;

/// Protocol version spoken by this client. `hello` must report exactly this value.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum length of one protocol line in bytes, terminator excluded.
pub const MAX_LINE_BYTES: usize = WORKER_MAX_LINE_BYTES;

/// Error code the worker uses for malformed requests. Mapped to [`ErrorCode::Internal`].
pub const PROTOCOL_ERROR_CODE: &str = "PROTOCOL";

/// Length of a worker handle: 32 lowercase hexadecimal characters.
pub const HANDLE_LEN: usize = 32;

/// Longest worker error message kept in an [`LwError`]. Longer messages are cut.
const MAX_WORKER_MESSAGE_CHARS: usize = 300;

/// Serializes a borrowed [`Secret`] as a JSON string without copying it into a `String`.
///
/// `Debug` is redacted. There is no `Display`, `Clone` or `Deserialize`.
pub struct SecretStr<'a>(pub &'a Secret);

impl Serialize for SecretStr<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // serde_json escapes and writes the borrowed bytes straight into the output writer.
        serializer.serialize_str(self.0.expose_str())
    }
}

impl fmt::Debug for SecretStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Serializes a borrowed string that holds decrypted or private content (a path inside a vault
/// or a metadata document) as a JSON string. `Debug` shows only its length, so a stray `{:?}` of
/// a request never prints an inner name or the original name of a protected file.
#[derive(Clone, Copy)]
pub struct InnerStr<'a>(pub &'a str);

impl Serialize for InnerStr<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl fmt::Debug for InnerStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted, {} bytes>", self.0.len())
    }
}

/// One request operation with its documented fields. Paths are absolute native paths that
/// were already converted to UTF-8 by the caller. Paths inside a vault and metadata documents
/// are [`InnerStr`] values.
#[derive(Debug, Serialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RequestOp<'a> {
    Hello,
    Initialize {
        vault_dir: &'a str,
        password: SecretStr<'a>,
    },
    Authenticate {
        vault_dir: &'a str,
        password: SecretStr<'a>,
    },
    ImportTree {
        handle: &'a str,
        source_root: &'a str,
    },
    ListTree {
        handle: &'a str,
        hashes: bool,
        /// Report damaged items as such and go on, instead of failing at the first.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        skip_damaged: bool,
    },
    ExportTree {
        handle: &'a str,
        dest_root: &'a str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        skip_damaged: bool,
    },
    ImportFile {
        handle: &'a str,
        source_file: &'a str,
        dest_path: InnerStr<'a>,
    },
    ExportFile {
        handle: &'a str,
        src_path: InnerStr<'a>,
        dest_file: &'a str,
    },
    WriteMetadata {
        handle: &'a str,
        path: InnerStr<'a>,
        json: InnerStr<'a>,
    },
    ReadMetadata {
        handle: &'a str,
        path: InnerStr<'a>,
    },
    Close {
        handle: &'a str,
    },
    RewrapStage {
        vault_dir: &'a str,
        operation_id: OperationId,
        old_password: SecretStr<'a>,
        new_password: SecretStr<'a>,
    },
    RewrapCommit {
        vault_dir: &'a str,
        operation_id: OperationId,
        new_password: SecretStr<'a>,
    },
    RewrapFinish {
        vault_dir: &'a str,
        operation_id: OperationId,
        new_password: SecretStr<'a>,
        old_password: SecretStr<'a>,
    },
    RewrapAbort {
        vault_dir: &'a str,
        operation_id: OperationId,
    },
    RewrapStatus {
        vault_dir: &'a str,
        operation_id: OperationId,
    },
    Mount {
        handle: &'a str,
        mount_point: &'a str,
        read_only: bool,
        volume_name: &'a str,
        /// The vault folder to mount instead of the vault root. Left out when `None`.
        #[serde(skip_serializing_if = "Option::is_none")]
        root: Option<InnerStr<'a>>,
    },
    Unmount {
        handle: &'a str,
    },
    MountActivity {
        handle: &'a str,
    },
    /// Make the handle's mount refuse every change from now on (protocol section 4.19).
    SetReadOnly {
        handle: &'a str,
    },
    AuditVault {
        handle: &'a str,
    },
    Cancel {
        target: u64,
    },
    Shutdown,
}

impl RequestOp<'_> {
    /// The documented `op` name.
    pub const fn name(&self) -> &'static str {
        match self {
            RequestOp::Hello => "hello",
            RequestOp::Initialize { .. } => "initialize",
            RequestOp::Authenticate { .. } => "authenticate",
            RequestOp::ImportTree { .. } => "importTree",
            RequestOp::ListTree { .. } => "listTree",
            RequestOp::ExportTree { .. } => "exportTree",
            RequestOp::ImportFile { .. } => "importFile",
            RequestOp::ExportFile { .. } => "exportFile",
            RequestOp::WriteMetadata { .. } => "writeMetadata",
            RequestOp::ReadMetadata { .. } => "readMetadata",
            RequestOp::Close { .. } => "close",
            RequestOp::RewrapStage { .. } => "rewrapStage",
            RequestOp::RewrapCommit { .. } => "rewrapCommit",
            RequestOp::RewrapFinish { .. } => "rewrapFinish",
            RequestOp::RewrapAbort { .. } => "rewrapAbort",
            RequestOp::RewrapStatus { .. } => "rewrapStatus",
            RequestOp::Mount { .. } => "mount",
            RequestOp::Unmount { .. } => "unmount",
            RequestOp::MountActivity { .. } => "mountActivity",
            RequestOp::SetReadOnly { .. } => "setReadOnly",
            RequestOp::AuditVault { .. } => "auditVault",
            RequestOp::Cancel { .. } => "cancel",
            RequestOp::Shutdown => "shutdown",
        }
    }

    /// True for the operations whose interruption leaves written data in an unknown state:
    /// `importTree`, `exportTree`, `importFile`, `exportFile`, `writeMetadata` and
    /// `rewrapCommit`.
    pub const fn writes_data(&self) -> bool {
        matches!(
            self,
            RequestOp::ImportTree { .. }
                | RequestOp::ExportTree { .. }
                | RequestOp::ImportFile { .. }
                | RequestOp::ExportFile { .. }
                | RequestOp::WriteMetadata { .. }
                | RequestOp::RewrapCommit { .. }
        )
    }
}

/// A full request line: `{"v":1,"id":N,"op":"...",...}`.
#[derive(Debug, Serialize)]
pub struct Request<'a> {
    pub v: u32,
    pub id: u64,
    #[serde(flatten)]
    pub op: RequestOp<'a>,
}

impl<'a> Request<'a> {
    pub fn new(id: u64, op: RequestOp<'a>) -> Self {
        Self { v: PROTOCOL_VERSION, id, op }
    }
}

/// Serialize a request into a wiped-on-drop buffer that ends with `\n`.
///
/// Fails with `INTERNAL` if the line would be longer than [`MAX_LINE_BYTES`]. Every
/// intermediate allocation is zeroised, including the partial line on failure.
pub fn encode_request(request: &Request<'_>) -> LwResult<Zeroizing<Vec<u8>>> {
    let mut out = WipingLineBuf::new(MAX_LINE_BYTES);
    if serde_json::to_writer(&mut out, request).is_err() {
        let reason = if out.overflowed {
            "request line is longer than the protocol limit"
        } else {
            "request couldn't be encoded"
        };
        return Err(LwError::internal(reason));
    }
    out.push_newline()?;
    Ok(out.into_inner())
}

/// A `Write` target that never leaves an unwiped copy behind when it grows: it allocates a
/// new zeroising buffer, copies, and lets the old one wipe itself on drop.
struct WipingLineBuf {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
    overflowed: bool,
}

impl WipingLineBuf {
    const INITIAL_CAPACITY: usize = 8 * 1024;

    fn new(limit: usize) -> Self {
        Self { buf: Zeroizing::new(Vec::with_capacity(Self::INITIAL_CAPACITY)), limit, overflowed: false }
    }

    fn reserve_exact_wiping(&mut self, needed: usize) {
        if needed <= self.buf.capacity() {
            return;
        }
        let new_cap = needed.max(self.buf.capacity().saturating_mul(2)).min(self.limit + 1).max(needed);
        let mut grown = Zeroizing::new(Vec::with_capacity(new_cap));
        grown.extend_from_slice(&self.buf);
        // The old buffer is dropped here and zeroises its whole capacity.
        self.buf = grown;
    }

    fn push_newline(&mut self) -> LwResult<()> {
        let needed = self.buf.len() + 1;
        self.reserve_exact_wiping(needed);
        self.buf.push(b'\n');
        Ok(())
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl Write for WipingLineBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let needed = self.buf.len().saturating_add(data.len());
        if needed > self.limit {
            self.overflowed = true;
            return Err(io::Error::other("line limit exceeded"));
        }
        self.reserve_exact_wiping(needed);
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The `error` object of a failed response. `path` names the entry of a tree walk the error
/// is about (section 2): it may hold decrypted names, so it's an [`InnerPath`], which is
/// shown to the user and never logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<InnerPath>,
}

/// A final response line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

/// `kind` of an `entry` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WireEntryKind {
    File,
    Dir,
    Symlink,
}

/// `progress` event fields. Totals are 0 when unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEvent {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// `entry` event fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryEvent {
    pub path: String,
    pub kind: WireEntryKind,
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The item can't be decrypted, so it was left out. Only with `skipDamaged`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub damaged: bool,
}

/// An event, tagged by its `event` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "camelCase")]
pub enum Event {
    Progress(ProgressEvent),
    Entry(EntryEvent),
}

/// A full event line: `{"v":1,"id":N,"event":"...",...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLine {
    pub v: u32,
    pub id: u64,
    #[serde(flatten)]
    pub event: Event,
}

/// One decoded line from the worker's stdout.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Event(EventLine),
    Response(Response),
}

impl Incoming {
    pub fn id(&self) -> u64 {
        match self {
            Incoming::Event(e) => e.id,
            Incoming::Response(r) => r.id,
        }
    }
}

/// Why a worker line was rejected. Messages never repeat line content, which could hold
/// decrypted names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    NotJsonObject,
    WrongVersion,
    MissingId,
    Ambiguous,
    BadShape,
}

impl DecodeError {
    pub const fn describe(self) -> &'static str {
        match self {
            DecodeError::NotJsonObject => "worker line isn't a JSON object",
            DecodeError::WrongVersion => "worker line has the wrong protocol version",
            DecodeError::MissingId => "worker line has no valid id",
            DecodeError::Ambiguous => "worker line is neither one event nor one response",
            DecodeError::BadShape => "worker line has missing or invalid fields",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.describe())
    }
}

/// Decode one line (terminator already removed).
///
/// A line is an event if it has an `event` field and a response if it has an `ok` field,
/// never both. `v` must be 1. A response must carry `result` exactly when `ok` is true and
/// `error` exactly when it's false.
pub fn decode_line(line: &[u8]) -> Result<Incoming, DecodeError> {
    let value: Value = serde_json::from_slice(line).map_err(|_| DecodeError::NotJsonObject)?;
    let obj = value.as_object().ok_or(DecodeError::NotJsonObject)?;
    match obj.get("v").and_then(Value::as_u64) {
        Some(v) if v == u64::from(PROTOCOL_VERSION) => {}
        _ => return Err(DecodeError::WrongVersion),
    }
    if obj.get("id").and_then(Value::as_u64).is_none() {
        return Err(DecodeError::MissingId);
    }
    let is_event = obj.contains_key("event");
    let is_response = obj.contains_key("ok");
    match (is_event, is_response) {
        (true, false) => {
            serde_json::from_value::<EventLine>(value).map(Incoming::Event).map_err(|_| DecodeError::BadShape)
        }
        (false, true) => {
            let response: Response = serde_json::from_value(value).map_err(|_| DecodeError::BadShape)?;
            let consistent = if response.ok {
                response.result.is_some() && response.error.is_none()
            } else {
                response.result.is_none() && response.error.is_some()
            };
            if consistent {
                Ok(Incoming::Response(response))
            } else {
                Err(DecodeError::BadShape)
            }
        }
        _ => Err(DecodeError::Ambiguous),
    }
}

/// `hello` capabilities. A missing flag counts as unsupported.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireCapabilities {
    #[serde(default)]
    pub initialize: bool,
    #[serde(default)]
    pub authenticate: bool,
    #[serde(default)]
    pub import_tree: bool,
    #[serde(default)]
    pub list_tree: bool,
    #[serde(default)]
    pub export_tree: bool,
    #[serde(default)]
    pub rewrap: bool,
    #[serde(default)]
    pub import_file: bool,
    #[serde(default)]
    pub export_file: bool,
    /// `writeMetadata` and `readMetadata`.
    #[serde(default)]
    pub metadata: bool,
    /// `mount` takes a `root`.
    #[serde(default)]
    pub mount_root: bool,
    /// `auditVault` (protocol section 4.18).
    #[serde(default)]
    pub audit_vault: bool,
    /// `mountActivity` (protocol section 4.17).
    #[serde(default)]
    pub mount_activity: bool,
    /// `unmount` and `mountActivity` report `failedWrites`, and `unmount` reports `mounted`
    /// (protocol section 4.11).
    #[serde(default)]
    pub failed_writes: bool,
    /// `setReadOnly` (protocol section 4.19).
    #[serde(default)]
    pub read_only_switch: bool,
    /// `listTree` and `exportTree` take `skipDamaged`.
    #[serde(default)]
    pub skip_damaged: bool,
    #[serde(default)]
    pub mount: bool,
    #[serde(default)]
    pub mount_providers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloResult {
    pub protocol_version: u32,
    pub engine: String,
    pub engine_version: String,
    pub java_version: String,
    pub capabilities: WireCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    pub engine_vault_id: EngineVaultId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticateResult {
    pub handle: String,
    pub engine_vault_id: EngineVaultId,
    /// The key file was missing or damaged, and the worker put its spare copy in its place.
    #[serde(default)]
    pub key_file_restored: bool,
}

/// Result of `importTree`, `listTree`, `exportTree`, `importFile` and `exportFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeResult {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Entries reported as damaged. `files` and `dirs` count them too.
    #[serde(default)]
    pub damaged_entries: u64,
}

/// The `{}` result. Extra fields are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EmptyResult {}

/// Result of `readMetadata`: the document, or `null` when there is none. `Debug` hides the
/// document, which holds the original name of a protected file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadMetadataResult {
    pub json: Option<String>,
}

impl fmt::Debug for ReadMetadataResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadMetadataResult").field("json", &self.json.as_deref().map(InnerStr)).finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewrapFinishResult {
    pub old_password_rejected: bool,
}

/// Result of `rewrapStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RewrapStatusResult {
    pub live: bool,
    pub staged: crate::engine::KeyFileState,
    pub backup: crate::engine::KeyFileState,
}

/// Result of `mountActivity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountActivityResult {
    pub open_handles: u64,
    pub idle_millis: u64,
    /// Files whose changes failed to reach storage through the handle's mounts. Workers before
    /// the `failedWrites` capability leave it out.
    #[serde(default)]
    pub failed_writes: u64,
}

/// Result of `auditVault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVaultResult {
    pub listed_items: u64,
    pub stored_items: u64,
    pub hidden_items: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountResult {
    pub mount_point: String,
    pub provider: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnmountStatus {
    Clean,
    OpenHandles,
    StorageUnavailable,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnmountResult {
    pub status: UnmountStatus,
    /// Whether the mount is still there. Workers before the `failedWrites` capability leave it
    /// out.
    #[serde(default)]
    pub mounted: Option<bool>,
    /// Files whose changes failed to reach storage through the handle's mounts (0 when left
    /// out).
    #[serde(default)]
    pub failed_writes: u64,
}

/// Map a worker error code to a Lockwell code. `PROTOCOL` and unknown codes map to
/// [`ErrorCode::Internal`] (fail closed).
pub fn map_error_code(code: &str) -> ErrorCode {
    if code == PROTOCOL_ERROR_CODE {
        return ErrorCode::Internal;
    }
    ErrorCode::ALL.iter().copied().find(|c| c.as_str() == code).unwrap_or(ErrorCode::Internal)
}

/// Turn a worker error body into an [`LwError`]. The worker's message is kept (it is
/// contractually free of secrets and inner names), cut to a bounded length and stripped of
/// control characters.
pub fn error_from_body(body: &ErrorBody) -> LwError {
    let code = map_error_code(&body.code);
    let known = code != ErrorCode::Internal || body.code == ErrorCode::Internal.as_str();
    let mut message = String::from("engine: ");
    if body.code == PROTOCOL_ERROR_CODE {
        message.push_str("worker rejected the request as malformed: ");
    } else if !known {
        message.push_str("worker sent an unknown error code: ");
    }
    for (kept, ch) in body.message.chars().enumerate() {
        if kept == MAX_WORKER_MESSAGE_CHARS {
            message.push_str("...");
            break;
        }
        message.push(if ch.is_control() { ' ' } else { ch });
    }
    let error = LwError::new(code, message);
    match &body.path {
        // Rebuilt, so its length limit and control-character check apply.
        Some(path) => error.with_entry(InnerPath::new(path.as_str())),
        None => error,
    }
}

/// True for a valid worker handle: exactly 32 lowercase hexadecimal characters.
pub fn is_valid_handle(handle: &str) -> bool {
    handle.len() == HANDLE_LEN && handle.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse a lowercase 64 character SHA-256 hex string.
pub fn parse_sha256_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// True when `path` follows the protocol grammar for paths inside a vault: relative, `/`
/// separated, no leading or trailing `/`, no empty, `.` or `..` component, no character below
/// U+0020, and Unicode NFC.
///
/// The character rule is the one of the portable name rule (protocol section 3): DEL (U+007F)
/// and the C1 controls (U+0080 to U+009F) are valid names, so the worker imports and reports
/// them, and they must pass here.
///
/// This checks the grammar only. Callers that turn a vault path into a native path must
/// still apply their own name rules (for example `\` or `:` on Windows).
pub fn is_valid_vault_path(path: &str) -> bool {
    if path.is_empty() || !is_nfc(path) {
        return false;
    }
    path.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.chars().any(|ch| ch < '\u{20}'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn secret(s: &str) -> Secret {
        Secret::from_string(s.to_string())
    }

    fn op_id() -> OperationId {
        OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap()
    }

    fn encoded_value(request: &Request<'_>) -> Value {
        let line = encode_request(request).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1, "exactly one line");
        serde_json::from_slice(&line[..line.len() - 1]).unwrap()
    }

    /// Doc section 2: the authenticate request example, byte for byte.
    #[test]
    fn authenticate_request_matches_doc_bytes() {
        let pw = secret("...");
        let req = Request::new(
            7,
            RequestOp::Authenticate {
                vault_dir: "Z:\\Shared\\.lockwell-data\\<uuid>\\vault",
                password: SecretStr(&pw),
            },
        );
        let line = encode_request(&req).unwrap();
        let expected = r#"{"v":1,"id":7,"op":"authenticate","vaultDir":"Z:\\Shared\\.lockwell-data\\<uuid>\\vault","password":"..."}"#;
        assert_eq!(std::str::from_utf8(&line).unwrap(), format!("{expected}\n"));
    }

    /// Doc section 4: every request shape.
    #[test]
    fn request_shapes_match_doc() {
        let old = secret("old pw");
        let new = secret("new pw");
        let cases: Vec<(Request<'_>, Value)> = vec![
            (Request::new(1, RequestOp::Hello), json!({"v":1,"id":1,"op":"hello"})),
            (
                Request::new(2, RequestOp::Initialize { vault_dir: "C:\\v", password: SecretStr(&new) }),
                json!({"v":1,"id":2,"op":"initialize","vaultDir":"C:\\v","password":"new pw"}),
            ),
            (
                Request::new(3, RequestOp::ImportTree { handle: "h", source_root: "/src" }),
                json!({"v":1,"id":3,"op":"importTree","handle":"h","sourceRoot":"/src"}),
            ),
            (
                Request::new(4, RequestOp::ListTree { handle: "h", hashes: true, skip_damaged: false }),
                json!({"v":1,"id":4,"op":"listTree","handle":"h","hashes":true}),
            ),
            (
                Request::new(5, RequestOp::ExportTree { handle: "h", dest_root: "/dst", skip_damaged: false }),
                json!({"v":1,"id":5,"op":"exportTree","handle":"h","destRoot":"/dst"}),
            ),
            (Request::new(6, RequestOp::Close { handle: "h" }), json!({"v":1,"id":6,"op":"close","handle":"h"})),
            (
                Request::new(
                    7,
                    RequestOp::RewrapStage {
                        vault_dir: "/v",
                        operation_id: op_id(),
                        old_password: SecretStr(&old),
                        new_password: SecretStr(&new),
                    },
                ),
                json!({"v":1,"id":7,"op":"rewrapStage","vaultDir":"/v","operationId":"11111111-2222-4333-8444-555555555555",
                       "oldPassword":"old pw","newPassword":"new pw"}),
            ),
            (
                Request::new(
                    8,
                    RequestOp::RewrapCommit { vault_dir: "/v", operation_id: op_id(), new_password: SecretStr(&new) },
                ),
                json!({"v":1,"id":8,"op":"rewrapCommit","vaultDir":"/v","operationId":"11111111-2222-4333-8444-555555555555",
                       "newPassword":"new pw"}),
            ),
            (
                Request::new(
                    9,
                    RequestOp::RewrapFinish {
                        vault_dir: "/v",
                        operation_id: op_id(),
                        new_password: SecretStr(&new),
                        old_password: SecretStr(&old),
                    },
                ),
                json!({"v":1,"id":9,"op":"rewrapFinish","vaultDir":"/v","operationId":"11111111-2222-4333-8444-555555555555",
                       "newPassword":"new pw","oldPassword":"old pw"}),
            ),
            (
                Request::new(10, RequestOp::RewrapAbort { vault_dir: "/v", operation_id: op_id() }),
                json!({"v":1,"id":10,"op":"rewrapAbort","vaultDir":"/v","operationId":"11111111-2222-4333-8444-555555555555"}),
            ),
            (
                Request::new(10, RequestOp::RewrapStatus { vault_dir: "/v", operation_id: op_id() }),
                json!({"v":1,"id":10,"op":"rewrapStatus","vaultDir":"/v","operationId":"11111111-2222-4333-8444-555555555555"}),
            ),
            (
                Request::new(
                    11,
                    RequestOp::Mount {
                        handle: "h",
                        mount_point: "V:\\",
                        read_only: false,
                        volume_name: "Personal",
                        root: None,
                    },
                ),
                json!({"v":1,"id":11,"op":"mount","handle":"h","mountPoint":"V:\\","readOnly":false,"volumeName":"Personal"}),
            ),
            (
                Request::new(
                    15,
                    RequestOp::Mount {
                        handle: "h",
                        mount_point: "V:\\",
                        read_only: true,
                        volume_name: "Personal",
                        root: Some(InnerStr("content")),
                    },
                ),
                json!({"v":1,"id":15,"op":"mount","handle":"h","mountPoint":"V:\\","readOnly":true,"volumeName":"Personal",
                       "root":"content"}),
            ),
            (
                Request::new(
                    16,
                    RequestOp::ImportFile {
                        handle: "h",
                        source_file: "C:\\Docs\\Passport.pdf",
                        dest_path: InnerStr("content/Passport.pdf"),
                    },
                ),
                json!({"v":1,"id":16,"op":"importFile","handle":"h","sourceFile":"C:\\Docs\\Passport.pdf",
                       "destPath":"content/Passport.pdf"}),
            ),
            (
                Request::new(
                    17,
                    RequestOp::ExportFile {
                        handle: "h",
                        src_path: InnerStr("content/Passport.pdf"),
                        dest_file: "/r/Passport.pdf",
                    },
                ),
                json!({"v":1,"id":17,"op":"exportFile","handle":"h","srcPath":"content/Passport.pdf","destFile":"/r/Passport.pdf"}),
            ),
            (
                Request::new(
                    18,
                    RequestOp::WriteMetadata {
                        handle: "h",
                        path: InnerStr(".lockwell/item.json"),
                        json: InnerStr("{\"schemaVersion\":1}"),
                    },
                ),
                json!({"v":1,"id":18,"op":"writeMetadata","handle":"h","path":".lockwell/item.json",
                       "json":"{\"schemaVersion\":1}"}),
            ),
            (
                Request::new(19, RequestOp::ReadMetadata { handle: "h", path: InnerStr(".lockwell/item.json") }),
                json!({"v":1,"id":19,"op":"readMetadata","handle":"h","path":".lockwell/item.json"}),
            ),
            (Request::new(12, RequestOp::Unmount { handle: "h" }), json!({"v":1,"id":12,"op":"unmount","handle":"h"})),
            (Request::new(13, RequestOp::Cancel { target: 7 }), json!({"v":1,"id":13,"op":"cancel","target":7})),
            (Request::new(14, RequestOp::Shutdown), json!({"v":1,"id":14,"op":"shutdown"})),
        ];
        for (req, expected) in cases {
            assert_eq!(encoded_value(&req), expected, "op {}", req.op.name());
        }
    }

    #[test]
    fn debug_of_every_password_request_is_redacted() {
        let old = secret("hunter2-old-secret");
        let new = secret("hunter2-new-secret");
        let ops = vec![
            RequestOp::Initialize { vault_dir: "/v", password: SecretStr(&new) },
            RequestOp::Authenticate { vault_dir: "/v", password: SecretStr(&new) },
            RequestOp::RewrapStage {
                vault_dir: "/v",
                operation_id: op_id(),
                old_password: SecretStr(&old),
                new_password: SecretStr(&new),
            },
            RequestOp::RewrapCommit { vault_dir: "/v", operation_id: op_id(), new_password: SecretStr(&new) },
            RequestOp::RewrapFinish {
                vault_dir: "/v",
                operation_id: op_id(),
                new_password: SecretStr(&new),
                old_password: SecretStr(&old),
            },
        ];
        for op in ops {
            let name = op.name();
            let req = Request::new(1, op);
            for dbg in [format!("{req:?}"), format!("{req:#?}"), format!("{:?}", req.op)] {
                assert!(!dbg.contains("hunter2"), "{name} leaks in Debug: {dbg}");
                assert!(dbg.contains("[REDACTED]"), "{name} Debug lacks the redaction marker");
            }
        }
        assert_eq!(format!("{:?}", SecretStr(&old)), "[REDACTED]");
    }

    #[test]
    fn debug_of_inner_paths_and_metadata_is_redacted() {
        let ops = vec![
            RequestOp::ImportFile {
                handle: "h",
                source_file: "/src/x",
                dest_path: InnerStr("content/Secret plans.pdf"),
            },
            RequestOp::ExportFile { handle: "h", src_path: InnerStr("content/Secret plans.pdf"), dest_file: "/out/x" },
            RequestOp::WriteMetadata {
                handle: "h",
                path: InnerStr(".lockwell/item.json"),
                json: InnerStr("{\"primaryName\":\"Secret plans.pdf\"}"),
            },
            RequestOp::ReadMetadata { handle: "h", path: InnerStr(".lockwell/item.json") },
            RequestOp::Mount {
                handle: "h",
                mount_point: "V:\\",
                read_only: false,
                volume_name: "P",
                root: Some(InnerStr("Secret plans")),
            },
        ];
        for op in ops {
            let name = op.name();
            for dbg in [format!("{op:?}"), format!("{op:#?}")] {
                assert!(!dbg.contains("Secret"), "{name} leaks in Debug: {dbg}");
                assert!(!dbg.contains("item.json"), "{name} leaks in Debug: {dbg}");
            }
        }
        let result = ReadMetadataResult { json: Some("{\"primaryName\":\"Secret plans.pdf\"}".into()) };
        assert!(!format!("{result:?}").contains("Secret"));
        assert!(format!("{:?}", ReadMetadataResult { json: None }).contains("None"));
    }

    #[test]
    fn writing_operations_are_marked() {
        let writes = [
            RequestOp::ImportTree { handle: "h", source_root: "/s" },
            RequestOp::ExportTree { handle: "h", dest_root: "/d", skip_damaged: false },
            RequestOp::ImportFile { handle: "h", source_file: "/s", dest_path: InnerStr("a") },
            RequestOp::ExportFile { handle: "h", src_path: InnerStr("a"), dest_file: "/d" },
            RequestOp::WriteMetadata { handle: "h", path: InnerStr(".lockwell/a"), json: InnerStr("{}") },
        ];
        assert!(writes.iter().all(RequestOp::writes_data));
        let reads = [
            RequestOp::ListTree { handle: "h", hashes: true, skip_damaged: false },
            RequestOp::ReadMetadata { handle: "h", path: InnerStr(".lockwell/a") },
            RequestOp::Hello,
        ];
        assert!(!reads.iter().any(RequestOp::writes_data));
    }

    #[test]
    fn passwords_with_quotes_and_unicode_are_escaped_correctly() {
        let pw = secret("a \"quoted\" \\ pass\u{1}wörd \u{1F512}");
        let req = Request::new(1, RequestOp::Authenticate { vault_dir: "/v", password: SecretStr(&pw) });
        let v = encoded_value(&req);
        assert_eq!(v["password"].as_str().unwrap(), pw.expose_str());
    }

    #[test]
    fn oversized_request_is_refused() {
        let huge = "x".repeat(MAX_LINE_BYTES);
        let req = Request::new(1, RequestOp::Close { handle: &huge });
        let err = encode_request(&req).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        // A request just under the limit is fine, even though the buffer had to grow.
        let fits = "x".repeat(MAX_LINE_BYTES - 64);
        let line = encode_request(&Request::new(1, RequestOp::Close { handle: &fits })).unwrap();
        assert!(line.len() <= MAX_LINE_BYTES + 1);
    }

    /// Doc section 2: success, error and event line examples.
    #[test]
    fn response_and_event_examples_decode() {
        let ok = decode_line(br#"{"v":1,"id":7,"ok":true,"result":{"handle":"0123456789abcdef0123456789abcdef","engineVaultId":"b5d77645-c6e4-4b1a-9b75-292837438940"}}"#).unwrap();
        let Incoming::Response(ok) = ok else { panic!("expected response") };
        assert!(ok.ok);
        let auth: AuthenticateResult = serde_json::from_value(ok.result.unwrap()).unwrap();
        assert!(is_valid_handle(&auth.handle));
        assert_eq!(auth.engine_vault_id.to_canonical(), "b5d77645-c6e4-4b1a-9b75-292837438940");

        let err_line = r#"{"v":1,"id":7,"ok":false,"error":{"code":"AUTH_FAILED_OR_KEY_METADATA_INVALID","message":"wrong password or damaged key file"}}"#;
        let Incoming::Response(err) = decode_line(err_line.as_bytes()).unwrap() else { panic!() };
        assert!(!err.ok);
        let fl = error_from_body(err.error.as_ref().unwrap());
        assert_eq!(fl.code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
        assert!(fl.message.contains("wrong password or damaged key file"));
        // Round trip keeps the documented shape.
        assert_eq!(serde_json::to_value(&err).unwrap(), serde_json::from_str::<Value>(err_line).unwrap());

        let progress =
            r#"{"v":1,"id":7,"event":"progress","filesDone":10,"filesTotal":0,"bytesDone":1048576,"bytesTotal":0}"#;
        let Incoming::Event(ev) = decode_line(progress.as_bytes()).unwrap() else { panic!() };
        assert_eq!(
            ev.event,
            Event::Progress(ProgressEvent { files_done: 10, files_total: 0, bytes_done: 1_048_576, bytes_total: 0 })
        );
        assert_eq!(serde_json::to_value(&ev).unwrap(), serde_json::from_str::<Value>(progress).unwrap());

        let hash = "a".repeat(64);
        let entry = format!(
            r#"{{"v":1,"id":7,"event":"entry","path":"Finance/2024/report.pdf","kind":"file","size":1234,"mtimeMs":1733300000000,"sha256":"{hash}"}}"#
        );
        let Incoming::Event(ev) = decode_line(entry.as_bytes()).unwrap() else { panic!() };
        let Event::Entry(e) = &ev.event else { panic!() };
        assert_eq!(e.path, "Finance/2024/report.pdf");
        assert_eq!(e.kind, WireEntryKind::File);
        assert_eq!(e.size, 1234);
        assert_eq!(e.mtime_ms, Some(1_733_300_000_000));
        assert_eq!(parse_sha256_hex(e.sha256.as_deref().unwrap()), Some([0xaa; 32]));
        assert_eq!(serde_json::to_value(&ev).unwrap(), serde_json::from_str::<Value>(&entry).unwrap());
    }

    /// Doc section 4: every result example.
    #[test]
    fn result_examples_decode() {
        let hello: HelloResult = serde_json::from_str(
            r#"{"protocolVersion":1,"engine":"cryptomator-v8","engineVersion":"cryptofs 2.12.1","javaVersion":"25.0.5",
 "capabilities":{"initialize":true,"authenticate":true,"importTree":true,"listTree":true,"exportTree":true,
                 "rewrap":true,"importFile":true,"exportFile":true,"metadata":true,"mountRoot":true,
                 "mount":true,"mountProviders":["WinFsp"]}}"#,
        )
        .unwrap();
        assert_eq!(hello.protocol_version, 1);
        let c = &hello.capabilities;
        assert!(c.import_file && c.export_file && c.metadata && c.mount_root);
        assert_eq!(hello.engine, "cryptomator-v8");
        assert!(hello.capabilities.import_tree && hello.capabilities.mount);
        assert_eq!(hello.capabilities.mount_providers, vec!["WinFsp".to_string()]);

        let init: InitializeResult =
            serde_json::from_str(r#"{"engineVaultId": "b5d77645-c6e4-4b1a-9b75-292837438940"}"#).unwrap();
        assert_eq!(init.engine_vault_id.to_canonical(), "b5d77645-c6e4-4b1a-9b75-292837438940");
        assert!(
            serde_json::from_str::<InitializeResult>(r#"{"engineVaultId":"B5D77645-C6E4-4B1A-9B75-292837438940"}"#)
                .is_err()
        );

        let meta: ReadMetadataResult = serde_json::from_str(r#"{"json": "{\"a\":1}"}"#).unwrap();
        assert_eq!(meta.json.as_deref(), Some(r#"{"a":1}"#));
        let none: ReadMetadataResult = serde_json::from_str(r#"{"json": null}"#).unwrap();
        assert_eq!(none.json, None);
        assert!(serde_json::from_str::<ReadMetadataResult>(r#"{"json": 7}"#).is_err());

        let tree: TreeResult = serde_json::from_str(r#"{"files": 3, "dirs": 2, "bytes": 99}"#).unwrap();
        assert_eq!(tree, TreeResult { files: 3, dirs: 2, bytes: 99, damaged_entries: 0 });
        let _: EmptyResult = serde_json::from_str("{}").unwrap();
        let fin: RewrapFinishResult = serde_json::from_str(r#"{"oldPasswordRejected": true}"#).unwrap();
        assert!(fin.old_password_rejected);
        let status: RewrapStatusResult =
            serde_json::from_str(r#"{"live": false, "staged": "missing", "backup": "differs"}"#).unwrap();
        assert!(!status.live);
        assert_eq!(status.staged, crate::engine::KeyFileState::Missing);
        assert_eq!(status.backup, crate::engine::KeyFileState::Differs);
        let same: RewrapStatusResult =
            serde_json::from_str(r#"{"live": true, "staged": "sameAsLive", "backup": "missing"}"#).unwrap();
        assert_eq!(same.staged, crate::engine::KeyFileState::SameAsLive);
        let unknown = r#"{"live": true, "staged": "gone", "backup": "missing"}"#;
        assert!(serde_json::from_str::<RewrapStatusResult>(unknown).is_err());
        let mount: MountResult = serde_json::from_str(r#"{"mountPoint": "V:\\", "provider": "WinFsp"}"#).unwrap();
        assert_eq!(mount.mount_point, "V:\\");
        for (text, status) in [
            ("clean", UnmountStatus::Clean),
            ("openHandles", UnmountStatus::OpenHandles),
            ("storageUnavailable", UnmountStatus::StorageUnavailable),
            ("uncertain", UnmountStatus::Uncertain),
        ] {
            let r: UnmountResult = serde_json::from_value(json!({ "status": text })).unwrap();
            assert_eq!(r.status, status);
        }
        assert!(serde_json::from_value::<UnmountResult>(json!({"status":"forced"})).is_err());
    }

    /// `failedWrites` and `mounted` (protocol section 4.11): a worker from before them still
    /// parses, with no failed writes and an unknown mount state.
    #[test]
    fn unmount_and_activity_results_carry_failed_writes() {
        let old: UnmountResult = serde_json::from_value(json!({"status": "clean"})).unwrap();
        assert_eq!(old, UnmountResult { status: UnmountStatus::Clean, mounted: None, failed_writes: 0 });
        let new: UnmountResult =
            serde_json::from_value(json!({"status": "uncertain", "mounted": false, "failedWrites": 3})).unwrap();
        assert_eq!(new, UnmountResult { status: UnmountStatus::Uncertain, mounted: Some(false), failed_writes: 3 });
        assert!(serde_json::from_value::<UnmountResult>(json!({"status": "clean", "failedWrites": -1})).is_err());
        let old: MountActivityResult = serde_json::from_value(json!({"openHandles": 1, "idleMillis": 0})).unwrap();
        assert_eq!(old.failed_writes, 0);
        let new: MountActivityResult =
            serde_json::from_value(json!({"openHandles": 0, "idleMillis": 5, "failedWrites": 2})).unwrap();
        assert_eq!(new.failed_writes, 2);
        let caps: WireCapabilities = serde_json::from_str(r#"{"failedWrites":true}"#).unwrap();
        assert!(caps.failed_writes);
        assert!(!serde_json::from_str::<WireCapabilities>("{}").unwrap().failed_writes);
    }

    /// `setReadOnly` (protocol section 4.19): its wire name, and a worker from before it has no
    /// switch.
    #[test]
    fn the_read_only_switch_has_its_own_op_and_capability() {
        let op = RequestOp::SetReadOnly { handle: "0123456789abcdef0123456789abcdef" };
        assert_eq!(op.name(), "setReadOnly");
        assert!(!op.writes_data());
        let caps: WireCapabilities = serde_json::from_str(r#"{"readOnlySwitch":true}"#).unwrap();
        assert!(caps.read_only_switch);
        assert!(!serde_json::from_str::<WireCapabilities>("{}").unwrap().read_only_switch);
    }

    #[test]
    fn missing_capabilities_count_as_unsupported() {
        let caps: WireCapabilities = serde_json::from_str(r#"{"initialize":true}"#).unwrap();
        assert!(caps.initialize);
        assert!(!caps.mount && !caps.rewrap && caps.mount_providers.is_empty());
        // A worker from before single files has none of their flags.
        assert!(!caps.import_file && !caps.export_file && !caps.metadata && !caps.mount_root);
    }

    #[test]
    fn malformed_lines_are_rejected() {
        let bad: Vec<(&[u8], DecodeError)> = vec![
            (b"not json", DecodeError::NotJsonObject),
            (b"[1,2]", DecodeError::NotJsonObject),
            (br#"{"v":2,"id":1,"ok":true,"result":{}}"#, DecodeError::WrongVersion),
            (br#"{"id":1,"ok":true,"result":{}}"#, DecodeError::WrongVersion),
            (br#"{"v":1,"ok":true,"result":{}}"#, DecodeError::MissingId),
            (br#"{"v":1,"id":-1,"ok":true,"result":{}}"#, DecodeError::MissingId),
            (br#"{"v":1,"id":1}"#, DecodeError::Ambiguous),
            (br#"{"v":1,"id":1,"ok":true,"event":"progress","result":{}}"#, DecodeError::Ambiguous),
            (br#"{"v":1,"id":1,"ok":true}"#, DecodeError::BadShape),
            (br#"{"v":1,"id":1,"ok":false,"result":{}}"#, DecodeError::BadShape),
            (br#"{"v":1,"id":1,"ok":true,"result":{},"error":{"code":"X","message":"m"}}"#, DecodeError::BadShape),
            (br#"{"v":1,"id":1,"event":"teleport"}"#, DecodeError::BadShape),
            (br#"{"v":1,"id":1,"event":"entry","path":"a","kind":"socket"}"#, DecodeError::BadShape),
            (
                br#"{"v":1,"id":1,"event":"progress","filesDone":-1,"filesTotal":0,"bytesDone":0,"bytesTotal":0}"#,
                DecodeError::BadShape,
            ),
        ];
        for (line, expected) in bad {
            assert_eq!(decode_line(line).unwrap_err(), expected, "line {}", String::from_utf8_lossy(line));
        }
        // Trailing carriage return (a println on Windows) is JSON whitespace and accepted.
        assert!(decode_line(b"{\"v\":1,\"id\":1,\"ok\":true,\"result\":{}}\r").is_ok());
    }

    #[test]
    fn error_codes_map_to_core_codes() {
        for code in ErrorCode::ALL {
            assert_eq!(map_error_code(code.as_str()), code);
        }
        assert_eq!(map_error_code("PROTOCOL"), ErrorCode::Internal);
        assert_eq!(map_error_code("SOMETHING_NEW"), ErrorCode::Internal);
        assert_eq!(map_error_code("cancelled"), ErrorCode::Internal);
        let e = error_from_body(&ErrorBody { code: "PROTOCOL".into(), message: "unknown handle".into(), path: None });
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(e.message.contains("malformed"));
        let long =
            ErrorBody { code: "ITEM_BUSY".into(), message: format!("line1\nline2{}", "y".repeat(1000)), path: None };
        let e = error_from_body(&long);
        assert_eq!(e.code, ErrorCode::ItemBusy);
        assert!(!e.message.contains('\n'));
        assert!(e.message.chars().count() < 340);
    }

    /// `importTree` and `exportTree` name the entry of a `PATH_UNSAFE` in `path`. It reaches
    /// the error as its entry, for the user, and never its message or its `Debug` form.
    #[test]
    fn the_entry_an_error_names_is_kept_apart_from_its_message() {
        let line = r#"{"v":1,"id":9,"ok":false,"error":{"code":"PATH_UNSAFE","message":"a name contains a character that isn't allowed on every platform","path":"Minutes/Meeting 12:08.txt"}}"#;
        let response: Response = serde_json::from_str(line).unwrap();
        let body = response.error.unwrap();
        assert!(!format!("{body:?}").contains("Meeting"));
        let error = error_from_body(&body);
        assert_eq!(error.code, ErrorCode::PathUnsafe);
        assert_eq!(error.entry().map(InnerPath::as_str), Some("Minutes/Meeting 12:08.txt"));
        assert!(!error.message.contains("Meeting") && !format!("{error:?}").contains("Meeting"));
        let without = error_from_body(&ErrorBody { code: "PATH_UNSAFE".into(), message: "m".into(), path: None });
        assert!(without.entry().is_none());
    }

    #[test]
    fn handle_hash_and_path_grammar() {
        assert!(is_valid_handle("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_handle("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_valid_handle("0123456789abcdef"));
        assert!(parse_sha256_hex(&"A".repeat(64)).is_none());
        assert!(parse_sha256_hex(&"a".repeat(63)).is_none());
        for ok in ["a", "Finance/2024/report.pdf", "with space/x", "\u{e9}t\u{e9}", "a\\b"] {
            assert!(is_valid_vault_path(ok), "{ok}");
        }
        for bad in ["", "/a", "a/", "a//b", "./a", "a/../b", "..", "a\0b", "a\nb", "a\u{1f}b", "e\u{301}t\u{e9}"] {
            assert!(!is_valid_vault_path(bad), "{bad:?}");
        }
    }

    /// The portable name rule (`lockwell_storage::names::check_portable_name` and the worker's
    /// `Names.java`) refuses only characters below U+0020. DEL (U+007F) and the C1 controls
    /// (U+0080 to U+009F) are valid names on every platform, so the worker imports them and
    /// reports them. The client must accept such paths: refusing them broke the protocol for a
    /// valid import and turned it into `WRITE_OUTCOME_UNKNOWN`.
    #[test]
    fn vault_paths_allow_every_character_the_name_rule_allows() {
        for ok in ["del\u{7f}name.txt", "nel\u{85}/x", "c1\u{80}\u{9f}", "dir/\u{7f}"] {
            assert!(is_valid_vault_path(ok), "{ok:?}");
        }
        for bad in ["\u{0}", "a\u{1}", "a/\u{1f}", "tab\there", "cr\r"] {
            assert!(!is_valid_vault_path(bad), "{bad:?}");
        }
    }
}
