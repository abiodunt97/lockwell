//! Single active session claim (plan section 7.2, package format section 6.1).
//!
//! A claim is the directory `<coordination>/claim`, created with the storage crate's
//! exclusive create. The file system (or SMB server) either creates it or reports that it
//! exists, so only 1 client can win. Right after that the winner writes
//! `claim/claim.json` with a random [`ClaimToken`] that later proves the claim is its own.
//!
//! Rules this module keeps:
//!
//! * A claim never expires. No timestamp, heartbeat, process ID, drive letter or host
//!   name decides ownership. Only the token does.
//! * A claim folder with a missing or unreadable record still counts as held, by an
//!   unknown owner.
//! * Releasing needs the matching token. The folder is renamed to a unique tombstone in 1
//!   step (so the claim disappears atomically), the tombstone is checked to really be the
//!   claim that was meant, and only then deleted.
//! * Clearing someone else's stale claim is a guided recovery step ([`clear_stale`]) that
//!   refuses if the claim changed since the user looked at it.
//! * Everything read from the share is untrusted: bounded reads, strict parsing, and the
//!   content is only ever a hint.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use lockwell_core::layout::{CLAIM_DIR, CLAIM_FILE, RESERVED_DATA_DIR, path_tag};
use lockwell_core::{APP_VERSION, ClaimToken, ErrorCode, LwError, LwResult, OperationId, SessionId};
use lockwell_storage::fsx;
use serde::{Deserialize, Serialize};

use crate::fsio::{
    Bounded, MovedAside, ensure_coordination_dir, fingerprint, io_fail, move_aside, move_back, not_found, now_unix,
    random_hex, read_bounded, real_dir_exists, remove_file_retrying, remove_tree_retrying, write_fail,
};
use crate::validate::{sanitize, validate_app_version, validate_device_label};

/// Version of the `claim.json` record format this build writes and reads.
pub const CLAIM_SCHEMA_VERSION: u32 = 1;
/// Largest `claim.json` or `heartbeat.json` accepted, in bytes.
pub const CLAIM_MAX_BYTES: usize = 16 * 1024;
/// Optional diagnostic heartbeat inside the claim folder.
pub const HEARTBEAT_FILE: &str = "heartbeat.json";
/// Prefix of a released claim folder on its way to deletion: `claim.released-<32 hex>`.
pub const CLAIM_TOMBSTONE_PREFIX: &str = "claim.released-";

/// What a claim is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaimPurpose {
    /// An unlock session (a mounted decrypted view, read-write or read-only).
    Session,
    /// A maintenance operation on an existing package (change password, move, export ...).
    Maintenance,
    /// The first conversion of a folder or file into a protected package.
    Conversion,
}

impl ClaimPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            ClaimPurpose::Session => "session",
            ClaimPurpose::Maintenance => "maintenance",
            ClaimPurpose::Conversion => "conversion",
        }
    }

    const fn phrase(self) -> &'static str {
        match self {
            ClaimPurpose::Session => "for an unlock session",
            ClaimPurpose::Maintenance => "for maintenance",
            ClaimPurpose::Conversion => "for a conversion",
        }
    }
}

/// Optional identifiers recorded in a claim. Both are optional for every purpose. A session
/// claim usually carries a `session_id`, a maintenance or conversion claim an
/// `operation_id`. They help people and recovery tell claims apart. They never prove
/// ownership.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaimIds {
    pub session_id: Option<SessionId>,
    pub operation_id: Option<OperationId>,
}

/// The content of `claim.json`. Never holds a process ID, drive letter, host name or path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimInfo {
    pub schema_version: u32,
    /// Proves which client created the claim. Not a secret: anyone who can read the share
    /// can read it.
    pub token: ClaimToken,
    pub purpose: ClaimPurpose,
    pub app_version: String,
    /// Seconds since the Unix epoch when the claim was made. For people reading it only,
    /// never for expiry.
    pub created_at_unix: u64,
    /// Optional user-chosen, non-secret label of the device holding the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
}

/// Lenient view used only to report an unknown schema version clearly.
#[derive(Deserialize)]
struct VersionProbe {
    #[serde(rename = "schemaVersion")]
    schema_version: Option<serde_json::Value>,
}

/// `Some(v)` when `bytes` is a JSON object whose `schemaVersion` is a whole number.
pub(crate) fn probe_schema_version(bytes: &[u8]) -> Option<u64> {
    serde_json::from_slice::<VersionProbe>(bytes).ok()?.schema_version?.as_u64()
}

impl ClaimInfo {
    fn fresh(purpose: ClaimPurpose, ids: ClaimIds, device_label: Option<&str>) -> ClaimInfo {
        ClaimInfo {
            schema_version: CLAIM_SCHEMA_VERSION,
            token: ClaimToken::new_random(),
            purpose,
            app_version: APP_VERSION.to_owned(),
            created_at_unix: now_unix(),
            device_label: device_label.map(str::to_owned),
            session_id: ids.session_id,
            operation_id: ids.operation_id,
        }
    }

    /// Check the fields a strict parse can't: schema version, app version and label.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CLAIM_SCHEMA_VERSION {
            return Err(format!("claim record has unsupported schema version {}", self.schema_version));
        }
        validate_app_version(&self.app_version)?;
        if let Some(label) = &self.device_label {
            validate_device_label(label)?;
        }
        Ok(())
    }

    /// Strict parse of untrusted `claim.json` bytes: UTF-8 JSON, no unknown or duplicate
    /// fields, canonical IDs and token, validated text fields. The error is a short reason
    /// with any untrusted text made safe to display.
    pub fn from_json(bytes: &[u8]) -> Result<ClaimInfo, String> {
        match serde_json::from_slice::<ClaimInfo>(bytes) {
            Ok(info) => {
                info.validate()?;
                Ok(info)
            }
            Err(e) => match probe_schema_version(bytes) {
                Some(v) if v != u64::from(CLAIM_SCHEMA_VERSION) => {
                    Err(format!("claim record has unsupported schema version {v}"))
                }
                _ => Err(format!("claim record isn't valid: {}", sanitize(&e.to_string()))),
            },
        }
    }

    /// Pretty JSON with a trailing newline, so people can read it in a text editor.
    pub fn to_json(&self) -> LwResult<Vec<u8>> {
        to_pretty_json(self)
    }
}

pub(crate) fn to_pretty_json<T: Serialize>(value: &T) -> LwResult<Vec<u8>> {
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|_| LwError::internal("couldn't serialise a coordination record"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// What is at `<coordination>/claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimStatus {
    /// No claim. Another client may acquire one.
    Free,
    /// A claim with a readable record.
    Held(ClaimInfo),
    /// The claim folder exists but `claim.json` is missing or empty. Acquisition was
    /// interrupted or is still running. The owner is unknown. Counts as held.
    Incomplete,
    /// The claim folder exists but `claim.json` is malformed, oversized or of an unknown
    /// version. Counts as held by an unknown owner. The reason ends with a fingerprint of
    /// the content, so 2 different unreadable records never compare equal.
    Unreadable(String),
}

impl ClaimStatus {
    pub fn is_free(&self) -> bool {
        matches!(self, ClaimStatus::Free)
    }

    /// Short description for messages. Uses only validated or sanitised text.
    pub fn describe(&self) -> String {
        match self {
            ClaimStatus::Free => "no claim is held".to_owned(),
            ClaimStatus::Held(info) => {
                let device = match &info.device_label {
                    Some(label) => format!("device '{label}'"),
                    None => "a device without a label".to_owned(),
                };
                format!(
                    "claimed {} by {device} with Lockwell {} (claim created at Unix time {})",
                    info.purpose.phrase(),
                    info.app_version,
                    info.created_at_unix
                )
            }
            ClaimStatus::Incomplete => {
                "a claim exists but its record is missing, so its owner is unknown (an interrupted unlock or a crash can leave this)".to_owned()
            }
            ClaimStatus::Unreadable(reason) => {
                format!("a claim exists but its record can't be read ({reason}), so its owner is unknown")
            }
        }
    }
}

/// True when `current` is the same claim the user saw as `observed`.
fn same_claim(observed: &ClaimStatus, current: &ClaimStatus) -> bool {
    match (observed, current) {
        (ClaimStatus::Free, ClaimStatus::Free) | (ClaimStatus::Incomplete, ClaimStatus::Incomplete) => true,
        (ClaimStatus::Unreadable(a), ClaimStatus::Unreadable(b)) => a == b,
        (ClaimStatus::Held(a), ClaimStatus::Held(b)) => a.token.ct_eq(&b.token) && a == b,
        _ => false,
    }
}

/// A claim this process created and still believes it holds.
///
/// There is deliberately no `Drop` release and no `Clone`: if the process crashes or the
/// value is dropped, the claim stays on the share and other clients see the item as
/// possibly in use until [`release`] or a guided [`clear_stale`].
#[derive(Debug)]
#[must_use = "a claim stays on shared storage until release() is called"]
pub struct HeldClaim {
    coordination_dir: PathBuf,
    info: ClaimInfo,
    /// Names the temp file of heartbeat writes. Local only, never written to the share.
    write_op: OperationId,
    /// The volume (device on Unix) the coordination folder was on when the claim was taken,
    /// when the system reports it. Tells a share that went away from a folder that was
    /// removed ([`verify_held`]).
    volume: Option<u64>,
}

impl HeldClaim {
    pub fn info(&self) -> &ClaimInfo {
        &self.info
    }

    pub fn token(&self) -> &ClaimToken {
        &self.info.token
    }

    pub fn purpose(&self) -> ClaimPurpose {
        self.info.purpose
    }

    pub fn coordination_dir(&self) -> &Path {
        &self.coordination_dir
    }

    pub fn claim_dir(&self) -> PathBuf {
        self.coordination_dir.join(CLAIM_DIR)
    }
}

/// Status of a claim folder (the live `claim` or a tombstone being checked).
fn status_at(claim_dir: &Path) -> LwResult<ClaimStatus> {
    if !real_dir_exists(claim_dir, "claim folder")? {
        return Ok(ClaimStatus::Free);
    }
    let unreadable = |reason: String, bytes: &[u8]| {
        ClaimStatus::Unreadable(format!("{reason}, content fingerprint {}", fingerprint(bytes)))
    };
    let record = claim_dir.join(CLAIM_FILE);
    match read_bounded(&record, CLAIM_MAX_BYTES) {
        Ok(Bounded::Fits(bytes)) if bytes.is_empty() => Ok(ClaimStatus::Incomplete),
        Ok(Bounded::Fits(bytes)) => Ok(match ClaimInfo::from_json(&bytes) {
            Ok(info) => ClaimStatus::Held(info),
            Err(reason) => unreadable(reason, &bytes),
        }),
        Ok(Bounded::TooLarge(bytes)) => {
            Ok(unreadable(format!("claim record is larger than {} KiB", CLAIM_MAX_BYTES / 1024), &bytes))
        }
        Err(e) if not_found(&e) => {
            // The record is missing, or the whole folder went away in the meantime.
            if real_dir_exists(claim_dir, "claim folder")? {
                Ok(ClaimStatus::Incomplete)
            } else {
                Ok(ClaimStatus::Free)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::IsADirectory => {
            Ok(ClaimStatus::Unreadable("claim record is a folder, not a file".to_owned()))
        }
        Err(e) => Err(io_fail(&format!("can't read the claim record {}", record.display()), &e)),
    }
}

/// Read the claim state of a package. Missing coordination folder: [`ClaimStatus::Free`].
///
/// Errors: `PATH_UNSAFE` when the coordination folder, the claim folder or `claim.json`
/// is a link, junction, reparse point or (for the folders) a file. `NETWORK_UNAVAILABLE`
/// or `PERMISSION_DENIED` from I/O. Malformed content is never an error, it's
/// [`ClaimStatus::Unreadable`].
pub fn inspect(coordination_dir: &Path) -> LwResult<ClaimStatus> {
    if !real_dir_exists(coordination_dir, "coordination folder")? {
        return Ok(ClaimStatus::Free);
    }
    status_at(&coordination_dir.join(CLAIM_DIR))
}

/// Take the exclusive claim for a package.
///
/// Creates the coordination folder if it's missing ([`ensure_coordination_dir`]), then
/// creates `claim/` with an exclusive create and writes `claim/claim.json` durably
/// (write, flush, read back).
///
/// * The claim folder already exists: `ITEM_BUSY`, with the current status in the message
///   (call [`inspect`] for the structured status). Nothing is changed.
/// * Writing the record fails: the claim folder this call created is removed again if
///   it's still empty and still the same folder. Otherwise it's left in place (it then
///   reads as [`ClaimStatus::Incomplete`] or [`ClaimStatus::Unreadable`] and needs guided
///   recovery) and the error says so. A network failure during the create or the write
///   gives `WRITE_OUTCOME_UNKNOWN`.
/// * `device_label` is checked with [`validate_device_label`]. An invalid label is a
///   caller bug and gives `INTERNAL` before anything is touched.
///
/// The caller should also check the transaction marker
/// ([`crate::read_txn_marker`]) before starting a normal unlock.
pub fn acquire(
    coordination_dir: &Path,
    purpose: ClaimPurpose,
    ids: ClaimIds,
    device_label: Option<&str>,
) -> LwResult<HeldClaim> {
    acquire_with(coordination_dir, purpose, ids, device_label, fsx::write_new_file_durable)
}

fn acquire_with<W>(
    coordination_dir: &Path,
    purpose: ClaimPurpose,
    ids: ClaimIds,
    device_label: Option<&str>,
    write_record: W,
) -> LwResult<HeldClaim>
where
    W: FnOnce(&Path, &[u8]) -> io::Result<()>,
{
    if let Some(label) = device_label {
        validate_device_label(label).map_err(|r| LwError::internal(format!("invalid device label: {r}")))?;
    }
    let info = ClaimInfo::fresh(purpose, ids, device_label);
    let bytes = info.to_json()?;
    ensure_coordination_dir(coordination_dir)?;
    let volume = volume_of(coordination_dir);

    let claim_dir = coordination_dir.join(CLAIM_DIR);
    match fsx::create_dir_exclusive(&claim_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let status = status_at(&claim_dir)?;
            let detail = if status.is_free() {
                "a claim was being released at that moment, try again".to_owned()
            } else {
                status.describe()
            };
            return Err(LwError::new(ErrorCode::ItemBusy, format!("the item is in use or being changed: {detail}")));
        }
        Err(e) => return Err(write_fail(&format!("can't create the claim folder {}", claim_dir.display()), &e)),
    }

    // From here the claim folder is ours. Remember its identity for a safe undo.
    let created_id = fsx::lstat(&claim_dir).ok().and_then(|i| i.file_id);
    let record = claim_dir.join(CLAIM_FILE);
    let written = fsx::sync_dir(coordination_dir)
        .and_then(|()| write_record(&record, &bytes))
        .and_then(|()| fsx::sync_dir(&claim_dir));
    if let Err(e) = written {
        if e.kind() == io::ErrorKind::AlreadyExists {
            // Another client wrote its record into this folder first (it saw the folder
            // after a guided clear). Its record stands. Leave everything as it is.
            return Err(LwError::new(
                ErrorCode::ItemBusy,
                "the item is in use or being changed: another client wrote its claim record at the same moment",
            ));
        }
        let removed = remove_if_empty_and_same(&claim_dir, created_id);
        let mut err = write_fail("can't write the claim record", &e);
        err.message.push_str(if removed {
            ", the new claim folder was removed again"
        } else {
            ", the claim folder was left in place and needs guided recovery to clear"
        });
        return Err(err);
    }
    Ok(HeldClaim {
        coordination_dir: coordination_dir.to_path_buf(),
        info,
        write_op: OperationId::new_random(),
        volume,
    })
}

/// The volume (device on Unix) that holds `path`, when the system reports it.
fn volume_of(path: &Path) -> Option<u64> {
    fsx::lstat(path).ok().and_then(|info| info.file_id).map(|(volume, _)| volume)
}

/// Undo of a failed acquisition: remove the claim folder only if it's still the folder
/// this call created and it's empty. Returns true if it was removed.
fn remove_if_empty_and_same(claim_dir: &Path, created_id: Option<(u64, u128)>) -> bool {
    match fsx::lstat(claim_dir) {
        Ok(info) if info.entry_type == fsx::EntryType::Dir && (created_id.is_none() || info.file_id == created_id) => {
            fsx::remove_empty_dir_nofollow(claim_dir).is_ok()
        }
        _ => false,
    }
}

/// Check that the claim on the share is still this one: re-read `claim.json` and compare
/// the token in constant time.
///
/// * Token matches: `Ok(())`.
/// * Claim gone, record missing or unreadable, a different token, or a link in its place:
///   `RECOVERY_REQUIRED`. Stop writing, the claim was cleared or taken over.
/// * Storage unreachable: `NETWORK_UNAVAILABLE`. Nothing is known, so don't write until a
///   later check succeeds. That includes a share that went away on macOS and Linux, where
///   every path under it reads as "not found" instead of a network error
///   ([`missing_coordination`]).
pub fn verify_held(claim: &HeldClaim) -> LwResult<()> {
    let lost = |why: &str| {
        LwError::new(
            ErrorCode::RecoveryRequired,
            format!("this device no longer holds the claim in {}: {why}", claim.coordination_dir.display()),
        )
    };
    let status = match real_dir_exists(&claim.coordination_dir, "coordination folder") {
        Ok(true) => status_at(&claim.claim_dir()),
        Ok(false) => match missing_coordination(claim) {
            Ok(why) => return Err(lost(why)),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    match status {
        Ok(ClaimStatus::Held(info)) if info.token.ct_eq(&claim.info.token) => Ok(()),
        Ok(ClaimStatus::Held(_)) => Err(lost("a claim with a different token is in its place")),
        Ok(ClaimStatus::Free) => Err(lost("the claim is gone")),
        Ok(ClaimStatus::Incomplete) => Err(lost("the claim record is missing")),
        Ok(ClaimStatus::Unreadable(reason)) => Err(lost(&format!("the claim record can't be read ({reason})"))),
        Err(e) if e.code == ErrorCode::PathUnsafe => Err(lost(&e.message)),
        Err(e) => Err(e),
    }
}

/// The coordination folder of `claim` isn't there. Tells a folder that was removed (the
/// claim is lost: `Ok` with the reason) from storage that went away (`NETWORK_UNAVAILABLE`).
/// On macOS and Linux an unmounted share makes every path under it "not found", the same as
/// a removed folder.
///
/// * The package folder (the coordination folder's parent) is still there: the coordination
///   folder was removed. Lost.
/// * Otherwise the nearest folder above it that's still there decides. On the volume the
///   claim was taken on: the item's folders were removed or moved on storage that's still
///   there. Lost. The data root or a launcher folder still on network storage also shows
///   that the storage is present after a remount changed its device number. An unmounted
///   share leaves nothing, or an empty mount folder on the local disk.
/// * When either volume isn't known: lost while the launcher's folder (the one that holds
///   `.lockwell-data`) is still there, else the storage went away.
fn missing_coordination(claim: &HeldClaim) -> LwResult<&'static str> {
    let gone = || {
        LwError::new(
            ErrorCode::NetworkUnavailable,
            format!(
                "the storage that holds {} can't be reached: the folders above it are gone too, as when a share is \
                 disconnected",
                claim.coordination_dir.display()
            ),
        )
    };
    let Some(package) = claim.coordination_dir.parent() else {
        return Ok("the coordination folder is gone");
    };
    if real_dir_exists(package, "package folder")? {
        return Ok("the coordination folder is gone");
    }
    let mut nearest = None;
    for ancestor in package.ancestors().skip(1).filter(|path| !path.as_os_str().is_empty()) {
        match fsx::lstat(ancestor) {
            Ok(info) if info.entry_type == fsx::EntryType::Dir => {
                nearest = Some((ancestor, info.file_id.map(|(volume, _)| volume)));
                break;
            }
            Ok(_) => return Err(gone()),
            Err(e) if not_found(&e) => {}
            Err(e) => return Err(io_fail(&format!("can't inspect {}", ancestor.display()), &e)),
        }
    }
    let Some((nearest, volume)) = nearest else {
        return Err(gone());
    };
    let launcher = launcher_folder(package);
    let still_there = match (claim.volume, volume) {
        (Some(taken_on), Some(now)) => taken_on == now,
        _ => nearest.starts_with(launcher),
    };
    let still_there = still_there
        || nearest.starts_with(launcher) && (nearest != launcher || fsx::is_network_path(nearest).unwrap_or(false));
    if still_there {
        Ok("the item's folder is gone")
    } else {
        Err(gone())
    }
}

/// The folder that holds `.lockwell-data` above `package`, or the package folder's parent
/// when the path doesn't go through one.
fn launcher_folder(package: &Path) -> &Path {
    package
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == RESERVED_DATA_DIR))
        .and_then(Path::parent)
        .or_else(|| package.parent())
        .unwrap_or(package)
}

/// A failed [`try_release`].
#[derive(Debug)]
pub struct ReleaseFailed {
    pub error: LwError,
    /// The claim, when it's still on the share unchanged and may still be this device's
    /// (for example the storage was unreachable or busy). Retry [`try_release`] with it
    /// later. `None` when the claim is gone, belongs to someone else, or its state is
    /// uncertain: then guided recovery is needed.
    pub claim: Option<HeldClaim>,
}

impl fmt::Display for ReleaseFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for ReleaseFailed {}

/// Release a claim this device holds. Call only after the mount is cleanly gone.
///
/// 1. Verify the token ([`verify_held`]). A wrong or missing token refuses with
///    `RECOVERY_REQUIRED` and changes nothing.
/// 2. Rename the claim folder to `claim.released-<32 random hex>` with a no-replace rename,
///    so the claim disappears in 1 step.
/// 3. Re-read the moved folder. If it isn't this claim (someone swapped it in the
///    meantime), rename it back and refuse with `RECOVERY_REQUIRED`.
/// 4. Delete the tombstone with the storage crate's app-owned tree removal. If that fails
///    the claim is still released. The leftover tombstone is logged and ignored.
///
/// On storage that can't rename a folder without the risk of replacing (some Linux SMB
/// mounts), step 2 and 3 are replaced by re-verifying and deleting the claim folder in
/// place, record first and folder last, so it counts as held until the end.
pub fn release(claim: HeldClaim) -> LwResult<()> {
    try_release(claim).map_err(|f| f.error)
}

/// [`release`], but a failure that left the claim unchanged hands the claim back so the
/// caller can retry later instead of needing guided recovery.
pub fn try_release(claim: HeldClaim) -> Result<(), Box<ReleaseFailed>> {
    if let Err(error) = verify_held(&claim) {
        let keep = error.code != ErrorCode::RecoveryRequired;
        return Err(Box::new(ReleaseFailed { error, claim: keep.then_some(claim) }));
    }
    let token = claim.info.token.clone();
    let ours = move |s: &ClaimStatus| matches!(s, ClaimStatus::Held(info) if info.token.ct_eq(&token));
    match retire_claim(&claim.coordination_dir, ours, ErrorCode::RecoveryRequired, "released") {
        Ok(()) => Ok(()),
        Err(Retire::Unchanged(error)) => Err(Box::new(ReleaseFailed { error, claim: Some(claim) })),
        Err(Retire::Lost(error)) => Err(Box::new(ReleaseFailed { error, claim: None })),
    }
}

/// Why retiring a claim folder failed.
enum Retire {
    /// Nothing changed and the claim is still where it was.
    Unchanged(LwError),
    /// The claim is gone, isn't the expected one, or its state is uncertain.
    Lost(LwError),
}

impl Retire {
    fn into_error(self) -> LwError {
        match self {
            Retire::Unchanged(e) | Retire::Lost(e) => e,
        }
    }
}

/// Move the claim folder aside, check that what moved is still the claim `expected`
/// accepts, then delete it. `changed_code` is the error code when the claim turns out to
/// be a different one.
fn retire_claim(
    coordination_dir: &Path,
    expected: impl Fn(&ClaimStatus) -> bool,
    changed_code: ErrorCode,
    done: &str,
) -> Result<(), Retire> {
    let claim_dir = coordination_dir.join(CLAIM_DIR);
    let moved = match move_aside(&claim_dir, coordination_dir, CLAIM_TOMBSTONE_PREFIX, "claim folder") {
        Ok(m) => m,
        Err(e) if e.code == ErrorCode::WriteOutcomeUnknown => return Err(Retire::Lost(e)),
        Err(e) => return Err(Retire::Unchanged(e)),
    };
    match moved {
        MovedAside::Moved(tomb) => {
            let still_expected = matches!(status_at(&tomb), Ok(s) if expected(&s));
            if !still_expected {
                let error = match move_back(&tomb, &claim_dir) {
                    Ok(()) => LwError::new(
                        changed_code,
                        format!("the claim changed while it was being {done}, so it was left in place"),
                    ),
                    Err(e) => {
                        let mut err = fsx::map_io_error(
                            ErrorCode::RecoveryRequired,
                            &format!(
                                "the claim changed while it was being {done} and couldn't be put back, it's now at {}",
                                tomb.display()
                            ),
                            &e,
                        );
                        err.code = ErrorCode::RecoveryRequired;
                        err
                    }
                };
                return Err(Retire::Lost(error));
            }
            if let Err(e) = fsx::sync_dir(coordination_dir) {
                tracing::warn!(
                    dir = %path_tag(coordination_dir),
                    error = ?e.kind(),
                    "couldn't flush the coordination folder after a claim was {done}"
                );
            }
            if let Err(e) = remove_tree_retrying(&tomb) {
                tracing::warn!(
                    dir = %path_tag(coordination_dir),
                    tombstone = %tomb.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    code = %e.code,
                    detail = %e.message,
                    "the claim was {done} but its tombstone couldn't be deleted"
                );
            }
            Ok(())
        }
        MovedAside::SourceGone => Err(Retire::Lost(LwError::new(
            changed_code,
            format!("the claim disappeared while it was being {done}, someone else cleared it"),
        ))),
        MovedAside::Unsupported => {
            // Delete in place. The claim folder goes last, so the claim counts as held
            // (Incomplete at worst) until the very end.
            let current = status_at(&claim_dir).map_err(Retire::Unchanged)?;
            if !expected(&current) {
                return Err(Retire::Lost(LwError::new(
                    changed_code,
                    format!("the claim changed while it was being {done}, so it was left in place"),
                )));
            }
            remove_tree_retrying(&claim_dir).map_err(|e| {
                Retire::Lost(LwError::new(
                    e.code,
                    format!("the claim couldn't be {done} in place and may be left incomplete: {}", e.message),
                ))
            })
        }
    }
}

/// Clear a stale claim left by a crashed or disconnected client. Guided recovery only.
///
/// Callers must first have the user confirm that the old session is closed on every
/// device that may use the item (no device still shows its unlocked drive or folder),
/// and should suggest a backup of the package first. Clearing a claim that's still in use
/// can let 2 devices write the same vault at once. The caller records the clearing in its
/// journal as a `clearStaleClaim` operation.
///
/// `observed` is the status the user was shown (from [`inspect`]). The claim is re-read,
/// and if it differs in any way (a different token or record, a different unreadable
/// content, or now free) this returns `ITEM_BUSY` and changes nothing. Otherwise the claim
/// folder is moved to a tombstone, checked once more and deleted, as in [`release`].
/// Observed and current both [`ClaimStatus::Free`]: `Ok(())`, nothing to do.
///
/// There's no automatic expiry anywhere in this crate. Only this explicit call removes a
/// claim the caller doesn't hold.
pub fn clear_stale(coordination_dir: &Path, observed: &ClaimStatus) -> LwResult<()> {
    let current = inspect(coordination_dir)?;
    if !same_claim(observed, &current) {
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "the claim changed since it was inspected, nothing was cleared. It now reads: {}",
                current.describe()
            ),
        ));
    }
    if current.is_free() {
        return Ok(());
    }
    retire_claim(coordination_dir, |s| same_claim(observed, s), ErrorCode::ItemBusy, "cleared")
        .map_err(Retire::into_error)
}

/// Diagnostic heartbeat written inside the claim folder. Never used for takeover or expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Heartbeat {
    pub schema_version: u32,
    /// Token of the claim the heartbeat belongs to.
    pub token: ClaimToken,
    pub app_version: String,
    /// Seconds since the Unix epoch. For people reading it only.
    pub updated_at_unix: u64,
}

/// Write `claim/heartbeat.json` with an atomic durable replace, after checking the claim
/// is still held ([`verify_held`]). Diagnostic only: it helps people see when the holder
/// was last alive. Nothing in Lockwell takes over or expires a claim because a heartbeat
/// stopped.
pub fn touch_heartbeat(claim: &HeldClaim) -> LwResult<()> {
    verify_held(claim)?;
    let beat = Heartbeat {
        schema_version: CLAIM_SCHEMA_VERSION,
        token: claim.info.token.clone(),
        app_version: APP_VERSION.to_owned(),
        updated_at_unix: now_unix(),
    };
    let bytes = to_pretty_json(&beat)?;
    let path = claim.claim_dir().join(HEARTBEAT_FILE);
    fsx::replace_file_durable(&path, &bytes, claim.write_op).map_err(|e| io_fail("can't write the claim heartbeat", &e))
}

/// Remove `claim/heartbeat.json` of a claim this device keeps although it stopped using the
/// item: its session ended without a clean lock, and the guided stale claim recovery decides.
/// That recovery refuses while a heartbeat is recent, so a heartbeat left behind would point
/// at a device that's still using the item. Checks the claim is still held ([`verify_held`])
/// first. No heartbeat is fine. Never follows a link.
pub fn remove_heartbeat(claim: &HeldClaim) -> LwResult<()> {
    verify_held(claim)?;
    match remove_file_retrying(&claim.claim_dir().join(HEARTBEAT_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if not_found(&e) => Ok(()),
        Err(e) => Err(io_fail("can't remove the claim heartbeat", &e)),
    }
}

/// Read `claim/heartbeat.json` for diagnostics. `Ok(None)` when there's no claim or no
/// heartbeat. Malformed or oversized content gives `RECOVERY_REQUIRED`, a link
/// `PATH_UNSAFE`.
pub fn read_heartbeat(coordination_dir: &Path) -> LwResult<Option<Heartbeat>> {
    if !real_dir_exists(coordination_dir, "coordination folder")? {
        return Ok(None);
    }
    let claim_dir = coordination_dir.join(CLAIM_DIR);
    if !real_dir_exists(&claim_dir, "claim folder")? {
        return Ok(None);
    }
    let path = claim_dir.join(HEARTBEAT_FILE);
    let bad = |why: String| LwError::new(ErrorCode::RecoveryRequired, format!("the claim heartbeat {why}"));
    match read_bounded(&path, CLAIM_MAX_BYTES) {
        Ok(Bounded::Fits(bytes)) => {
            let beat: Heartbeat = serde_json::from_slice(&bytes)
                .map_err(|e| bad(format!("isn't valid: {}", sanitize(&e.to_string()))))?;
            if beat.schema_version != CLAIM_SCHEMA_VERSION {
                return Err(bad(format!("has unsupported schema version {}", beat.schema_version)));
            }
            validate_app_version(&beat.app_version).map_err(|r| bad(format!("isn't valid: {r}")))?;
            Ok(Some(beat))
        }
        Ok(Bounded::TooLarge(_)) => Err(bad(format!("is larger than {} KiB", CLAIM_MAX_BYTES / 1024))),
        Err(e) if not_found(&e) => Ok(None),
        Err(e) => Err(io_fail("can't read the claim heartbeat", &e)),
    }
}

/// Prefix of the probe file [`heartbeat_age_on_share`] and [`claim_ages_on_share`] write to
/// the coordination folder for a moment: `clock-probe-<32 hex>`. It holds nothing, and a
/// leftover is safe to delete.
pub const CLOCK_PROBE_PREFIX: &str = "clock-probe-";

/// How long ago the share wrote the heartbeat of the claim with `token`, in seconds by the
/// share's own clock. Negative when the heartbeat's time is after the probe's.
///
/// Compares the modification time of `claim/heartbeat.json` with that of a small probe file
/// this call writes to the coordination folder and removes again ([`CLOCK_PROBE_PREFIX`]).
/// Both times come from the same place, so neither this computer's clock nor the claim
/// holder's counts, as long as the storage sets file times itself (local disks do, and so do
/// SMB servers for an ordinary write). `Ok(None)` when there's no readable heartbeat of this
/// claim, or the storage reports no file times. A probe that can't be written or read is an
/// error. One that can't be removed again is logged and left: it holds nothing.
pub fn heartbeat_age_on_share(coordination_dir: &Path, token: &ClaimToken) -> LwResult<Option<i64>> {
    if !matches!(read_heartbeat(coordination_dir), Ok(Some(beat)) if beat.token.ct_eq(token)) {
        return Ok(None);
    }
    let Some(beat_time) = modified(&coordination_dir.join(CLAIM_DIR).join(HEARTBEAT_FILE))? else {
        return Ok(None);
    };
    Ok(probe_time(coordination_dir)?.map(|probe| seconds_since(probe, beat_time)))
}

/// How long ago, in seconds by the share's own clock, each part of the claim folder was last
/// written: the folder itself, `claim.json` and `heartbeat.json`, whoever wrote them, each
/// compared with the same probe file as in [`heartbeat_age_on_share`]. It tells a claim that
/// was just taken (or is still being written) from one left behind long ago, also when its
/// record can't be read.
///
/// Each time comes back on its own, so the caller judges each one: a time far in the future
/// (a clock that was wrong when it was written) never hides another that's recent. Empty when
/// there's no claim folder or the storage reports no file times.
pub fn claim_ages_on_share(coordination_dir: &Path) -> LwResult<Vec<i64>> {
    let claim_dir = coordination_dir.join(CLAIM_DIR);
    let mut times = Vec::new();
    for path in [claim_dir.clone(), claim_dir.join(CLAIM_FILE), claim_dir.join(HEARTBEAT_FILE)] {
        if let Some(time) = modified(&path)? {
            times.push(time);
        }
    }
    if times.is_empty() {
        return Ok(Vec::new());
    }
    let Some(probe) = probe_time(coordination_dir)? else {
        return Ok(Vec::new());
    };
    Ok(times.into_iter().map(|time| seconds_since(probe, time)).collect())
}

/// How long ago, in seconds by the share's own clock, the operation marker in
/// `coordination_dir` was last written, measured as in [`claim_ages_on_share`]. An operation
/// writes it at every phase. `None` when there's no marker or the storage reports no times.
pub fn marker_age_on_share(coordination_dir: &Path) -> LwResult<Option<i64>> {
    let Some(time) = modified(&coordination_dir.join(lockwell_core::layout::TXN_MARKER_FILE))? else {
        return Ok(None);
    };
    Ok(probe_time(coordination_dir)?.map(|probe| seconds_since(probe, time)))
}

/// The modification time of `path`, read without following a link. `None` when nothing is
/// there or the storage reports no time.
fn modified(path: &Path) -> LwResult<Option<std::time::SystemTime>> {
    match fsx::lstat(path) {
        Ok(info) => Ok(info.modified),
        Err(e) if not_found(&e) => Ok(None),
        Err(e) => Err(io_fail(&format!("can't read the time of {}", path.display()), &e)),
    }
}

/// The modification time of a probe file written to `coordination_dir` just now and removed
/// again: the share's clock. `None` when the storage reports no file times.
fn probe_time(coordination_dir: &Path) -> LwResult<Option<std::time::SystemTime>> {
    let probe = coordination_dir.join(format!("{CLOCK_PROBE_PREFIX}{}", random_hex()?));
    fsx::write_new_file_durable(&probe, b"Lockwell clock probe. Safe to delete.\n")
        .map_err(|e| write_fail("can't write a clock probe to the coordination folder", &e))?;
    let probe_time = fsx::lstat(&probe);
    if let Err(e) = remove_file_retrying(&probe) {
        tracing::warn!(
            dir = %path_tag(coordination_dir),
            error = ?e.kind(),
            "a clock probe couldn't be removed from the coordination folder"
        );
    }
    Ok(probe_time.map_err(|e| io_fail("can't read the time of a clock probe", &e))?.modified)
}

/// Seconds from `time` to `probe`, both by the share's clock. Negative when `time` is later.
fn seconds_since(probe: std::time::SystemTime, time: std::time::SystemTime) -> i64 {
    let seconds = |d: std::time::Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    match probe.duration_since(time) {
        Ok(age) => seconds(age),
        Err(ahead) => -seconds(ahead.duration()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn coord() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let c = t.path().join("coordination");
        (t, c)
    }

    /// A claim object whose token was never written anywhere.
    fn forged(coordination_dir: &Path) -> HeldClaim {
        HeldClaim {
            coordination_dir: coordination_dir.to_path_buf(),
            info: ClaimInfo::fresh(ClaimPurpose::Session, ClaimIds::default(), None),
            write_op: OperationId::new_random(),
            volume: None,
        }
    }

    #[test]
    fn a_changed_volume_id_keeps_the_claim_uncertain_until_storage_is_visible() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("share");
        let data_root = share.join(RESERVED_DATA_DIR);
        fs::create_dir(&share).unwrap();
        let mut claim = forged(&data_root.join("package/coordination"));
        let local_volume = volume_of(&share).expect("temporary storage reports its volume");
        claim.volume = Some(local_volume ^ 1);

        assert_eq!(verify_held(&claim).unwrap_err().code, ErrorCode::NetworkUnavailable);
        fs::create_dir(&data_root).unwrap();
        assert_eq!(verify_held(&claim).unwrap_err().code, ErrorCode::RecoveryRequired);
    }

    #[test]
    fn release_with_a_forged_token_is_refused_and_the_claim_stays() {
        let (_t, c) = coord();
        let real = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), Some("Laptop")).unwrap();
        let before = fs::read(c.join(CLAIM_DIR).join(CLAIM_FILE)).unwrap();

        let fake = forged(&c);
        assert!(!fake.token().ct_eq(real.token()));
        assert_eq!(verify_held(&fake).unwrap_err().code, ErrorCode::RecoveryRequired);
        let failed = try_release(fake).unwrap_err();
        assert_eq!(failed.error.code, ErrorCode::RecoveryRequired);
        assert!(failed.claim.is_none(), "a claim that isn't ours is never handed back");

        assert_eq!(fs::read(c.join(CLAIM_DIR).join(CLAIM_FILE)).unwrap(), before);
        assert_eq!(crate::tests_support::names(&c), vec!["claim".to_owned()]);
        verify_held(&real).unwrap();
        release(real).unwrap();
        assert_eq!(inspect(&c).unwrap(), ClaimStatus::Free);
    }

    #[test]
    fn failed_record_write_removes_the_empty_claim_folder() {
        let (_t, c) = coord();
        let err = acquire_with(&c, ClaimPurpose::Maintenance, ClaimIds::default(), None, |_, _| {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        })
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InsufficientSpace);
        assert!(err.message.contains("removed again"), "{}", err.message);
        assert!(!c.join(CLAIM_DIR).exists());
        assert_eq!(inspect(&c).unwrap(), ClaimStatus::Free);
    }

    #[test]
    fn failed_record_write_leaves_a_non_empty_claim_folder() {
        let (_t, c) = coord();
        let err = acquire_with(&c, ClaimPurpose::Session, ClaimIds::default(), None, |path, bytes| {
            fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
            Err(io::Error::from(io::ErrorKind::TimedOut))
        })
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert!(err.message.contains("left in place"), "{}", err.message);
        assert!(matches!(inspect(&c).unwrap(), ClaimStatus::Unreadable(_)));
    }

    #[test]
    fn record_written_by_someone_else_first_is_left_alone() {
        let (_t, c) = coord();
        let theirs = ClaimInfo::fresh(ClaimPurpose::Session, ClaimIds::default(), Some("Them")).to_json().unwrap();
        let err = acquire_with(&c, ClaimPurpose::Session, ClaimIds::default(), None, |path, bytes| {
            fs::write(path, &theirs).unwrap();
            fsx::write_new_file_durable(path, bytes)
        })
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ItemBusy);
        assert_eq!(fs::read(c.join(CLAIM_DIR).join(CLAIM_FILE)).unwrap(), theirs);
        assert!(matches!(inspect(&c).unwrap(), ClaimStatus::Held(i) if i.device_label.as_deref() == Some("Them")));
    }

    #[test]
    fn invalid_device_label_touches_nothing() {
        let (_t, c) = coord();
        let err = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), Some("bad\nlabel")).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert!(!c.exists());
    }

    #[test]
    fn same_claim_rules() {
        let a = ClaimInfo::fresh(ClaimPurpose::Session, ClaimIds::default(), None);
        let mut b = a.clone();
        b.token = ClaimToken::new_random();
        let mut c = a.clone();
        c.device_label = Some("Other".into());
        assert!(same_claim(&ClaimStatus::Held(a.clone()), &ClaimStatus::Held(a.clone())));
        assert!(!same_claim(&ClaimStatus::Held(a.clone()), &ClaimStatus::Held(b)));
        assert!(!same_claim(&ClaimStatus::Held(a.clone()), &ClaimStatus::Held(c)));
        assert!(!same_claim(&ClaimStatus::Held(a), &ClaimStatus::Free));
        assert!(same_claim(&ClaimStatus::Incomplete, &ClaimStatus::Incomplete));
        assert!(!same_claim(&ClaimStatus::Incomplete, &ClaimStatus::Free));
        assert!(same_claim(&ClaimStatus::Unreadable("x".into()), &ClaimStatus::Unreadable("x".into())));
        assert!(!same_claim(&ClaimStatus::Unreadable("x".into()), &ClaimStatus::Unreadable("y".into())));
    }

    /// A share that can't be reached fails with a `NotFound` kind on Windows. Losing the
    /// network must not look like a cleared claim: the holder keeps its claim so it can
    /// release it after reconnecting, instead of needing guided recovery.
    #[cfg(windows)]
    #[test]
    fn unreachable_storage_doesnt_look_like_a_lost_claim() {
        let share = format!(r"\\localhost\lockwell-unreachable-{}", OperationId::new_random());
        let c = PathBuf::from(share).join("coordination");
        match fs::symlink_metadata(&c) {
            Err(e) if lockwell_core::error::is_network_error(&e) => {}
            other => {
                println!("SKIPPED: the unreachable share didn't fail as a network error here ({other:?})");
                return;
            }
        }
        let held = forged(&c);
        assert_eq!(verify_held(&held).unwrap_err().code, ErrorCode::NetworkUnavailable);
        let failed = try_release(held).unwrap_err();
        assert_eq!(failed.error.code, ErrorCode::NetworkUnavailable);
        assert!(failed.claim.is_some(), "the claim must be handed back for a later retry");
    }

    /// `<share>/.lockwell-data/<package>/coordination` with a claim taken in it.
    fn package_claim() -> (tempfile::TempDir, PathBuf, HeldClaim) {
        let t = tempfile::tempdir().unwrap();
        let share = t.path().join("share");
        let c = share.join(RESERVED_DATA_DIR).join("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd").join("coordination");
        fs::create_dir_all(c.parent().unwrap()).unwrap();
        let held = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), None).unwrap();
        (t, share, held)
    }

    /// On macOS and Linux a share that went away makes every path under it "not found", as
    /// if its folders were removed. The holder must keep its claim (`NETWORK_UNAVAILABLE`)
    /// and retry, not take it for lost.
    #[test]
    fn a_share_that_went_away_isnt_a_lost_claim() {
        let (_t, share, mut held) = package_claim();
        let coordination = held.coordination_dir().to_path_buf();
        // The share's folders vanish, and what's left above them is on another volume (the
        // local disk an unmounted share was mounted on).
        fs::remove_dir_all(&share).unwrap();
        held.volume = Some(held.volume.map_or(1, |volume| volume.wrapping_add(1)));
        let error = verify_held(&held).unwrap_err();
        assert_eq!(error.code, ErrorCode::NetworkUnavailable, "{error}");
        assert!(error.message.contains("can't be reached"), "{error}");
        let failed = try_release(held).unwrap_err();
        assert_eq!(failed.error.code, ErrorCode::NetworkUnavailable);
        let mut held = failed.claim.expect("the claim is handed back for a later retry");

        // The share is back: the claim is there and still this device's.
        fs::create_dir_all(coordination.parent().unwrap()).unwrap();
        let back = acquire(&coordination, ClaimPurpose::Session, ClaimIds::default(), None).unwrap();
        assert_eq!(verify_held(&held).unwrap_err().code, ErrorCode::RecoveryRequired, "another token now");
        release(back).unwrap();

        // Without volumes, the launcher's folder decides.
        held.volume = None;
        fs::remove_dir_all(coordination.parent().unwrap()).unwrap();
        let error = verify_held(&held).unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::RecoveryRequired,
            "the package folder is gone, the launcher's isn't: {error}"
        );
        fs::remove_dir_all(&share).unwrap();
        let error = verify_held(&held).unwrap_err();
        assert_eq!(error.code, ErrorCode::NetworkUnavailable, "the launcher's folder is gone too: {error}");
    }

    /// Folders removed on storage that's still there: the claim is lost.
    #[test]
    fn removed_folders_on_reachable_storage_are_a_lost_claim() {
        let (_t, share, held) = package_claim();
        let coordination = held.coordination_dir().to_path_buf();
        fs::remove_dir_all(&coordination).unwrap();
        let error = verify_held(&held).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains("coordination folder is gone"), "{error}");
        // The whole item's folder, on the same volume.
        fs::remove_dir_all(&share).unwrap();
        let error = verify_held(&held).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains("item's folder is gone"), "{error}");
        assert!(try_release(held).unwrap_err().claim.is_none());
    }

    /// The heartbeat's age by the share's clock: the heartbeat file's time against that of a
    /// probe written just then, whatever time the holder wrote into the heartbeat.
    #[test]
    fn heartbeat_age_is_taken_by_the_shares_clock() {
        let (_t, c) = coord();
        let held = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), None).unwrap();
        assert_eq!(heartbeat_age_on_share(&c, held.token()).unwrap(), None, "no heartbeat yet");
        touch_heartbeat(&held).unwrap();
        let age = heartbeat_age_on_share(&c, held.token()).unwrap().unwrap();
        assert!((-5..5).contains(&age), "{age}");
        assert_eq!(heartbeat_age_on_share(&c, &ClaimToken::new_random()).unwrap(), None, "another claim's");

        let path = c.join(CLAIM_DIR).join(HEARTBEAT_FILE);
        let an_hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options().write(true).open(&path).unwrap().set_modified(an_hour_ago).unwrap();
        let age = heartbeat_age_on_share(&c, held.token()).unwrap().unwrap();
        assert!((3590..3700).contains(&age), "{age}");
        assert_eq!(crate::tests_support::names(&c), vec!["claim".to_owned()], "the probe was removed");
        release(held).unwrap();
    }

    /// Each time in the claim folder comes back on its own: one written by a clock an hour
    /// ahead doesn't hide the record written just now.
    #[test]
    fn claim_ages_are_taken_one_by_one() {
        let (_t, c) = coord();
        assert!(claim_ages_on_share(&c).unwrap().is_empty(), "no claim folder");
        let held = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), None).unwrap();
        touch_heartbeat(&held).unwrap();
        let claim_dir = c.join(CLAIM_DIR);
        let an_hour = std::time::Duration::from_secs(3600);
        let set = |path: &Path, time: std::time::SystemTime| {
            let mut options = fs::OpenOptions::new();
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_WRITE_ATTRIBUTES, and FILE_FLAG_BACKUP_SEMANTICS so a folder opens too.
                options.access_mode(0x100).custom_flags(0x0200_0000);
            }
            #[cfg(not(windows))]
            options.read(true);
            options.open(path).unwrap().set_modified(time).unwrap();
        };
        set(&claim_dir, std::time::SystemTime::now() + an_hour);
        set(&claim_dir.join(HEARTBEAT_FILE), std::time::SystemTime::now() - an_hour);
        let mut ages = claim_ages_on_share(&c).unwrap();
        ages.sort_unstable();
        assert_eq!(ages.len(), 3, "{ages:?}");
        assert!((-3700..-3590).contains(&ages[0]), "the folder, an hour ahead: {ages:?}");
        assert!((-5..5).contains(&ages[1]), "the record, just written: {ages:?}");
        assert!((3590..3700).contains(&ages[2]), "the heartbeat, an hour ago: {ages:?}");
        assert_eq!(crate::tests_support::names(&c), vec!["claim".to_owned()], "the probe was removed");
        release(held).unwrap();
    }

    #[test]
    fn held_claim_debug_hides_the_full_token() {
        let (_t, c) = coord();
        let held = acquire(&c, ClaimPurpose::Session, ClaimIds::default(), None).unwrap();
        let shown = format!("{held:?}");
        assert!(!shown.contains(&held.token().to_hex()));
        release(held).unwrap();
    }
}
