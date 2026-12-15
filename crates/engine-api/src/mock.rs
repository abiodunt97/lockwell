//! In-memory [`VaultEngine`] for fast tests of higher layers. Feature `mock`, debug builds
//! only. It isn't encryption and must never protect real data.
//!
//! What it does on disk, so path and recovery checks in other crates see realistic files:
//!
//! * `initialize` creates `vault_dir` (fails if it exists), a `d/` directory,
//!   `vault.cryptomator` (contains `MOCK` and a random vault ID) and
//!   `masterkey.cryptomator` (contains `MOCK`, a random salt and SHA-256(salt + NFC
//!   password)).
//! * The `rewrap_*` calls write, move and delete `masterkey.cryptomator.lockwell-new-<op>` and
//!   `masterkey.cryptomator.lockwell-old-<op>` exactly as protocol sections 4.8 to 4.10 say.
//!
//! File contents live in a process-global registry keyed by the vault ID read from
//! `vault.cryptomator`, not by path, so a vault directory that is renamed (staging promoted
//! to its final name) or copied keeps its contents.
//!
//! Fault injection goes through [`MockController`], which tests keep after handing the
//! engine to the code under test.
//!
//! Error codes follow the real worker for every case `tests/real_worker.rs` checks against
//! both engines (`engine_conformance_*` and `file_conformance_*`): password limits, a vault
//! opened twice (`ITEM_BUSY`), portable names and name collisions, the source root rules, the
//! rewrap retry, backup and abort rules of protocol sections 4.8 to 4.10, and the single file,
//! metadata and mount root rules of sections 4.11 and 4.14 to 4.16.
//!
//! Metadata documents are vault files like any other here too: `list_tree` reports
//! `.lockwell/item.json`. A fake mount changes nothing by itself. Tests play what a program
//! does on the mount with [`MockEngine::write_vault_file`] and [`MockEngine::remove_vault_item`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lockwell_core::layout::ENGINE_CRYPTOMATOR_V8;
use lockwell_core::{
    AccessMode, CancelToken, EngineVaultId, ErrorCode, InnerPath, LwError, LwResult, OperationId, Progress,
    ProgressPhase, ProgressSink, Secret,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::engine::{
    CloseReport, EngineCapabilities, EngineInfo, KeyFileState, MASTERKEY_FILE, METADATA_MAX_BYTES, MountActivity,
    MountInfo, MountTarget, REWRAP_BACKUP_PREFIX, REWRAP_STAGED_PREFIX, RewrapStatus, TreeEntry, TreeEntryKind,
    TreeSummary, UnmountOutcome, VAULT_CONFIG_FILE, VaultAudit, VaultEngine, VaultHandle, absolute_utf8,
    check_metadata_path, check_password, check_portable_vault_path, check_vault_path, check_volume_name,
    metadata_json_problem, next_engine_instance, portable_name_problem, rewrap_backup_name, rewrap_staged_name,
};
use crate::protocol::{PROTOCOL_VERSION, is_valid_vault_path};
use crate::worker::is_link_or_reparse;

/// Marker written into both mock key files.
pub const MOCK_MARKER: &str = "MOCK";
/// Provider name reported by a fake mount.
pub const MOCK_MOUNT_PROVIDER: &str = "MockMount";
/// Operation names accepted by the fault injection API (the protocol `op` names).
pub const MOCK_OPS: [&str; 22] = [
    "hello",
    "initialize",
    "authenticate",
    "importTree",
    "listTree",
    "exportTree",
    "importFile",
    "exportFile",
    "writeMetadata",
    "readMetadata",
    "close",
    "rewrapStage",
    "rewrapCommit",
    "rewrapFinish",
    "rewrapAbort",
    "rewrapStatus",
    "mount",
    "unmount",
    "mountActivity",
    "setReadOnly",
    "auditVault",
    "shutdown",
];

const KEY_FILE_MAX_BYTES: u64 = 64 * 1024;
/// Name ending of the worker's temporary key files (protocol section 4.10).
const KEY_TEMP_SUFFIX: &str = ".lockwell-tmp";
const MOCK_KEY_VERSION: u32 = 999;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn canonical_op(name: &str) -> &'static str {
    MOCK_OPS.iter().copied().find(|n| *n == name).unwrap_or_else(|| panic!("unknown mock operation name: {name}"))
}

// ---------------------------------------------------------------------------------------
// Registry of vault contents
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
enum Node {
    Dir { mtime_ms: Option<i64> },
    File { bytes: Arc<Vec<u8>>, mtime_ms: Option<i64> },
    Symlink,
}

type Contents = BTreeMap<String, Node>;

fn registry() -> &'static Mutex<HashMap<EngineVaultId, Contents>> {
    static REGISTRY: OnceLock<Mutex<HashMap<EngineVaultId, Contents>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_contents<T>(id: EngineVaultId, f: impl FnOnce(&mut Contents) -> T) -> LwResult<T> {
    let mut reg = lock(registry());
    match reg.get_mut(&id) {
        Some(contents) => Ok(f(contents)),
        None => Err(LwError::new(ErrorCode::PayloadMissing, "mock vault contents aren't known in this process")),
    }
}

/// Items a test hid in a vault's storage ([`MockEngine::hide_items`]), by vault ID, so they
/// survive renames of the vault folder.
fn hidden_registry() -> &'static Mutex<HashMap<EngineVaultId, u64>> {
    static HIDDEN: OnceLock<Mutex<HashMap<EngineVaultId, u64>>> = OnceLock::new();
    HIDDEN.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Paths of items a test damaged ([`MockEngine::damage_item`]), by vault ID.
fn damaged_registry() -> &'static Mutex<HashMap<EngineVaultId, std::collections::BTreeSet<String>>> {
    static DAMAGED: OnceLock<Mutex<HashMap<EngineVaultId, std::collections::BTreeSet<String>>>> = OnceLock::new();
    DAMAGED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// What reading `path` does in a vault with the damaged items `damaged`: `Ok(false)` reads it,
/// `Ok(true)` leaves it out (reported to `on_damaged` unless it's inside a damaged folder), and
/// without `on_damaged` the first damaged item fails as with the worker, naming it.
fn skip_damaged(
    damaged: &std::collections::BTreeSet<String>,
    path: &str,
    on_damaged: &mut Option<&mut dyn FnMut(String)>,
) -> LwResult<bool> {
    if damaged.iter().any(|folder| path.strip_prefix(folder.as_str()).is_some_and(|rest| rest.starts_with('/'))) {
        return Ok(true);
    }
    if !damaged.contains(path) {
        return Ok(false);
    }
    match on_damaged {
        Some(report) => {
            report(path.to_string());
            Ok(true)
        }
        None => Err(LwError::new(
            ErrorCode::VerificationFailed,
            "engine: reading a file: encrypted data failed its integrity check",
        )
        .with_entry(lockwell_core::InnerPath::new(path))),
    }
}

fn snapshot(id: EngineVaultId) -> LwResult<Contents> {
    with_contents(id, |c| c.clone())
}

// ---------------------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct MockKeyFile {
    format: String,
    version: u32,
    salt: String,
    verifier: String,
}

#[derive(Serialize, Deserialize)]
struct MockVaultConfig {
    format: String,
    jti: EngineVaultId,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("OS random number generator unavailable");
    out
}

fn verifier(salt: &[u8], password: &Secret) -> [u8; 32] {
    // NFC, like the worker. The buffer is sized up front (NFC grows UTF-8 text at most 3
    // times) so it never reallocates, and it's wiped on drop.
    let mut normalized: Zeroizing<String> = Zeroizing::new(String::with_capacity(password.len_bytes() * 3 + 4));
    normalized.extend(password.expose_str().nfc());
    let mut h = Sha256::new();
    h.update(salt);
    h.update(normalized.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn new_key_file(password: &Secret) -> Vec<u8> {
    let salt: [u8; 32] = random_bytes();
    let key = MockKeyFile {
        format: MOCK_MARKER.into(),
        version: MOCK_KEY_VERSION,
        salt: hex::encode(salt),
        verifier: hex::encode(verifier(&salt, password)),
    };
    serde_json::to_vec(&key).expect("mock key file serializes")
}

/// `Ok(true)` if `password` opens the key file bytes, `Ok(false)` if it doesn't.
fn key_accepts(bytes: &[u8], password: &Secret) -> LwResult<bool> {
    let damaged = || LwError::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, "wrong password or damaged key file");
    let key: MockKeyFile = serde_json::from_slice(bytes).map_err(|_| damaged())?;
    if key.format != MOCK_MARKER || key.version != MOCK_KEY_VERSION {
        return Err(LwError::new(ErrorCode::UnsupportedFormat, "key file isn't a mock key file of a known version"));
    }
    let salt = hex::decode(&key.salt).map_err(|_| damaged())?;
    let expected = hex::decode(&key.verifier).map_err(|_| damaged())?;
    let actual = verifier(&salt, password);
    if expected.len() != actual.len() {
        return Err(damaged());
    }
    let diff = expected.iter().zip(actual.iter()).fold(0u8, |d, (a, b)| d | (a ^ b));
    Ok(diff == 0)
}

fn read_bounded(path: &Path, what: &str) -> LwResult<Vec<u8>> {
    let file = File::open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            LwError::new(ErrorCode::PayloadMissing, format!("{what} is missing"))
        } else {
            LwError::from_io(ErrorCode::PayloadMissing, &format!("reading {what}"), &e)
        }
    })?;
    let mut bytes = Vec::new();
    file.take(KEY_FILE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| LwError::from_io(ErrorCode::PayloadMissing, &format!("reading {what}"), &e))?;
    if bytes.len() as u64 > KEY_FILE_MAX_BYTES {
        return Err(LwError::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, format!("{what} is too large")));
    }
    Ok(bytes)
}

fn write_new_file(path: &Path, bytes: &[u8], what: &str) -> LwResult<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| {
        let fallback = if e.kind() == io::ErrorKind::NotFound {
            ErrorCode::PayloadMissing
        } else {
            ErrorCode::PermissionDenied
        };
        LwError::from_io(fallback, &format!("creating {what}"), &e)
    })?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, &format!("writing {what}"), &e))
}

fn read_vault_id(vault_dir: &Path) -> LwResult<EngineVaultId> {
    let bytes = read_bounded(&vault_dir.join(VAULT_CONFIG_FILE), "vault config")?;
    let config: MockVaultConfig = serde_json::from_slice(&bytes)
        .map_err(|_| LwError::new(ErrorCode::UnsupportedFormat, "vault config isn't a mock vault config"))?;
    if config.format != MOCK_MARKER {
        return Err(LwError::new(ErrorCode::UnsupportedFormat, "vault config isn't a mock vault config"));
    }
    Ok(config.jti)
}

fn remove_if_present(path: &Path, what: &str) -> LwResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(LwError::from_io(ErrorCode::PermissionDenied, &format!("removing {what}"), &e)),
    }
}

fn read_optional(path: &Path, what: &str) -> LwResult<Option<Vec<u8>>> {
    match read_bounded(path, what) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.code == ErrorCode::PayloadMissing && !path.exists() => Ok(None),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------------------

/// Open a file for reading without following a final link where the OS allows it, then
/// check that what was opened is a regular file.
fn open_regular_no_follow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || is_link_or_reparse(&meta) {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

fn time_to_ms(t: SystemTime) -> Option<i64> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).ok(),
        Err(e) => i64::try_from(e.duration().as_millis()).ok().map(|ms| -ms),
    }
}

fn ms_to_time(ms: i64) -> SystemTime {
    if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms.unsigned_abs())
    } else {
        UNIX_EPOCH - Duration::from_millis(ms.unsigned_abs())
    }
}

fn set_dir_mtime(dir: &Path, t: SystemTime) -> io::Result<()> {
    #[cfg(windows)]
    let handle = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        OpenOptions::new().access_mode(FILE_WRITE_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(dir)?
    };
    #[cfg(not(windows))]
    let handle = File::open(dir)?;
    handle.set_modified(t)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

/// Native path of a vault path under `root`. Refuses components that would mean
/// something else on this OS.
fn native_under(root: &Path, rel: &str) -> LwResult<PathBuf> {
    let mut p = root.to_path_buf();
    for c in rel.split('/') {
        if cfg!(windows) && (c.contains('\\') || c.contains(':')) {
            return Err(LwError::new(ErrorCode::PathUnsafe, "a name in the vault isn't valid on this system"));
        }
        p.push(c);
    }
    Ok(p)
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn now_ms() -> Option<i64> {
    time_to_ms(SystemTime::now())
}

/// Index of the first folder on the way to `names`' last item that doesn't exist, or
/// `names.len() - 1` if all of them exist. Like the worker: a link on the way is
/// `PATH_UNSAFE`, a file `INVALID_SELECTION`.
fn existing_folders(c: &Contents, names: &[&str]) -> LwResult<usize> {
    for i in 0..names.len().saturating_sub(1) {
        match c.get(&names[..=i].join("/")) {
            None => return Ok(i),
            Some(Node::Symlink) => {
                return Err(LwError::new(ErrorCode::PathUnsafe, "a folder on the vault path is a link"));
            }
            Some(Node::File { .. }) => {
                return Err(LwError::new(ErrorCode::InvalidSelection, "a folder on the vault path isn't a folder"));
            }
            Some(Node::Dir { .. }) => {}
        }
    }
    Ok(names.len().saturating_sub(1))
}

/// The item at `path`, or `None` if it or a folder on the way doesn't exist.
fn item_at(c: &Contents, path: &str) -> LwResult<Option<Node>> {
    let names: Vec<&str> = path.split('/').collect();
    if existing_folders(c, &names)? < names.len() - 1 {
        return Ok(None);
    }
    Ok(c.get(path).cloned())
}

/// Adds the missing folders on the way to `names`' last item, from index `from`.
fn add_folders(c: &mut Contents, names: &[&str], from: usize) {
    for i in from..names.len().saturating_sub(1) {
        c.insert(names[..=i].join("/"), Node::Dir { mtime_ms: now_ms() });
    }
}

// ---------------------------------------------------------------------------------------
// Controller
// ---------------------------------------------------------------------------------------

struct ControlState {
    fail_before: HashMap<&'static str, VecDeque<(ErrorCode, Option<InnerPath>)>>,
    fail_after: HashMap<&'static str, VecDeque<ErrorCode>>,
    corrupt_import: Vec<String>,
    calls: HashMap<&'static str, u64>,
    fake_mount: bool,
    unmount_report: CloseReport,
    unmount_ends_mount: bool,
    failed_writes: u64,
    mount_roots: Vec<Option<String>>,
    mount_activity: MountActivity,
    exited: bool,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            fail_before: HashMap::new(),
            fail_after: HashMap::new(),
            corrupt_import: Vec::new(),
            calls: HashMap::new(),
            fake_mount: false,
            unmount_report: CloseReport::Clean,
            unmount_ends_mount: false,
            failed_writes: 0,
            mount_roots: Vec::new(),
            // No file was ever opened through a mock mount.
            mount_activity: MountActivity { open_handles: 0, idle: Duration::MAX, failed_writes: 0 },
            exited: false,
        }
    }
}

/// Shared fault injection and call counting for one or more [`MockEngine`]s.
#[derive(Clone, Default)]
pub struct MockController(Arc<Mutex<ControlState>>);

impl MockController {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next call of `op_name` (a protocol op name such as `"importTree"`) fails with
    /// `code` before doing anything. Calls queue up. Panics on an unknown name.
    pub fn fail_next(&self, op_name: &str, code: ErrorCode) {
        lock(&self.0).fail_before.entry(canonical_op(op_name)).or_default().push_back((code, None));
    }

    /// Like [`MockController::fail_next`], with the error about `entry`, a path inside the
    /// item, the way the worker names the entry of a `PATH_UNSAFE` in a tree walk.
    pub fn fail_next_about(&self, op_name: &str, code: ErrorCode, entry: &str) {
        let failure = (code, Some(InnerPath::new(entry)));
        lock(&self.0).fail_before.entry(canonical_op(op_name)).or_default().push_back(failure);
    }

    /// The next call of `op_name` does its work and then fails with `code`, like a worker
    /// whose answer was lost after the change reached storage.
    pub fn fail_next_after_effect(&self, op_name: &str, code: ErrorCode) {
        lock(&self.0).fail_after.entry(canonical_op(op_name)).or_default().push_back(code);
    }

    /// When the next import (`import_tree` or `import_file`) copies the file at vault path
    /// `path` (`/` separated, NFC), the vault stores different bytes than the ones reported in
    /// its entry. Simulates a copy that verification must catch.
    pub fn corrupt_next_import_file(&self, path: &str) {
        lock(&self.0).corrupt_import.push(path.to_string());
    }

    /// How many times `op_name` was called, failed calls included.
    pub fn calls(&self, op_name: &str) -> u64 {
        lock(&self.0).calls.get(canonical_op(op_name)).copied().unwrap_or(0)
    }

    /// Calls of every operation together.
    pub fn total_calls(&self) -> u64 {
        lock(&self.0).calls.values().sum()
    }

    /// Let `mount` succeed without mounting anything.
    pub fn enable_fake_mount(&self, enabled: bool) {
        lock(&self.0).fake_mount = enabled;
    }

    /// Result of every following `unmount` (default [`CloseReport::Clean`]).
    pub fn set_unmount_report(&self, report: CloseReport) {
        lock(&self.0).unmount_report = report;
    }

    /// With `true`, an `unmount` that isn't clean ends the mount anyway, like a worker whose
    /// mount went away while it couldn't confirm the write state: the answer says the mount is
    /// gone, and every later unmount of the handle answers the same report (default false).
    pub fn set_unmount_ends_mount(&self, ends: bool) {
        lock(&self.0).unmount_ends_mount = ends;
    }

    /// Files whose changes failed to reach storage, as every following `unmount` and
    /// `mount_activity` reports them (default 0).
    pub fn set_failed_writes(&self, count: u64) {
        lock(&self.0).failed_writes = count;
    }

    /// Act like a worker whose process exited: `has_exited` says so, and `unmount` and
    /// `shutdown` fail.
    pub fn set_exited(&self, exited: bool) {
        lock(&self.0).exited = exited;
    }

    /// What every following `mount_activity` reports (default: nothing open, no activity
    /// ever).
    pub fn set_mount_activity(&self, activity: MountActivity) {
        lock(&self.0).mount_activity = activity;
    }

    /// The root of every successful fake mount so far, in order: `None` for a whole vault.
    pub fn mount_roots(&self) -> Vec<Option<String>> {
        lock(&self.0).mount_roots.clone()
    }

    fn enter(&self, op: &'static str) -> LwResult<()> {
        let mut st = lock(&self.0);
        *st.calls.entry(op).or_default() += 1;
        match st.fail_before.get_mut(op).and_then(VecDeque::pop_front) {
            Some((code, None)) => Err(LwError::new(code, format!("mock: injected failure in {op}"))),
            Some((code, Some(entry))) => {
                Err(LwError::new(code, format!("mock: injected failure in {op}")).with_entry(entry))
            }
            None => Ok(()),
        }
    }

    fn leave<T>(&self, op: &'static str, result: LwResult<T>) -> LwResult<T> {
        let value = result?;
        match lock(&self.0).fail_after.get_mut(op).and_then(VecDeque::pop_front) {
            Some(code) => Err(LwError::new(code, format!("mock: injected failure after {op} took effect"))),
            None => Ok(value),
        }
    }

    fn take_corruption(&self, path: &str) -> bool {
        let mut st = lock(&self.0);
        match st.corrupt_import.iter().position(|p| p == path) {
            Some(i) => {
                st.corrupt_import.remove(i);
                true
            }
            None => false,
        }
    }

    fn fake_mount(&self) -> bool {
        lock(&self.0).fake_mount
    }

    fn unmount_report(&self) -> CloseReport {
        lock(&self.0).unmount_report
    }

    fn unmount_ends_mount(&self) -> bool {
        lock(&self.0).unmount_ends_mount
    }

    fn failed_writes(&self) -> u64 {
        lock(&self.0).failed_writes
    }

    fn mount_activity(&self) -> MountActivity {
        lock(&self.0).mount_activity
    }

    fn exited(&self) -> bool {
        lock(&self.0).exited
    }
}

// ---------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------

/// The in-memory engine. See the module documentation.
pub struct MockEngine {
    ctl: MockController,
    instance: u64,
    /// Open handles: vault ID and the vault directory they were opened from.
    open: HashMap<String, (EngineVaultId, PathBuf)>,
    mounted: HashSet<String>,
    /// Handles whose mount ended without a clean answer: they never answer clean again.
    write_state_unknown: HashMap<String, CloseReport>,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEngine {
    pub fn new() -> Self {
        Self::with_controller(MockController::new())
    }

    /// An engine sharing `ctl` with other engines, for code that starts a new engine per
    /// operation.
    pub fn with_controller(ctl: MockController) -> Self {
        Self {
            ctl,
            instance: next_engine_instance(),
            open: HashMap::new(),
            mounted: HashSet::new(),
            write_state_unknown: HashMap::new(),
        }
    }

    /// The fault injection handle. Keep a clone before moving the engine into code under test.
    pub fn controller(&self) -> MockController {
        self.ctl.clone()
    }

    /// Same as [`MockController::fail_next`].
    pub fn fail_next(&self, op_name: &str, code: ErrorCode) {
        self.ctl.fail_next(op_name, code);
    }

    /// Same as [`MockController::corrupt_next_import_file`].
    pub fn corrupt_next_import_file(&self, path: &str) {
        self.ctl.corrupt_next_import_file(path);
    }

    /// Same as [`MockController::calls`].
    pub fn calls(&self, op_name: &str) -> u64 {
        self.ctl.calls(op_name)
    }

    /// Bytes stored for vault path `path` in the mock vault at `vault_dir`, if it's a file.
    pub fn stored_file(vault_dir: &Path, path: &str) -> Option<Vec<u8>> {
        let id = read_vault_id(vault_dir).ok()?;
        match with_contents(id, |c| c.get(path).cloned()).ok()?? {
            Node::File { bytes, .. } => Some(bytes.as_ref().clone()),
            _ => None,
        }
    }

    /// Make the mock vault at `vault_dir` hold `count` items in its storage that no listing
    /// shows, like names that don't decrypt or damaged folder records in a real vault.
    /// `audit_vault` reports them. Listings and exports leave them out, as the real engine
    /// does. Panics if `vault_dir` isn't a mock vault.
    pub fn hide_items(vault_dir: &Path, count: u64) {
        let id = read_vault_id(vault_dir).expect("a mock vault");
        lock(hidden_registry()).insert(id, count);
    }

    /// Damage the file or folder at `path` in the mock vault at `vault_dir`, as a broken disk or
    /// a bad sync does: its content doesn't decrypt any more. Panics if `vault_dir` isn't a
    /// mock vault.
    pub fn damage_item(vault_dir: &Path, path: &str) {
        let id = read_vault_id(vault_dir).expect("a mock vault");
        lock(damaged_registry()).entry(id).or_default().insert(path.to_string());
    }

    /// Put a symbolic link entry into an open vault, as a vault made by another client
    /// could contain. `list_tree` reports it, `export_tree` stops on it with `PATH_UNSAFE`.
    pub fn add_vault_symlink(&self, vault: &VaultHandle, path: &str) -> LwResult<()> {
        if !is_valid_vault_path(path) {
            return Err(LwError::new(ErrorCode::PathUnsafe, "invalid vault path"));
        }
        let id = self.vault_id(vault)?;
        with_contents(id, |c| {
            c.insert(path.to_string(), Node::Symlink);
        })
    }

    /// Write a file into an open vault at vault path `path`, as a program does through the
    /// mount: missing folders are added and an existing file is replaced (an editor's save,
    /// a sidecar file next to the document). A link or file on the way, a folder at `path` or
    /// a path outside the grammar is refused.
    pub fn write_vault_file(&self, vault: &VaultHandle, path: &str, bytes: &[u8]) -> LwResult<()> {
        check_vault_path(path, "the vault path")?;
        let id = self.vault_id(vault)?;
        let names: Vec<&str> = path.split('/').collect();
        with_contents(id, |c| {
            let first_missing = existing_folders(c, &names)?;
            if matches!(c.get(path), Some(Node::Dir { .. } | Node::Symlink)) {
                return Err(LwError::new(ErrorCode::InvalidSelection, "the vault path isn't a file"));
            }
            add_folders(c, &names, first_missing);
            c.insert(path.to_string(), Node::File { bytes: Arc::new(bytes.to_vec()), mtime_ms: now_ms() });
            Ok(())
        })?
    }

    /// Remove a file, link or empty folder from an open vault, as a program does through the
    /// mount. `PAYLOAD_MISSING` if there is nothing, `DESTINATION_EXISTS` for a folder that
    /// isn't empty.
    pub fn remove_vault_item(&self, vault: &VaultHandle, path: &str) -> LwResult<()> {
        check_vault_path(path, "the vault path")?;
        let id = self.vault_id(vault)?;
        with_contents(id, |c| {
            if c.get(path).is_none() {
                return Err(LwError::new(ErrorCode::PayloadMissing, "nothing at that vault path"));
            }
            let prefix = format!("{path}/");
            if c.keys().any(|k| k.starts_with(&prefix)) {
                return Err(LwError::new(ErrorCode::DestinationExists, "the folder isn't empty"));
            }
            c.remove(path);
            Ok(())
        })?
    }

    fn vault_id(&self, vault: &VaultHandle) -> LwResult<EngineVaultId> {
        vault.check_owner(self.instance)?;
        self.open
            .get(vault.wire())
            .map(|(id, _)| *id)
            .ok_or_else(|| LwError::internal("engine: unknown or closed vault handle"))
    }

    fn do_initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId> {
        absolute_utf8(vault_dir, "vault directory")?;
        check_password(password)?;
        fs::create_dir(vault_dir).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => {
                LwError::new(ErrorCode::DestinationExists, "vault directory already exists")
            }
            io::ErrorKind::NotFound => {
                LwError::new(ErrorCode::InvalidSelection, "the vault directory's parent doesn't exist")
            }
            _ => LwError::from_io(ErrorCode::PermissionDenied, "creating the vault directory", &e),
        })?;
        let id = EngineVaultId::new_random();
        let config = serde_json::to_vec(&MockVaultConfig { format: MOCK_MARKER.into(), jti: id })
            .map_err(|_| LwError::internal("mock vault config doesn't serialize"))?;
        write_new_file(&vault_dir.join(VAULT_CONFIG_FILE), &config, "vault config")?;
        write_new_file(&vault_dir.join(MASTERKEY_FILE), &new_key_file(password), "key file")?;
        fs::create_dir(vault_dir.join("d"))
            .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "creating the vault data directory", &e))?;
        lock(registry()).insert(id, Contents::new());
        Ok(id)
    }

    fn do_authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle> {
        absolute_utf8(vault_dir, "vault directory")?;
        check_password(password)?;
        let key = read_bounded(&vault_dir.join(MASTERKEY_FILE), "key file")?;
        let id = read_vault_id(vault_dir)?;
        if !key_accepts(&key, password)? {
            return Err(LwError::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, "wrong password or damaged key file"));
        }
        with_contents(id, |_| ())?;
        // Like the worker (cryptofs opens a vault path once per process).
        if self.open.values().any(|(_, dir)| dir == vault_dir) {
            return Err(LwError::new(ErrorCode::ItemBusy, "vault is already open in this engine"));
        }
        let wire = hex::encode(random_bytes::<16>());
        self.open.insert(wire.clone(), (id, vault_dir.to_path_buf()));
        Ok(VaultHandle::new(wire, id, self.instance))
    }

    fn do_import(
        &mut self,
        vault: &VaultHandle,
        source_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let id = self.vault_id(vault)?;
        absolute_utf8(source_root, "source folder")?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "handle is mounted"));
        }
        let root_meta = fs::symlink_metadata(source_root).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                LwError::new(ErrorCode::InvalidSelection, "the source folder doesn't exist")
            } else {
                LwError::from_io(ErrorCode::PermissionDenied, "reading the source folder", &e)
            }
        })?;
        if is_link_or_reparse(&root_meta) {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the source is a link, junction or reparse point"));
        }
        if !root_meta.is_dir() {
            return Err(LwError::new(ErrorCode::InvalidSelection, "the source isn't a folder"));
        }
        if !with_contents(id, |c| c.is_empty())? {
            return Err(LwError::new(ErrorCode::DestinationExists, "the vault isn't empty"));
        }

        let mut summary = TreeSummary::default();
        let mut pending: Vec<(PathBuf, String)> = vec![(source_root.to_path_buf(), String::new())];
        while let Some((dir, rel_dir)) = pending.pop() {
            cancel.check()?;
            let mut names = Vec::new();
            let listing = fs::read_dir(&dir)
                .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "listing a source folder", &e))?;
            for item in listing {
                let item =
                    item.map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "listing a source folder", &e))?;
                names.push(item.file_name());
            }
            names.sort();
            // Like the worker: every name in a folder is checked before any of it is copied.
            let mut checked = Vec::with_capacity(names.len());
            let mut keys: HashSet<String> = HashSet::new();
            for name in names {
                let text = name
                    .to_str()
                    .ok_or_else(|| LwError::new(ErrorCode::PathUnsafe, "a name in the source isn't valid Unicode"))?;
                let nfc: String = text.nfc().collect();
                if let Some(problem) = portable_name_problem(&nfc) {
                    return Err(LwError::new(ErrorCode::PathUnsafe, problem));
                }
                if !keys.insert(nfc.to_lowercase()) {
                    return Err(LwError::new(
                        ErrorCode::PathUnsafe,
                        "two names in one folder differ only in letter case or Unicode form",
                    ));
                }
                checked.push((name, nfc));
            }
            let mut subdirs = Vec::new();
            for (name, nfc) in checked {
                let rel = join_rel(&rel_dir, &nfc);
                debug_assert!(is_valid_vault_path(&rel));
                cancel.check()?;
                let path = dir.join(&name);
                let meta = fs::symlink_metadata(&path)
                    .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "reading a source item", &e))?;
                if is_link_or_reparse(&meta) {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "the source contains a link or reparse point"));
                }
                let mtime_ms = meta.modified().ok().and_then(time_to_ms);
                if meta.is_dir() {
                    with_contents(id, |c| {
                        c.insert(rel.clone(), Node::Dir { mtime_ms });
                    })?;
                    summary.dirs += 1;
                    on_entry(TreeEntry {
                        path: rel.clone(),
                        kind: TreeEntryKind::Dir,
                        size: 0,
                        mtime_ms,
                        sha256: None,
                    });
                    subdirs.push((path, rel));
                } else if meta.is_file() {
                    cancel.check()?;
                    let mut bytes = Vec::new();
                    open_regular_no_follow(&path)
                        .and_then(|mut f| f.read_to_end(&mut bytes))
                        .map_err(|e| LwError::from_io(ErrorCode::PathUnsafe, "reading a source file", &e))?;
                    let hash = sha256(&bytes);
                    let size = bytes.len() as u64;
                    let mut stored = bytes;
                    if self.ctl.take_corruption(&rel) {
                        match stored.first_mut() {
                            Some(b) => *b ^= 0xff,
                            None => stored.push(0x42),
                        }
                    }
                    with_contents(id, |c| {
                        c.insert(rel.clone(), Node::File { bytes: Arc::new(stored), mtime_ms });
                    })?;
                    summary.files += 1;
                    summary.bytes += size;
                    on_entry(TreeEntry { path: rel, kind: TreeEntryKind::File, size, mtime_ms, sha256: Some(hash) });
                    progress.report(progress_of(ProgressPhase::Encrypting, &summary));
                } else {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "the source contains a special file"));
                }
            }
            // Depth first, in name order.
            pending.extend(subdirs.into_iter().rev());
        }
        Ok(summary)
    }

    fn do_list(
        &mut self,
        vault: &VaultHandle,
        hashes: bool,
        on_entry: &mut dyn FnMut(TreeEntry),
        mut on_damaged: Option<&mut dyn FnMut(String)>,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let id = self.vault_id(vault)?;
        let damaged = lock(damaged_registry()).get(&id).cloned().unwrap_or_default();
        let phase = if hashes {
            ProgressPhase::Verifying
        } else {
            ProgressPhase::Enumerating
        };
        let mut summary = TreeSummary::default();
        for (path, node) in snapshot(id)? {
            cancel.check()?;
            // Only reading a file's content finds damage in it.
            if hashes && skip_damaged(&damaged, &path, &mut on_damaged)? {
                continue;
            }
            let entry = match node {
                Node::Dir { mtime_ms } => {
                    summary.dirs += 1;
                    TreeEntry { path, kind: TreeEntryKind::Dir, size: 0, mtime_ms, sha256: None }
                }
                Node::File { bytes, mtime_ms } => {
                    summary.files += 1;
                    summary.bytes += bytes.len() as u64;
                    let sha256 = hashes.then(|| sha256(&bytes));
                    TreeEntry { path, kind: TreeEntryKind::File, size: bytes.len() as u64, mtime_ms, sha256 }
                }
                Node::Symlink => {
                    TreeEntry { path, kind: TreeEntryKind::Symlink, size: 0, mtime_ms: None, sha256: None }
                }
            };
            let is_file = entry.kind == TreeEntryKind::File;
            on_entry(entry);
            if is_file {
                progress.report(progress_of(phase, &summary));
            }
        }
        Ok(summary)
    }

    fn do_export(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        mut on_damaged: Option<&mut dyn FnMut(String)>,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let id = self.vault_id(vault)?;
        let damaged = lock(damaged_registry()).get(&id).cloned().unwrap_or_default();
        absolute_utf8(dest_root, "destination folder")?;
        let contents = snapshot(id)?;
        fs::create_dir(dest_root).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => {
                LwError::new(ErrorCode::DestinationExists, "the destination already exists")
            }
            io::ErrorKind::NotFound => {
                LwError::new(ErrorCode::InvalidSelection, "the destination's parent doesn't exist")
            }
            _ => LwError::from_io(ErrorCode::PermissionDenied, "creating the destination", &e),
        })?;
        let mut summary = TreeSummary::default();
        let mut dir_times: Vec<(PathBuf, i64)> = Vec::new();
        for (rel, node) in contents {
            cancel.check()?;
            if skip_damaged(&damaged, &rel, &mut on_damaged)? {
                continue;
            }
            let target = native_under(dest_root, &rel)?;
            match node {
                Node::Dir { mtime_ms } => {
                    fs::create_dir(&target)
                        .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "creating a folder", &e))?;
                    if let Some(ms) = mtime_ms {
                        dir_times.push((target, ms));
                    }
                    summary.dirs += 1;
                    on_entry(TreeEntry { path: rel, kind: TreeEntryKind::Dir, size: 0, mtime_ms, sha256: None });
                }
                Node::File { bytes, mtime_ms } => {
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&target)
                        .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "creating a file", &e))?;
                    f.write_all(&bytes)
                        .and_then(|()| match mtime_ms {
                            Some(ms) => f.set_modified(ms_to_time(ms)),
                            None => Ok(()),
                        })
                        .and_then(|()| f.sync_all())
                        .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "writing a file", &e))?;
                    summary.files += 1;
                    summary.bytes += bytes.len() as u64;
                    on_entry(TreeEntry {
                        path: rel,
                        kind: TreeEntryKind::File,
                        size: bytes.len() as u64,
                        mtime_ms,
                        sha256: Some(sha256(&bytes)),
                    });
                    progress.report(progress_of(ProgressPhase::Decrypting, &summary));
                }
                Node::Symlink => {
                    return Err(LwError::new(
                        ErrorCode::PathUnsafe,
                        "the vault contains a link, which can't be exported",
                    ));
                }
            }
        }
        // Directory times last, deepest first, so writing contents doesn't change them again.
        for (dir, ms) in dir_times.into_iter().rev() {
            set_dir_mtime(&dir, ms_to_time(ms))
                .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "setting a folder time", &e))?;
        }
        Ok(summary)
    }

    fn do_rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()> {
        absolute_utf8(vault_dir, "vault directory")?;
        check_password(old)?;
        check_password(new)?;
        let live = read_bounded(&vault_dir.join(MASTERKEY_FILE), "key file")?;
        if !key_accepts(&live, old)? {
            return Err(LwError::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, "wrong password or damaged key file"));
        }
        let staged_path = vault_dir.join(rewrap_staged_name(op));
        // An existing staged file maps to DESTINATION_EXISTS. It's never overwritten.
        write_new_file(&staged_path, &new_key_file(new), "staged key file")?;
        let staged = read_bounded(&staged_path, "staged key file")?;
        if !key_accepts(&staged, new)? {
            return Err(LwError::new(
                ErrorCode::VerificationFailed,
                "the staged key file doesn't accept the new password",
            ));
        }
        Ok(())
    }

    fn do_rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()> {
        absolute_utf8(vault_dir, "vault directory")?;
        check_password(new)?;
        let live_path = vault_dir.join(MASTERKEY_FILE);
        let staged_path = vault_dir.join(rewrap_staged_name(op));
        let backup_path = vault_dir.join(rewrap_backup_name(op));
        let Some(staged) = read_optional(&staged_path, "staged key file")? else {
            // Like the worker: a retry after the move already happened succeeds.
            if read_optional(&backup_path, "key file backup")?.is_some()
                && key_accepts(&read_bounded(&live_path, "key file")?, new)?
            {
                return Ok(());
            }
            return Err(LwError::new(ErrorCode::RecoveryRequired, "no staged key file for this operation"));
        };
        if !key_accepts(&staged, new)? {
            return Err(LwError::new(
                ErrorCode::AuthFailedOrKeyMetadataInvalid,
                "the staged key file doesn't accept the new password",
            ));
        }
        let live = read_bounded(&live_path, "key file")?;
        match read_optional(&backup_path, "key file backup")? {
            Some(backup) if backup != live => {
                return Err(LwError::new(
                    ErrorCode::RecoveryRequired,
                    "key file backup doesn't match the live key file",
                ));
            }
            Some(_) => {}
            None => write_new_file(&backup_path, &live, "key file backup")?,
        }
        fs::rename(&staged_path, &live_path)
            .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "replacing the key file", &e))?;
        let now_live = read_bounded(&live_path, "key file")?;
        if !key_accepts(&now_live, new)? {
            return Err(LwError::new(
                ErrorCode::AuthFailedOrKeyMetadataInvalid,
                "the new key file doesn't accept the new password",
            ));
        }
        Ok(())
    }

    fn do_rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool> {
        absolute_utf8(vault_dir, "vault directory")?;
        check_password(new)?;
        check_password(old)?;
        let live_path = vault_dir.join(MASTERKEY_FILE);
        let staged = read_optional(&vault_dir.join(rewrap_staged_name(op)), "staged key file")?;
        let backup = read_optional(&vault_dir.join(rewrap_backup_name(op)), "key file backup")?;
        // Like the worker: with no live key file, only a staged file without a backup can take
        // its place. A backup means the replace never finished.
        let live = match read_optional(&live_path, "key file")? {
            Some(live) => live,
            None => match (&staged, &backup) {
                (Some(staged), None) => {
                    write_new_file(&live_path, staged, "key file")?;
                    read_bounded(&live_path, "key file")?
                }
                _ => {
                    return Err(LwError::new(
                        ErrorCode::RecoveryRequired,
                        "the live key file is missing and the change wasn't committed",
                    ));
                }
            },
        };
        // Like the worker: only a change whose files show the commit happened is finished.
        if staged.as_ref().is_some_and(|staged| *staged != live) || backup.as_ref().is_some_and(|b| *b == live) {
            return Err(LwError::new(ErrorCode::RecoveryRequired, "the password change wasn't committed"));
        }
        if !key_accepts(&live, new)? {
            return Err(LwError::new(
                ErrorCode::AuthFailedOrKeyMetadataInvalid,
                "the key file doesn't accept the new password",
            ));
        }
        // Like the worker: an old password that still works is an error, never `false`.
        if key_accepts(&live, old)? {
            return Err(LwError::new(ErrorCode::VerificationFailed, "live key file still accepts the old password"));
        }
        remove_if_present(&vault_dir.join(rewrap_backup_name(op)), "key file backup")?;
        remove_if_present(&vault_dir.join(rewrap_staged_name(op)), "staged key file")?;
        // Like the worker: every key file an earlier change left behind goes too.
        let listing = |e: io::Error| LwError::from_io(ErrorCode::PermissionDenied, "listing the vault folder", &e);
        for entry in fs::read_dir(vault_dir).map_err(listing)? {
            let entry = entry.map_err(listing)?;
            let name = entry.file_name();
            let leftover = name.to_str().is_some_and(|name| {
                name.strip_prefix(REWRAP_BACKUP_PREFIX)
                    .or_else(|| name.strip_prefix(REWRAP_STAGED_PREFIX))
                    .map(|rest| rest.strip_suffix(KEY_TEMP_SUFFIX).unwrap_or(rest))
                    .is_some_and(|op| OperationId::parse(op).is_ok())
            });
            if leftover {
                remove_if_present(&entry.path(), "old key file")?;
            }
        }
        Ok(true)
    }

    fn do_rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()> {
        absolute_utf8(vault_dir, "vault directory")?;
        let live_path = vault_dir.join(MASTERKEY_FILE);
        let staged = vault_dir.join(rewrap_staged_name(op));
        let staged_bytes = read_optional(&staged, "staged key file")?;
        let backup = vault_dir.join(rewrap_backup_name(op));
        let backup_bytes = read_optional(&backup, "key file backup")?;
        // Like the worker: with no live key file, the backup (the live file before the
        // change) is put back first. Without a backup the staged file may be the only key
        // file, so nothing is deleted.
        let live = match read_optional(&live_path, "key file")? {
            Some(live) => live,
            None => {
                let Some(backup_bytes) = &backup_bytes else {
                    return Err(LwError::new(
                        ErrorCode::RecoveryRequired,
                        "the live key file is missing and there's no backup to put back",
                    ));
                };
                write_new_file(&live_path, backup_bytes, "key file")?;
                read_bounded(&live_path, "key file")?
            }
        };
        if backup_bytes.as_ref().is_some_and(|backup| *backup != live) {
            return Err(LwError::new(ErrorCode::RecoveryRequired, "live key file differs from the backup"));
        }
        if staged_bytes.as_ref().is_some_and(|staged| *staged == live) {
            return Err(LwError::new(ErrorCode::RecoveryRequired, "the staged key file is already the live one"));
        }
        if staged_bytes.is_some() {
            remove_if_present(&staged, "staged key file")?;
        }
        // Like the worker: a backup equal to the live file is deleted too.
        remove_if_present(&backup, "key file backup")?;
        Ok(())
    }

    fn do_rewrap_status(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<RewrapStatus> {
        absolute_utf8(vault_dir, "vault directory")?;
        let live = read_optional(&vault_dir.join(MASTERKEY_FILE), "key file")?;
        let state = |path: PathBuf, what: &str| -> LwResult<KeyFileState> {
            Ok(match read_optional(&path, what)? {
                None => KeyFileState::Missing,
                Some(bytes) if live.as_ref() == Some(&bytes) => KeyFileState::SameAsLive,
                Some(_) => KeyFileState::Differs,
            })
        };
        Ok(RewrapStatus {
            live: live.is_some(),
            staged: state(vault_dir.join(rewrap_staged_name(op)), "staged key file")?,
            backup: state(vault_dir.join(rewrap_backup_name(op)), "key file backup")?,
        })
    }

    fn do_mount(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        volume_name: &str,
        root: Option<&str>,
    ) -> LwResult<MountInfo> {
        let id = self.vault_id(vault)?;
        if !self.ctl.fake_mount() {
            return Err(LwError::new(ErrorCode::DependencyMissing, "the mock engine has no mount provider"));
        }
        let mount_point = target.to_wire()?;
        check_volume_name(volume_name)?;
        if let Some(root) = root {
            check_vault_path(root, "the mount root")?;
        }
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "the vault is already mounted"));
        }
        if let Some(root) = root {
            match with_contents(id, |c| item_at(c, root))?? {
                None => {
                    return Err(LwError::new(ErrorCode::PayloadMissing, "the mount root is missing from the vault"));
                }
                Some(Node::Symlink) => {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "the mount root is a link"));
                }
                Some(Node::File { .. }) => {
                    return Err(LwError::new(ErrorCode::InvalidSelection, "the mount root isn't a folder"));
                }
                Some(Node::Dir { .. }) => {}
            }
        }
        self.mounted.insert(vault.wire().to_string());
        lock(&self.ctl.0).mount_roots.push(root.map(str::to_string));
        Ok(MountInfo { mount_point: PathBuf::from(mount_point), provider: MOCK_MOUNT_PROVIDER.into() })
    }

    fn do_import_file(
        &mut self,
        vault: &VaultHandle,
        source_file: &Path,
        dest_path: &str,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        let id = self.vault_id(vault)?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "handle is mounted"));
        }
        absolute_utf8(source_file, "source file")?;
        check_portable_vault_path(dest_path, "the destination path")?;
        let meta = fs::symlink_metadata(source_file).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                LwError::new(ErrorCode::InvalidSelection, "the source file doesn't exist")
            } else {
                LwError::from_io(ErrorCode::PermissionDenied, "reading the source file", &e)
            }
        })?;
        if is_link_or_reparse(&meta) {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the source is a link, junction or reparse point"));
        }
        if meta.is_dir() {
            return Err(LwError::new(ErrorCode::InvalidSelection, "the source is a folder"));
        }
        if !meta.is_file() {
            return Err(LwError::new(ErrorCode::PathUnsafe, "the source is a special file"));
        }
        cancel.check()?;
        let names: Vec<&str> = dest_path.split('/').collect();
        let first_missing = with_contents(id, |c| -> LwResult<usize> {
            let first_missing = existing_folders(c, &names)?;
            if first_missing == names.len() - 1 && c.contains_key(dest_path) {
                return Err(LwError::new(ErrorCode::DestinationExists, "the destination path already exists"));
            }
            Ok(first_missing)
        })??;
        let mut bytes = Vec::new();
        open_regular_no_follow(source_file)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| LwError::from_io(ErrorCode::PathUnsafe, "reading the source file", &e))?;
        let mtime_ms = meta.modified().ok().and_then(time_to_ms);
        let hash = sha256(&bytes);
        let size = bytes.len() as u64;
        let mut stored = bytes;
        if self.ctl.take_corruption(dest_path) {
            match stored.first_mut() {
                Some(b) => *b ^= 0xff,
                None => stored.push(0x42),
            }
        }
        with_contents(id, |c| {
            add_folders(c, &names, first_missing);
            c.insert(dest_path.to_string(), Node::File { bytes: Arc::new(stored), mtime_ms });
        })?;
        progress.report(progress_of(ProgressPhase::Encrypting, &TreeSummary { files: 1, dirs: 0, bytes: size }));
        Ok(TreeEntry { path: dest_path.to_string(), kind: TreeEntryKind::File, size, mtime_ms, sha256: Some(hash) })
    }

    fn do_export_file(
        &mut self,
        vault: &VaultHandle,
        src_path: &str,
        dest_file: &Path,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        let id = self.vault_id(vault)?;
        check_vault_path(src_path, "the source path")?;
        absolute_utf8(dest_file, "destination file")?;
        let parent = dest_file
            .parent()
            .ok_or_else(|| LwError::new(ErrorCode::PathUnsafe, "the destination file has no parent folder"))?;
        match fs::symlink_metadata(parent) {
            Ok(meta) if is_link_or_reparse(&meta) => {
                return Err(LwError::new(ErrorCode::PathUnsafe, "the destination's folder is a link or reparse point"));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(LwError::new(ErrorCode::InvalidSelection, "the destination's parent isn't a folder"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(LwError::new(ErrorCode::InvalidSelection, "the destination's folder doesn't exist"));
            }
            Err(e) => return Err(LwError::from_io(ErrorCode::PermissionDenied, "checking the destination", &e)),
        }
        let (bytes, mtime_ms) = match with_contents(id, |c| item_at(c, src_path))?? {
            None => return Err(LwError::new(ErrorCode::PayloadMissing, "the source path is missing from the vault")),
            Some(Node::Symlink) => return Err(LwError::new(ErrorCode::PathUnsafe, "the source path is a link")),
            Some(Node::Dir { .. }) => {
                return Err(LwError::new(ErrorCode::InvalidSelection, "the source path is a folder"));
            }
            Some(Node::File { bytes, mtime_ms }) => (bytes, mtime_ms),
        };
        cancel.check()?;
        let mut f = OpenOptions::new().write(true).create_new(true).open(dest_file).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => {
                LwError::new(ErrorCode::DestinationExists, "the destination file already exists")
            }
            io::ErrorKind::NotFound => {
                LwError::new(ErrorCode::InvalidSelection, "the destination's folder doesn't exist")
            }
            _ => LwError::from_io(ErrorCode::WriteOutcomeUnknown, "creating the destination file", &e),
        })?;
        // On a failure from here on the partial file stays, like with the worker.
        f.write_all(&bytes)
            .and_then(|()| match mtime_ms {
                Some(ms) => f.set_modified(ms_to_time(ms)),
                None => Ok(()),
            })
            .and_then(|()| f.sync_all())
            .map_err(|e| LwError::from_io(ErrorCode::WriteOutcomeUnknown, "writing the destination file", &e))?;
        let size = bytes.len() as u64;
        progress.report(progress_of(ProgressPhase::Decrypting, &TreeSummary { files: 1, dirs: 0, bytes: size }));
        Ok(TreeEntry {
            path: src_path.to_string(),
            kind: TreeEntryKind::File,
            size,
            mtime_ms,
            sha256: Some(sha256(&bytes)),
        })
    }

    fn do_write_metadata(&mut self, vault: &VaultHandle, path: &str, json: &str) -> LwResult<()> {
        let id = self.vault_id(vault)?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "handle is mounted"));
        }
        check_metadata_path(path)?;
        if let Some(problem) = metadata_json_problem(json) {
            return Err(LwError::internal(format!("engine: metadata refused before sending: {problem}")));
        }
        let names: Vec<&str> = path.split('/').collect();
        with_contents(id, |c| {
            let first_missing = existing_folders(c, &names)?;
            match c.get(path) {
                Some(Node::Symlink) => return Err(LwError::new(ErrorCode::PathUnsafe, "the metadata path is a link")),
                Some(Node::Dir { .. }) => {
                    return Err(LwError::new(ErrorCode::InvalidSelection, "the metadata path is a folder"));
                }
                _ => {}
            }
            add_folders(c, &names, first_missing);
            c.insert(path.to_string(), Node::File { bytes: Arc::new(json.as_bytes().to_vec()), mtime_ms: now_ms() });
            Ok(())
        })?
    }

    fn do_read_metadata(&mut self, vault: &VaultHandle, path: &str) -> LwResult<Option<String>> {
        let id = self.vault_id(vault)?;
        check_metadata_path(path)?;
        let bytes = match with_contents(id, |c| item_at(c, path))?? {
            None => return Ok(None),
            Some(Node::Symlink) => return Err(LwError::new(ErrorCode::PathUnsafe, "the metadata path is a link")),
            Some(Node::Dir { .. }) => {
                return Err(LwError::new(ErrorCode::InvalidSelection, "the metadata path is a folder"));
            }
            Some(Node::File { bytes, .. }) => bytes,
        };
        let damaged = || LwError::new(ErrorCode::UnsupportedFormat, "the metadata document isn't a valid JSON object");
        if bytes.len() > METADATA_MAX_BYTES {
            return Err(damaged());
        }
        let text = String::from_utf8(bytes.as_ref().clone()).map_err(|_| damaged())?;
        if metadata_json_problem(&text).is_some() {
            return Err(damaged());
        }
        Ok(Some(text))
    }

    fn do_unmount(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
        self.vault_id(vault)?;
        if self.ctl.exited() {
            self.mounted.remove(vault.wire());
            return Err(LwError::new(ErrorCode::Internal, "mock: the worker process exited"));
        }
        let failed_writes = self.ctl.failed_writes();
        if !self.mounted.contains(vault.wire()) {
            // Like the worker: nothing to unmount is a clean result, unless the mount ended
            // without one.
            let report = self.write_state_unknown.get(vault.wire()).copied().unwrap_or(CloseReport::Clean);
            return Ok(UnmountOutcome { report, mounted: Some(false), failed_writes });
        }
        let report = self.ctl.unmount_report();
        let ends = report == CloseReport::Clean || self.ctl.unmount_ends_mount();
        if ends {
            self.mounted.remove(vault.wire());
            if report != CloseReport::Clean {
                self.write_state_unknown.insert(vault.wire().to_string(), report);
            }
        }
        Ok(UnmountOutcome { report, mounted: Some(!ends), failed_writes })
    }

    fn do_audit(&mut self, vault: &VaultHandle, cancel: &CancelToken) -> LwResult<VaultAudit> {
        let id = self.vault_id(vault)?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "handle is mounted"));
        }
        cancel.check()?;
        let listed = with_contents(id, |c| c.len() as u64)?;
        let hidden = lock(hidden_registry()).get(&id).copied().unwrap_or(0);
        Ok(VaultAudit { listed_items: listed, stored_items: listed + hidden, hidden_items: hidden })
    }

    fn do_mount_activity(&mut self, vault: &VaultHandle) -> LwResult<MountActivity> {
        self.vault_id(vault)?;
        if !self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::InvalidSelection, "handle isn't mounted"));
        }
        Ok(MountActivity { failed_writes: self.ctl.failed_writes(), ..self.ctl.mount_activity() })
    }

    /// Like the worker: only a mounted handle can be switched. A fake mount changes nothing
    /// by itself, so there's nothing to refuse afterwards.
    fn do_set_read_only(&mut self, vault: &VaultHandle) -> LwResult<()> {
        self.vault_id(vault)?;
        if !self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::InvalidSelection, "handle isn't mounted"));
        }
        Ok(())
    }

    fn do_close(&mut self, vault: VaultHandle) -> LwResult<()> {
        self.vault_id(&vault)?;
        if self.mounted.contains(vault.wire()) {
            return Err(LwError::new(ErrorCode::ItemBusy, "unmount the vault before closing it"));
        }
        self.open.remove(vault.wire());
        Ok(())
    }

    fn info(&self) -> EngineInfo {
        let fake_mount = self.ctl.fake_mount();
        EngineInfo {
            protocol_version: PROTOCOL_VERSION,
            engine: ENGINE_CRYPTOMATOR_V8.into(),
            engine_version: "lockwell-mock".into(),
            runtime_version: "none".into(),
            capabilities: EngineCapabilities {
                initialize: true,
                authenticate: true,
                import_tree: true,
                list_tree: true,
                export_tree: true,
                rewrap: true,
                import_file: true,
                export_file: true,
                metadata: true,
                mount_root: true,
                audit_vault: true,
                failed_writes: true,
                mount_activity: true,
                read_only_switch: true,
                skip_damaged: true,
                mount: fake_mount,
                mount_providers: if fake_mount {
                    vec![MOCK_MOUNT_PROVIDER.into()]
                } else {
                    Vec::new()
                },
            },
        }
    }
}

fn progress_of(phase: ProgressPhase, s: &TreeSummary) -> Progress {
    Progress { phase, files_done: s.files, files_total: 0, bytes_done: s.bytes, bytes_total: 0 }
}

impl VaultEngine for MockEngine {
    fn hello(&mut self) -> LwResult<EngineInfo> {
        self.ctl.enter("hello")?;
        let r = Ok(self.info());
        self.ctl.leave("hello", r)
    }

    fn initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId> {
        self.ctl.enter("initialize")?;
        let r = self.do_initialize(vault_dir, password);
        self.ctl.leave("initialize", r)
    }

    fn authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle> {
        self.ctl.enter("authenticate")?;
        let r = self.do_authenticate(vault_dir, password);
        self.ctl.leave("authenticate", r)
    }

    fn import_tree(
        &mut self,
        vault: &VaultHandle,
        source_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        self.ctl.enter("importTree")?;
        let r = self.do_import(vault, source_root, on_entry, progress, cancel);
        self.ctl.leave("importTree", r)
    }

    fn list_tree(
        &mut self,
        vault: &VaultHandle,
        hashes: bool,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        self.ctl.enter("listTree")?;
        let r = self.do_list(vault, hashes, on_entry, None, progress, cancel);
        self.ctl.leave("listTree", r)
    }

    fn export_tree(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        self.ctl.enter("exportTree")?;
        let r = self.do_export(vault, dest_root, on_entry, None, progress, cancel);
        self.ctl.leave("exportTree", r)
    }

    fn list_readable(
        &mut self,
        vault: &VaultHandle,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        self.ctl.enter("listTree")?;
        let r = self.do_list(vault, true, on_entry, Some(on_damaged), progress, cancel);
        self.ctl.leave("listTree", r)
    }

    fn export_readable(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        self.ctl.enter("exportTree")?;
        let r = self.do_export(vault, dest_root, on_entry, Some(on_damaged), progress, cancel);
        self.ctl.leave("exportTree", r)
    }

    fn close(&mut self, vault: VaultHandle) -> LwResult<()> {
        self.ctl.enter("close")?;
        let r = self.do_close(vault);
        self.ctl.leave("close", r)
    }

    fn rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()> {
        self.ctl.enter("rewrapStage")?;
        let r = self.do_rewrap_stage(vault_dir, op, old, new);
        self.ctl.leave("rewrapStage", r)
    }

    fn rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()> {
        self.ctl.enter("rewrapCommit")?;
        let r = self.do_rewrap_commit(vault_dir, op, new);
        self.ctl.leave("rewrapCommit", r)
    }

    fn rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool> {
        self.ctl.enter("rewrapFinish")?;
        let r = self.do_rewrap_finish(vault_dir, op, new, old);
        self.ctl.leave("rewrapFinish", r)
    }

    fn rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()> {
        self.ctl.enter("rewrapAbort")?;
        let r = self.do_rewrap_abort(vault_dir, op);
        self.ctl.leave("rewrapAbort", r)
    }

    fn rewrap_status(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<RewrapStatus> {
        self.ctl.enter("rewrapStatus")?;
        let r = self.do_rewrap_status(vault_dir, op);
        self.ctl.leave("rewrapStatus", r)
    }

    fn mount(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        _mode: AccessMode,
        volume_name: &str,
    ) -> LwResult<MountInfo> {
        self.ctl.enter("mount")?;
        let r = self.do_mount(vault, target, volume_name, None);
        self.ctl.leave("mount", r)
    }

    fn mount_with_root(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        _mode: AccessMode,
        volume_name: &str,
        root: Option<&str>,
    ) -> LwResult<MountInfo> {
        self.ctl.enter("mount")?;
        let r = self.do_mount(vault, target, volume_name, root);
        self.ctl.leave("mount", r)
    }

    fn import_file(
        &mut self,
        vault: &VaultHandle,
        source_file: &Path,
        dest_path: &str,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        self.ctl.enter("importFile")?;
        let r = self.do_import_file(vault, source_file, dest_path, progress, cancel);
        self.ctl.leave("importFile", r)
    }

    fn export_file(
        &mut self,
        vault: &VaultHandle,
        src_path: &str,
        dest_file: &Path,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        self.ctl.enter("exportFile")?;
        let r = self.do_export_file(vault, src_path, dest_file, progress, cancel);
        self.ctl.leave("exportFile", r)
    }

    fn write_metadata(&mut self, vault: &VaultHandle, path: &str, json: &str) -> LwResult<()> {
        self.ctl.enter("writeMetadata")?;
        let r = self.do_write_metadata(vault, path, json);
        self.ctl.leave("writeMetadata", r)
    }

    fn read_metadata(&mut self, vault: &VaultHandle, path: &str) -> LwResult<Option<String>> {
        self.ctl.enter("readMetadata")?;
        let r = self.do_read_metadata(vault, path);
        self.ctl.leave("readMetadata", r)
    }

    fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport> {
        self.unmount_outcome(vault).map(|outcome| outcome.report)
    }

    fn unmount_outcome(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
        self.ctl.enter("unmount")?;
        let r = self.do_unmount(vault);
        self.ctl.leave("unmount", r)
    }

    fn audit_vault(&mut self, vault: &VaultHandle, cancel: &CancelToken) -> LwResult<VaultAudit> {
        self.ctl.enter("auditVault")?;
        let r = self.do_audit(vault, cancel);
        self.ctl.leave("auditVault", r)
    }

    fn mount_activity(&mut self, vault: &VaultHandle) -> LwResult<MountActivity> {
        self.ctl.enter("mountActivity")?;
        let r = self.do_mount_activity(vault);
        self.ctl.leave("mountActivity", r)
    }

    fn set_read_only(&mut self, vault: &VaultHandle) -> LwResult<()> {
        self.ctl.enter("setReadOnly")?;
        let r = self.do_set_read_only(vault);
        self.ctl.leave("setReadOnly", r)
    }

    fn has_exited(&mut self) -> bool {
        self.ctl.exited()
    }

    fn shutdown(self: Box<Self>) -> LwResult<()> {
        self.ctl.enter("shutdown")?;
        let r = if self.ctl.exited() {
            // Like the worker client when the process is gone: nothing answers any more.
            Err(LwError::new(ErrorCode::WriteOutcomeUnknown, "mock: the worker process exited"))
        } else if !self.mounted.is_empty() && self.ctl.unmount_report() != CloseReport::Clean {
            Err(LwError::new(ErrorCode::OpenHandles, "a mount couldn't be removed"))
        } else if !self.write_state_unknown.is_empty() {
            // Like the worker: everything is closed, but a mount ended without a clean answer.
            Err(LwError::new(ErrorCode::WriteOutcomeUnknown, "a mount ended, but not every change could be confirmed"))
        } else {
            Ok(())
        };
        self.ctl.leave("shutdown", r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    fn pw(s: &str) -> Secret {
        Secret::from_string(s.to_string())
    }

    fn op() -> OperationId {
        OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap()
    }

    /// Run a tree operation and return its result and entries.
    fn run_tree<F>(f: F) -> (LwResult<TreeSummary>, Vec<TreeEntry>, Vec<Progress>)
    where
        F: FnOnce(&mut dyn FnMut(TreeEntry), &mut dyn ProgressSink) -> LwResult<TreeSummary>,
    {
        let mut entries = Vec::new();
        let progress = Arc::new(StdMutex::new(Vec::new()));
        let p2 = Arc::clone(&progress);
        let mut sink = move |p: Progress| p2.lock().unwrap().push(p);
        let r = f(&mut |e| entries.push(e), &mut sink);
        let progress = progress.lock().unwrap().clone();
        (r, entries, progress)
    }

    fn sample_tree(root: &Path) {
        fs::create_dir_all(root.join("Finance").join("2024")).unwrap();
        fs::create_dir_all(root.join("Empty")).unwrap();
        fs::write(root.join("Finance").join("2024").join("report.pdf"), b"%PDF-1.7 report").unwrap();
        fs::write(root.join("Finance").join("notes.txt"), b"notes").unwrap();
        fs::write(root.join("zero.bin"), b"").unwrap();
        // NFD on disk, NFC in the vault.
        fs::write(root.join("e\u{301}te\u{301}.txt"), b"summer").unwrap();
        let old = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        File::options().write(true).open(root.join("Finance").join("notes.txt")).unwrap().set_modified(old).unwrap();
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        vault_dir: PathBuf,
        source: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let source = root.join("Personal");
        fs::create_dir(&source).unwrap();
        sample_tree(&source);
        Fixture { vault_dir: root.join("vault"), source, root, _tmp: tmp }
    }

    #[test]
    fn initialize_writes_realistic_files() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        let id = engine.initialize(&fx.vault_dir, &pw("correct horse")).unwrap();
        let config = fs::read_to_string(fx.vault_dir.join(VAULT_CONFIG_FILE)).unwrap();
        assert!(config.contains("MOCK") && config.contains(&id.to_canonical()));
        let key = fs::read_to_string(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        assert!(key.contains("MOCK"));
        assert!(!key.contains("correct horse"));
        assert!(fx.vault_dir.join("d").is_dir());
        // Existing directory: DESTINATION_EXISTS. Relative path: PATH_UNSAFE.
        assert_eq!(engine.initialize(&fx.vault_dir, &pw("x")).unwrap_err().code, ErrorCode::DestinationExists);
        assert_eq!(engine.initialize(Path::new("rel"), &pw("x")).unwrap_err().code, ErrorCode::PathUnsafe);
        let missing_parent = fx.root.join("no").join("vault");
        assert_eq!(engine.initialize(&missing_parent, &pw("x")).unwrap_err().code, ErrorCode::InvalidSelection);
    }

    #[test]
    fn authenticate_checks_password_and_files() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        let id = engine.initialize(&fx.vault_dir, &pw("caf\u{e9} pass")).unwrap();
        assert_eq!(
            engine.authenticate(&fx.vault_dir, &pw("wrong")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        // NFD spelling of the same password works, like the worker's NFC normalisation.
        let h = engine.authenticate(&fx.vault_dir, &pw("cafe\u{301} pass")).unwrap();
        assert_eq!(h.engine_vault_id(), id);
        engine.close(h).unwrap();
        // Damaged key file.
        fs::write(fx.vault_dir.join(MASTERKEY_FILE), b"{garbage").unwrap();
        assert_eq!(
            engine.authenticate(&fx.vault_dir, &pw("caf\u{e9} pass")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        // Missing key file.
        fs::remove_file(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw("x")).unwrap_err().code, ErrorCode::PayloadMissing);
        assert_eq!(
            engine.authenticate(&fx.root.join("nothing"), &pw("x")).unwrap_err().code,
            ErrorCode::PayloadMissing
        );
    }

    #[test]
    fn import_list_export_round_trip() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let cancel = CancelToken::new();

        let (r, imported, progress) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &cancel));
        let summary = r.unwrap();
        assert_eq!(summary, TreeSummary { files: 4, dirs: 3, bytes: 15 + 5 + 6 });
        assert_eq!(progress.len(), 4);
        assert!(progress.iter().all(|p| p.phase == ProgressPhase::Encrypting));
        let paths: Vec<&str> = imported.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"\u{e9}t\u{e9}.txt"), "names are NFC in the vault: {paths:?}");
        assert!(paths.contains(&"Finance/2024/report.pdf"));
        // Parents come before children.
        let pos = |p: &str| paths.iter().position(|x| *x == p).unwrap();
        assert!(pos("Finance") < pos("Finance/2024") && pos("Finance/2024") < pos("Finance/2024/report.pdf"));
        let report = imported.iter().find(|e| e.path == "Finance/2024/report.pdf").unwrap();
        assert_eq!(report.sha256, Some(sha256(b"%PDF-1.7 report")));
        let notes = imported.iter().find(|e| e.path == "Finance/notes.txt").unwrap();
        assert_eq!(notes.mtime_ms, Some(1_600_000_000_000));
        let zero = imported.iter().find(|e| e.path == "zero.bin").unwrap();
        assert_eq!((zero.size, zero.sha256), (0, Some(sha256(b""))));

        // A second import into the same vault is refused.
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::DestinationExists);

        // List with hashes reports the same inventory.
        let (r, listed, _) = run_tree(|e, p| engine.list_tree(&h, true, e, p, &cancel));
        assert_eq!(r.unwrap(), summary);
        let mut a = imported.clone();
        let mut b = listed.clone();
        a.sort_by(|x, y| x.path.cmp(&y.path));
        b.sort_by(|x, y| x.path.cmp(&y.path));
        assert_eq!(a, b);
        // Without hashes.
        let (r, listed, _) = run_tree(|e, p| engine.list_tree(&h, false, e, p, &cancel));
        r.unwrap();
        assert!(listed.iter().all(|e| e.sha256.is_none()));

        // Export to a new folder restores bytes and times.
        let dest = fx.root.join("Restored");
        let (r, exported, _) = run_tree(|e, p| engine.export_tree(&h, &dest, e, p, &cancel));
        assert_eq!(r.unwrap(), summary);
        assert_eq!(exported.len(), 7);
        assert_eq!(fs::read(dest.join("Finance").join("2024").join("report.pdf")).unwrap(), b"%PDF-1.7 report");
        assert_eq!(fs::read(dest.join("\u{e9}t\u{e9}.txt")).unwrap(), b"summer");
        let t = fs::metadata(dest.join("Finance").join("notes.txt")).unwrap().modified().unwrap();
        assert_eq!(time_to_ms(t), Some(1_600_000_000_000));
        let src_dir_time = fs::metadata(fx.source.join("Finance").join("2024")).unwrap().modified().unwrap();
        let dst_dir_time = fs::metadata(dest.join("Finance").join("2024")).unwrap().modified().unwrap();
        assert_eq!(time_to_ms(src_dir_time), time_to_ms(dst_dir_time));
        // An existing destination is never written into.
        let (r, _, _) = run_tree(|e, p| engine.export_tree(&h, &dest, e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::DestinationExists);
        engine.close(h).unwrap();
    }

    #[test]
    fn renamed_vault_keeps_contents() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &CancelToken::new()));
        r.unwrap();
        engine.close(h).unwrap();
        let moved = fx.root.join("final-vault");
        fs::rename(&fx.vault_dir, &moved).unwrap();
        let h = engine.authenticate(&moved, &pw("pw")).unwrap();
        let (r, _, _) = run_tree(|e, p| engine.list_tree(&h, true, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap().files, 4);
        assert_eq!(MockEngine::stored_file(&moved, "Finance/notes.txt").unwrap(), b"notes");
    }

    #[test]
    fn import_refuses_unsafe_sources() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let cancel = CancelToken::new();
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, Path::new("relative"), e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::PathUnsafe);
        // A file as the source root is a wrong selection, like in the worker.
        let file = fx.root.join("file.txt");
        fs::write(&file, b"x").unwrap();
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &file, e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::InvalidSelection);
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &fx.root.join("missing"), e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::InvalidSelection);
    }

    #[test]
    fn portable_name_rule_matches_the_worker() {
        for ok in [
            "a",
            "report.pdf",
            " leading space",
            "caf\u{e9}",
            "COM10",
            "CONSOLE.txt",
            "\u{1f642}",
            "x".repeat(255).as_str(),
            // Windows ignores only trailing spaces in a device name, like
            // `lockwell_storage::names::check_portable_name`. Other white space counts.
            "CON\u{3000}.txt",
            "nul\u{2003}",
            "AUX\u{a0}.log",
        ] {
            assert_eq!(portable_name_problem(ok), None, "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a\u{1}b",
            "a<b",
            "a:b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "a/b",
            "a\\b",
            "trailing.",
            "trailing ",
            "CON",
            "con.txt",
            "Nul .tar.gz",
            "con  .txt",
            "Lpt1 .x",
            "COM1",
            "lpt9.log",
            "COM\u{b9}",
            "x".repeat(256).as_str(),
            "\u{e9}".repeat(128).as_str(),
        ] {
            assert!(portable_name_problem(bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn authenticate_twice_is_item_busy_like_the_worker() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        // The password is checked first, then the open vault.
        assert_eq!(
            engine.authenticate(&fx.vault_dir, &pw("wrong")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap_err().code, ErrorCode::ItemBusy);
        engine.close(h).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        // Another engine (another worker process) can open it.
        let mut other = MockEngine::new();
        let h2 = other.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        other.close(h2).unwrap();
        engine.close(h).unwrap();
    }

    #[test]
    fn passwords_outside_the_limits_never_reach_the_engine() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        for bad in [String::new(), "a".repeat(1025), "a\0b".to_string()] {
            assert_eq!(engine.initialize(&fx.vault_dir, &pw(&bad)).unwrap_err().code, ErrorCode::Internal);
        }
        assert!(!fx.vault_dir.exists());
        engine.initialize(&fx.vault_dir, &pw(&"a".repeat(1024))).unwrap();
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw(&"a".repeat(1025))).unwrap_err().code, ErrorCode::Internal);
    }

    #[test]
    fn import_refuses_links_inside_the_tree() {
        let fx = fixture();
        let target = fx.root.join("elsewhere");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("secret.txt"), b"outside").unwrap();
        test_links::make_dir_link(&fx.source.join("Finance").join("link"), &target);
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let (r, entries, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(entries.iter().all(|e| !e.path.contains("secret")));
        // A link as the source root is refused too.
        let mut engine2 = MockEngine::new();
        let v2 = fx.root.join("vault2");
        engine2.initialize(&v2, &pw("pw")).unwrap();
        let h2 = engine2.authenticate(&v2, &pw("pw")).unwrap();
        let (r, _, _) = run_tree(|e, p| {
            engine2.import_tree(&h2, &fx.source.join("Finance").join("link"), e, p, &CancelToken::new())
        });
        assert_eq!(r.unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn cancel_stops_import() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &cancel));
        assert_eq!(r.unwrap_err().code, ErrorCode::Cancelled);
    }

    #[test]
    fn symlink_in_vault_is_listed_and_blocks_export() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        engine.add_vault_symlink(&h, "odd-link").unwrap();
        let (r, listed, _) = run_tree(|e, p| engine.list_tree(&h, true, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap(), TreeSummary::default());
        assert_eq!(listed[0].kind, TreeEntryKind::Symlink);
        let dest = fx.root.join("out");
        let (r, _, _) = run_tree(|e, p| engine.export_tree(&h, &dest, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(dest.is_dir(), "a failed export leaves the destination for inspection");
    }

    #[test]
    fn rewrap_stage_commit_finish() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old password")).unwrap();
        let live_before = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        let staged = fx.vault_dir.join(rewrap_staged_name(op()));
        let backup = fx.vault_dir.join(rewrap_backup_name(op()));

        assert_eq!(
            engine.rewrap_stage(&fx.vault_dir, op(), &pw("not it"), &pw("new password")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        assert!(!staged.exists());
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old password"), &pw("new password")).unwrap();
        assert!(staged.is_file());
        assert_eq!(
            fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap(),
            live_before,
            "stage leaves the live file alone"
        );
        // Staging twice for one operation never overwrites.
        assert_eq!(
            engine.rewrap_stage(&fx.vault_dir, op(), &pw("old password"), &pw("new password")).unwrap_err().code,
            ErrorCode::DestinationExists
        );

        engine.rewrap_commit(&fx.vault_dir, op(), &pw("new password")).unwrap();
        assert!(!staged.exists());
        assert_eq!(fs::read(&backup).unwrap(), live_before);
        assert!(engine.authenticate(&fx.vault_dir, &pw("old password")).is_err());
        let h = engine.authenticate(&fx.vault_dir, &pw("new password")).unwrap();
        engine.close(h).unwrap();

        assert!(engine.rewrap_finish(&fx.vault_dir, op(), &pw("new password"), &pw("old password")).unwrap());
        assert!(!backup.exists());
        assert_eq!(
            engine.rewrap_finish(&fx.vault_dir, op(), &pw("old password"), &pw("new password")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
    }

    #[test]
    fn rewrap_finish_with_same_password_keeps_backup() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("same")).unwrap();
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("same"), &pw("same")).unwrap();
        engine.rewrap_commit(&fx.vault_dir, op(), &pw("same")).unwrap();
        // Like the worker: an old password that still works is VERIFICATION_FAILED.
        assert_eq!(
            engine.rewrap_finish(&fx.vault_dir, op(), &pw("same"), &pw("same")).unwrap_err().code,
            ErrorCode::VerificationFailed
        );
        assert!(fx.vault_dir.join(rewrap_backup_name(op())).exists());
    }

    #[test]
    fn rewrap_commit_retry_and_backup_rules() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old")).unwrap();
        let live = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        // A backup that differs from the live file stops the commit.
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        fs::write(fx.vault_dir.join(rewrap_backup_name(op())), b"something else").unwrap();
        assert_eq!(
            engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap(), live);
        // A backup equal to the live file (crash after the backup) is reused.
        fs::write(fx.vault_dir.join(rewrap_backup_name(op())), &live).unwrap();
        engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap();
        // A retry after the move succeeds without doing anything.
        engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap();
        assert_eq!(fs::read(fx.vault_dir.join(rewrap_backup_name(op()))).unwrap(), live);
        let h = engine.authenticate(&fx.vault_dir, &pw("new")).unwrap();
        engine.close(h).unwrap();
    }

    #[test]
    fn rewrap_abort_rules() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old")).unwrap();
        let staged = fx.vault_dir.join(rewrap_staged_name(op()));
        // Before commit: the staged file goes away, the live file stays.
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        let live = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        engine.rewrap_abort(&fx.vault_dir, op()).unwrap();
        assert!(!staged.exists());
        assert_eq!(fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap(), live);
        // Abort with nothing staged is fine.
        engine.rewrap_abort(&fx.vault_dir, op()).unwrap();

        // Backup present and equal to live (crash between backup and move): staged removed,
        // and the backup too, so no second copy of the key stays behind.
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        fs::write(fx.vault_dir.join(rewrap_backup_name(op())), &live).unwrap();
        engine.rewrap_abort(&fx.vault_dir, op()).unwrap();
        assert!(!staged.exists());
        assert!(!fx.vault_dir.join(rewrap_backup_name(op())).exists());

        // After commit: a leftover staged file (put back by hand) is kept, nothing changes,
        // and the caller is told recovery is needed, like the worker does.
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap();
        fs::write(&staged, b"leftover").unwrap();
        let live_after = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        assert_eq!(engine.rewrap_abort(&fx.vault_dir, op()).unwrap_err().code, ErrorCode::RecoveryRequired);
        assert!(staged.exists());
        assert_eq!(fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap(), live_after);
    }

    #[test]
    fn rewrap_finish_removes_key_files_left_by_other_changes() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old")).unwrap();
        let live = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        let other = OperationId::parse("99999999-2222-4333-8444-555555555555").unwrap();
        // An earlier change stopped and left its backup, a staged file and a temporary file.
        let leftovers = [
            fx.vault_dir.join(rewrap_backup_name(other)),
            fx.vault_dir.join(rewrap_staged_name(other)),
            fx.vault_dir.join(format!("{}{KEY_TEMP_SUFFIX}", rewrap_backup_name(other))),
        ];
        for path in &leftovers {
            fs::write(path, &live).unwrap();
        }
        let unrelated = fx.vault_dir.join("masterkey.cryptomator.lockwell-old-not-an-id");
        fs::write(&unrelated, b"not a key file Lockwell wrote").unwrap();

        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap();
        assert!(engine.rewrap_finish(&fx.vault_dir, op(), &pw("new"), &pw("old")).unwrap());
        for path in &leftovers {
            assert!(!path.exists(), "{}", path.display());
        }
        assert!(unrelated.exists(), "only names Lockwell writes are removed");
        assert!(fx.vault_dir.join(MASTERKEY_FILE).exists());
    }

    #[test]
    fn rewrap_commit_needs_stage_and_matching_password() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old")).unwrap();
        assert_eq!(
            engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        let live = fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap();
        assert_eq!(
            engine.rewrap_commit(&fx.vault_dir, op(), &pw("typo")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        assert_eq!(fs::read(fx.vault_dir.join(MASTERKEY_FILE)).unwrap(), live);
        assert!(!fx.vault_dir.join(rewrap_backup_name(op())).exists());
    }

    #[test]
    fn fault_injection_and_counters() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        let ctl = engine.controller();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        ctl.fail_next("authenticate", ErrorCode::NetworkUnavailable);
        ctl.fail_next("authenticate", ErrorCode::ItemBusy);
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap_err().code, ErrorCode::NetworkUnavailable);
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap_err().code, ErrorCode::ItemBusy);
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        assert_eq!(ctl.calls("authenticate"), 3);
        assert_eq!(engine.calls("initialize"), 1);
        assert_eq!(ctl.calls("exportTree"), 0);

        // Corrupt one file: the import reports the source hash, the vault holds other bytes.
        engine.corrupt_next_import_file("Finance/notes.txt");
        let (r, imported, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &CancelToken::new()));
        r.unwrap();
        let reported = imported.iter().find(|e| e.path == "Finance/notes.txt").unwrap().sha256;
        assert_eq!(reported, Some(sha256(b"notes")));
        let (r, listed, _) = run_tree(|e, p| engine.list_tree(&h, true, e, p, &CancelToken::new()));
        r.unwrap();
        let stored = listed.iter().find(|e| e.path == "Finance/notes.txt").unwrap().sha256;
        assert_ne!(stored, reported);
        assert_ne!(MockEngine::stored_file(&fx.vault_dir, "Finance/notes.txt").unwrap(), b"notes");
        // Only the named file was corrupted.
        let other = listed.iter().find(|e| e.path == "zero.bin").unwrap().sha256;
        assert_eq!(other, Some(sha256(b"")));
        assert_eq!(ctl.total_calls(), 6);
    }

    #[test]
    fn failure_after_effect_still_changes_files() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("old")).unwrap();
        engine.rewrap_stage(&fx.vault_dir, op(), &pw("old"), &pw("new")).unwrap();
        engine.controller().fail_next_after_effect("rewrapCommit", ErrorCode::WriteOutcomeUnknown);
        assert_eq!(
            engine.rewrap_commit(&fx.vault_dir, op(), &pw("new")).unwrap_err().code,
            ErrorCode::WriteOutcomeUnknown
        );
        // The commit happened anyway: recovery code has to find that out from the files.
        assert!(fx.vault_dir.join(rewrap_backup_name(op())).exists());
        assert!(engine.authenticate(&fx.vault_dir, &pw("new")).is_ok());
    }

    #[test]
    #[should_panic(expected = "unknown mock operation name")]
    fn unknown_op_name_panics() {
        MockController::new().fail_next("teleport", ErrorCode::Internal);
    }

    #[test]
    fn mounting_is_off_by_default() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let target = MountTarget::Directory(fx.root.join("m"));
        assert!(!engine.hello().unwrap().capabilities.mount);
        assert_eq!(
            engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap_err().code,
            ErrorCode::DependencyMissing
        );
    }

    /// Like the worker (protocol section 4.11): failed writes stay with the handle, and a mount
    /// that ended without a clean answer never answers clean again.
    #[test]
    fn fake_mounts_report_failed_writes_and_ended_mounts() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        let ctl = engine.controller();
        ctl.enable_fake_mount(true);
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let target = MountTarget::Directory(fx.root.join("m"));
        engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap();
        ctl.set_failed_writes(1);
        assert_eq!(engine.mount_activity(&h).unwrap().failed_writes, 1);
        let clean = UnmountOutcome { report: CloseReport::Clean, mounted: Some(false), failed_writes: 1 };
        assert_eq!(engine.unmount_outcome(&h).unwrap(), clean);
        assert_eq!(engine.unmount_outcome(&h).unwrap(), clean, "a repeated unmount keeps the count");

        ctl.set_failed_writes(0);
        engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap();
        ctl.set_unmount_report(CloseReport::Uncertain);
        ctl.set_unmount_ends_mount(true);
        let gone = engine.unmount_outcome(&h).unwrap();
        assert!(gone.gone_uncertain());
        ctl.set_unmount_report(CloseReport::Clean);
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Uncertain, "never clean again");
        engine.close(h).unwrap();
        let engine_box: Box<dyn VaultEngine> = Box::new(engine);
        assert_eq!(engine_box.shutdown().unwrap_err().code, ErrorCode::WriteOutcomeUnknown);
    }

    #[test]
    fn fake_mount_flow() {
        let fx = fixture();
        let mut engine = MockEngine::new();
        let ctl = engine.controller();
        ctl.enable_fake_mount(true);
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let info = engine.hello().unwrap();
        assert!(info.capabilities.mount);
        assert_eq!(info.engine, ENGINE_CRYPTOMATOR_V8);
        let target = MountTarget::Directory(fx.root.join("m"));
        let m = engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap();
        assert_eq!(m.provider, MOCK_MOUNT_PROVIDER);
        assert_eq!(m.mount_point, fx.root.join("m"));
        ctl.set_unmount_report(CloseReport::OpenHandles);
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::OpenHandles);
        // Still mounted: shutdown reports it.
        let engine_box: Box<dyn VaultEngine> = Box::new(engine);
        assert_eq!(engine_box.shutdown().unwrap_err().code, ErrorCode::OpenHandles);

        let mut engine = MockEngine::with_controller(ctl.clone());
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        engine.mount(&h, &target, AccessMode::ReadOnly, "Personal").unwrap();
        // Like the worker: a second mount is ITEM_BUSY, and a mounted handle can't import.
        assert_eq!(engine.mount(&h, &target, AccessMode::ReadOnly, "Personal").unwrap_err().code, ErrorCode::ItemBusy);
        let (r, _, _) = run_tree(|e, p| engine.import_tree(&h, &fx.source, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap_err().code, ErrorCode::ItemBusy);
        ctl.set_unmount_report(CloseReport::Clean);
        match engine.close(h) {
            Err(e) => assert_eq!(e.code, ErrorCode::ItemBusy),
            Ok(()) => panic!("closing a mounted handle must fail"),
        }
        // The handle was consumed and the vault stays open, as with the worker: a new
        // authenticate is ITEM_BUSY until shutdown unmounts and closes everything.
        assert_eq!(engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap_err().code, ErrorCode::ItemBusy);
        let engine_box: Box<dyn VaultEngine> = Box::new(engine);
        engine_box.shutdown().unwrap();
        assert_eq!(ctl.calls("mount"), 3);

        // Unmounting a handle that isn't mounted is clean.
        let mut engine = MockEngine::with_controller(ctl.clone());
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
        engine.close(h).unwrap();
    }

    #[test]
    fn handles_are_bound_to_their_engine() {
        let fx = fixture();
        let mut a = MockEngine::new();
        let mut b = MockEngine::new();
        a.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = a.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let (r, _, _) = run_tree(|e, p| b.list_tree(&h, false, e, p, &CancelToken::new()));
        assert_eq!(r.unwrap_err().code, ErrorCode::Internal);
        assert_eq!(b.close(h).unwrap_err().code, ErrorCode::Internal);
    }

    #[test]
    fn mock_engine_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<MockEngine>();
        assert_send::<MockController>();
        assert_send::<VaultHandle>();
    }

    use crate::engine::{FILE_CONTENT_DIR, ITEM_METADATA_PATH};
    use lockwell_core::NoProgress;

    // ------------------------------------------------------------------ single files

    /// An open, empty vault and a source file with a known time.
    fn file_fixture() -> (Fixture, MockEngine, VaultHandle, PathBuf) {
        let fx = fixture();
        let mut engine = MockEngine::new();
        engine.initialize(&fx.vault_dir, &pw("pw")).unwrap();
        let h = engine.authenticate(&fx.vault_dir, &pw("pw")).unwrap();
        let source = fx.root.join("Passport scan.pdf");
        fs::write(&source, b"%PDF passport").unwrap();
        let t = UNIX_EPOCH + Duration::from_secs(1_650_000_000);
        File::options().write(true).open(&source).unwrap().set_modified(t).unwrap();
        (fx, engine, h, source)
    }

    fn import_file(engine: &mut MockEngine, h: &VaultHandle, source: &Path, dest: &str) -> LwResult<TreeEntry> {
        engine.import_file(h, source, dest, &mut |_: Progress| {}, &CancelToken::new())
    }

    fn export_file(engine: &mut MockEngine, h: &VaultHandle, src: &str, dest: &Path) -> LwResult<TreeEntry> {
        engine.export_file(h, src, dest, &mut |_: Progress| {}, &CancelToken::new())
    }

    fn listed_paths(engine: &mut MockEngine, h: &VaultHandle) -> Vec<String> {
        let (r, entries, _) = run_tree(|e, p| engine.list_tree(h, false, e, p, &CancelToken::new()));
        r.unwrap();
        entries.into_iter().map(|e| e.path).collect()
    }

    #[test]
    fn import_file_copies_one_file_and_never_overwrites() {
        let (fx, mut engine, h, source) = file_fixture();
        let mut seen = Vec::new();
        let entry = engine
            .import_file(&h, &source, "content/Passport scan.pdf", &mut |p: Progress| seen.push(p), &CancelToken::new())
            .unwrap();
        assert_eq!(entry.path, "content/Passport scan.pdf");
        assert_eq!(entry.kind, TreeEntryKind::File);
        assert_eq!(entry.size, 13);
        assert_eq!(entry.sha256, Some(sha256(b"%PDF passport")));
        assert_eq!(entry.mtime_ms, Some(1_650_000_000_000));
        assert_eq!(
            seen.last().map(|p| (p.phase, p.files_done, p.bytes_done)),
            Some((ProgressPhase::Encrypting, 1, 13))
        );
        assert_eq!(MockEngine::stored_file(&fx.vault_dir, "content/Passport scan.pdf").unwrap(), b"%PDF passport");
        assert_eq!(listed_paths(&mut engine, &h), ["content", "content/Passport scan.pdf"]);
        // Never overwrites, and a folder at the path is an existing item too.
        fs::write(&source, b"other bytes").unwrap();
        assert_eq!(
            import_file(&mut engine, &h, &source, "content/Passport scan.pdf").unwrap_err().code,
            ErrorCode::DestinationExists
        );
        assert_eq!(import_file(&mut engine, &h, &source, "content").unwrap_err().code, ErrorCode::DestinationExists);
        assert_eq!(MockEngine::stored_file(&fx.vault_dir, "content/Passport scan.pdf").unwrap(), b"%PDF passport");
    }

    #[test]
    fn import_file_refuses_what_the_worker_refuses() {
        let (fx, mut engine, h, source) = file_fixture();
        let code = |r: LwResult<TreeEntry>| r.unwrap_err().code;
        assert_eq!(
            code(import_file(&mut engine, &h, &fx.root.join("missing.pdf"), "content/x")),
            ErrorCode::InvalidSelection
        );
        assert_eq!(code(import_file(&mut engine, &h, &fx.source, "content/x")), ErrorCode::InvalidSelection);
        assert_eq!(code(import_file(&mut engine, &h, Path::new("relative.pdf"), "content/x")), ErrorCode::PathUnsafe);
        let link = fx.root.join("link");
        test_links::make_dir_link(&link, &fx.source);
        assert_eq!(code(import_file(&mut engine, &h, &link, "content/x")), ErrorCode::PathUnsafe);
        for bad in
            ["", "/content/x", "content/../x", "content/a:b", "content/con.txt", "content/cafe\u{301}", "content/"]
        {
            assert_eq!(code(import_file(&mut engine, &h, &source, bad)), ErrorCode::PathUnsafe, "{bad:?}");
        }
        assert!(listed_paths(&mut engine, &h).is_empty(), "a refused import adds nothing");
        // A file or a link on the way.
        import_file(&mut engine, &h, &source, "regular").unwrap();
        assert_eq!(code(import_file(&mut engine, &h, &source, "regular/x")), ErrorCode::InvalidSelection);
        engine.add_vault_symlink(&h, "dirlink").unwrap();
        assert_eq!(code(import_file(&mut engine, &h, &source, "dirlink/x")), ErrorCode::PathUnsafe);
        // Cancelled before it starts: nothing is added.
        let cancel = CancelToken::new();
        cancel.cancel();
        let r = engine.import_file(&h, &source, "content/x", &mut |_: Progress| {}, &cancel);
        assert_eq!(r.unwrap_err().code, ErrorCode::Cancelled);
        assert_eq!(listed_paths(&mut engine, &h), ["dirlink", "regular"]);
    }

    #[test]
    fn export_file_writes_a_new_file_and_never_overwrites() {
        let (fx, mut engine, h, source) = file_fixture();
        import_file(&mut engine, &h, &source, "content/Passport scan.pdf").unwrap();
        let dest = fx.root.join("restored.pdf");
        let entry = export_file(&mut engine, &h, "content/Passport scan.pdf", &dest).unwrap();
        assert_eq!(entry.path, "content/Passport scan.pdf");
        assert_eq!(entry.sha256, Some(sha256(b"%PDF passport")));
        assert_eq!(fs::read(&dest).unwrap(), b"%PDF passport");
        assert_eq!(time_to_ms(fs::metadata(&dest).unwrap().modified().unwrap()), Some(1_650_000_000_000));

        let code = |r: LwResult<TreeEntry>| r.unwrap_err().code;
        fs::write(&dest, b"keep me").unwrap();
        assert_eq!(
            code(export_file(&mut engine, &h, "content/Passport scan.pdf", &dest)),
            ErrorCode::DestinationExists
        );
        assert_eq!(fs::read(&dest).unwrap(), b"keep me");
        let out = fx.root.join("out.pdf");
        let no_parent = fx.root.join("no").join("out.pdf");
        assert_eq!(
            code(export_file(&mut engine, &h, "content/Passport scan.pdf", &no_parent)),
            ErrorCode::InvalidSelection
        );
        assert_eq!(
            code(export_file(&mut engine, &h, "content/Passport scan.pdf", Path::new("rel"))),
            ErrorCode::PathUnsafe
        );
        assert_eq!(code(export_file(&mut engine, &h, "content/missing", &out)), ErrorCode::PayloadMissing);
        assert_eq!(code(export_file(&mut engine, &h, "nowhere/x", &out)), ErrorCode::PayloadMissing);
        assert_eq!(code(export_file(&mut engine, &h, "content", &out)), ErrorCode::InvalidSelection);
        assert_eq!(
            code(export_file(&mut engine, &h, "content/Passport scan.pdf/x", &out)),
            ErrorCode::InvalidSelection
        );
        assert_eq!(code(export_file(&mut engine, &h, "content/../x", &out)), ErrorCode::PathUnsafe);
        engine.add_vault_symlink(&h, "content/link").unwrap();
        assert_eq!(code(export_file(&mut engine, &h, "content/link", &out)), ErrorCode::PathUnsafe);
        assert!(!out.exists(), "no refusal creates the destination");
    }

    #[test]
    fn metadata_round_trip_and_rules() {
        let (fx, mut engine, h, _source) = file_fixture();
        let doc = r#"{"schemaVersion":1,"kind":"file","primaryName":"Passport scan.pdf","createdAtUnix":1733300000}"#;
        assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap(), None);
        engine.write_metadata(&h, ITEM_METADATA_PATH, doc).unwrap();
        assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some(doc));
        engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap();
        assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some("{}"));
        assert_eq!(engine.read_metadata(&h, ".lockwell/other.json").unwrap(), None);
        assert_eq!(listed_paths(&mut engine, &h), [".lockwell", ".lockwell/item.json"]);
        assert_eq!(MockEngine::stored_file(&fx.vault_dir, ITEM_METADATA_PATH).unwrap(), b"{}");

        for bad in ["item.json", ".lockwell", "content/item.json", ".lockwell/../x", ".lockwell/a:b"] {
            assert_eq!(engine.write_metadata(&h, bad, "{}").unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
            assert_eq!(engine.read_metadata(&h, bad).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
        }
        for bad in ["[]", r#"{"a":1,"a":2}"#, "{", r#"{"a":1e400}"#] {
            assert_eq!(
                engine.write_metadata(&h, ITEM_METADATA_PATH, bad).unwrap_err().code,
                ErrorCode::Internal,
                "{bad}"
            );
        }
        // Damaged documents, a link and a folder, as a vault from another client could hold.
        engine.write_vault_file(&h, ".lockwell/array.json", b"[1]").unwrap();
        engine.write_vault_file(&h, ".lockwell/latin1.json", &[b'{', b'"', 0xe9, b'"', b':', b'1', b'}']).unwrap();
        engine.write_vault_file(&h, ".lockwell/folder/x", b"{}").unwrap();
        engine.add_vault_symlink(&h, ".lockwell/link.json").unwrap();
        for (path, expected) in [
            (".lockwell/array.json", ErrorCode::UnsupportedFormat),
            (".lockwell/latin1.json", ErrorCode::UnsupportedFormat),
            (".lockwell/folder", ErrorCode::InvalidSelection),
            (".lockwell/link.json", ErrorCode::PathUnsafe),
        ] {
            assert_eq!(engine.read_metadata(&h, path).unwrap_err().code, expected, "{path}");
        }
        assert_eq!(engine.write_metadata(&h, ".lockwell/folder", "{}").unwrap_err().code, ErrorCode::InvalidSelection);
        assert_eq!(engine.write_metadata(&h, ".lockwell/link.json", "{}").unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn mount_with_root_checks_the_root_like_the_worker() {
        let (fx, mut engine, h, source) = file_fixture();
        let ctl = engine.controller();
        let target = MountTarget::Directory(fx.root.join("m"));
        // Without a mount provider nothing else is looked at.
        assert_eq!(
            engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some("content")).unwrap_err().code,
            ErrorCode::DependencyMissing
        );
        ctl.enable_fake_mount(true);
        assert!(engine.hello().unwrap().capabilities.mount_root);
        import_file(&mut engine, &h, &source, "content/Passport scan.pdf").unwrap();
        engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap();
        engine.add_vault_symlink(&h, "dirlink").unwrap();
        for (root, expected) in [
            ("../content", ErrorCode::PathUnsafe),
            ("", ErrorCode::PathUnsafe),
            ("missing", ErrorCode::PayloadMissing),
            ("content/Passport scan.pdf", ErrorCode::InvalidSelection),
            ("content/Passport scan.pdf/x", ErrorCode::InvalidSelection),
            ("dirlink", ErrorCode::PathUnsafe),
        ] {
            let r = engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some(root));
            assert_eq!(r.unwrap_err().code, expected, "{root:?}");
        }
        assert!(ctl.mount_roots().is_empty(), "nothing was mounted");
        engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some(FILE_CONTENT_DIR)).unwrap();
        assert_eq!(
            engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some("content")).unwrap_err().code,
            ErrorCode::ItemBusy
        );
        // Like the worker: no import and no metadata write while mounted. Reads work.
        assert_eq!(import_file(&mut engine, &h, &source, "content/y").unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap_err().code, ErrorCode::ItemBusy);
        assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some("{}"));
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
        engine.mount_with_root(&h, &target, AccessMode::ReadOnly, "P", None).unwrap();
        engine.unmount(&h).unwrap();
        engine.mount(&h, &target, AccessMode::ReadOnly, "P").unwrap();
        engine.unmount(&h).unwrap();
        assert_eq!(ctl.mount_roots(), [Some("content".to_string()), None, None]);
        assert_eq!(ctl.calls("mount"), 11);
    }

    #[test]
    fn programs_on_the_mount_are_played_with_the_vault_file_helpers() {
        let (fx, mut engine, h, source) = file_fixture();
        import_file(&mut engine, &h, &source, "content/Passport scan.pdf").unwrap();
        // An editor's save and its lock file next to the document.
        engine.write_vault_file(&h, "content/~$Passport scan.pdf", b"lock").unwrap();
        engine.write_vault_file(&h, "content/Passport scan.pdf", b"saved").unwrap();
        engine.write_vault_file(&h, "content/new folder/notes.txt", b"n").unwrap();
        assert_eq!(MockEngine::stored_file(&fx.vault_dir, "content/Passport scan.pdf").unwrap(), b"saved");
        assert_eq!(
            listed_paths(&mut engine, &h),
            [
                "content",
                "content/Passport scan.pdf",
                "content/new folder",
                "content/new folder/notes.txt",
                "content/~$Passport scan.pdf"
            ]
        );
        assert_eq!(engine.remove_vault_item(&h, "content/new folder").unwrap_err().code, ErrorCode::DestinationExists);
        engine.remove_vault_item(&h, "content/new folder/notes.txt").unwrap();
        engine.remove_vault_item(&h, "content/new folder").unwrap();
        assert_eq!(engine.remove_vault_item(&h, "content/none").unwrap_err().code, ErrorCode::PayloadMissing);
        assert_eq!(engine.write_vault_file(&h, "content", b"x").unwrap_err().code, ErrorCode::InvalidSelection);
        assert_eq!(engine.write_vault_file(&h, "content/../x", b"x").unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(
            engine.write_vault_file(&h, "content/Passport scan.pdf/x", b"x").unwrap_err().code,
            ErrorCode::InvalidSelection
        );
    }

    #[test]
    fn fault_injection_reaches_the_single_file_operations() {
        let (fx, mut engine, h, source) = file_fixture();
        engine.fail_next("importFile", ErrorCode::NetworkUnavailable);
        assert_eq!(import_file(&mut engine, &h, &source, "content/x").unwrap_err().code, ErrorCode::NetworkUnavailable);
        assert!(listed_paths(&mut engine, &h).is_empty());
        engine.controller().fail_next_after_effect("importFile", ErrorCode::WriteOutcomeUnknown);
        assert_eq!(
            import_file(&mut engine, &h, &source, "content/x").unwrap_err().code,
            ErrorCode::WriteOutcomeUnknown
        );
        assert_eq!(listed_paths(&mut engine, &h), ["content", "content/x"], "the copy happened anyway");
        engine.corrupt_next_import_file("content/y");
        let entry = import_file(&mut engine, &h, &source, "content/y").unwrap();
        assert_ne!(Some(sha256(&MockEngine::stored_file(&fx.vault_dir, "content/y").unwrap())), entry.sha256);
        for op in ["exportFile", "writeMetadata", "readMetadata"] {
            engine.fail_next(op, ErrorCode::NetworkUnavailable);
        }
        let out = fx.root.join("out");
        assert_eq!(export_file(&mut engine, &h, "content/x", &out).unwrap_err().code, ErrorCode::NetworkUnavailable);
        assert_eq!(
            engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap_err().code,
            ErrorCode::NetworkUnavailable
        );
        assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap_err().code, ErrorCode::NetworkUnavailable);
        for op in ["importFile", "exportFile", "writeMetadata", "readMetadata"] {
            assert!(engine.calls(op) >= 1, "{op}");
        }
    }

    /// An engine that implements only the required methods, like a wrapper written before
    /// single files existed. The new methods fail closed.
    struct OldWrapper(MockEngine);

    impl VaultEngine for OldWrapper {
        fn hello(&mut self) -> LwResult<EngineInfo> {
            self.0.hello()
        }
        fn initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId> {
            self.0.initialize(vault_dir, password)
        }
        fn authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle> {
            self.0.authenticate(vault_dir, password)
        }
        fn import_tree(
            &mut self,
            vault: &VaultHandle,
            source_root: &Path,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.0.import_tree(vault, source_root, on_entry, progress, cancel)
        }
        fn list_tree(
            &mut self,
            vault: &VaultHandle,
            hashes: bool,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.0.list_tree(vault, hashes, on_entry, progress, cancel)
        }
        fn export_tree(
            &mut self,
            vault: &VaultHandle,
            dest_root: &Path,
            on_entry: &mut dyn FnMut(TreeEntry),
            progress: &mut dyn ProgressSink,
            cancel: &CancelToken,
        ) -> LwResult<TreeSummary> {
            self.0.export_tree(vault, dest_root, on_entry, progress, cancel)
        }
        fn close(&mut self, vault: VaultHandle) -> LwResult<()> {
            self.0.close(vault)
        }
        fn rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()> {
            self.0.rewrap_stage(vault_dir, op, old, new)
        }
        fn rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()> {
            self.0.rewrap_commit(vault_dir, op, new)
        }
        fn rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool> {
            self.0.rewrap_finish(vault_dir, op, new, old)
        }
        fn rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()> {
            self.0.rewrap_abort(vault_dir, op)
        }
        fn rewrap_status(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<crate::engine::RewrapStatus> {
            self.0.rewrap_status(vault_dir, op)
        }
        fn mount(
            &mut self,
            vault: &VaultHandle,
            target: &MountTarget,
            mode: AccessMode,
            volume_name: &str,
        ) -> LwResult<MountInfo> {
            self.0.mount(vault, target, mode, volume_name)
        }
        fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport> {
            self.0.unmount(vault)
        }
        fn shutdown(self: Box<Self>) -> LwResult<()> {
            Box::new(self.0).shutdown()
        }
    }

    #[test]
    fn wrappers_that_dont_forward_the_new_methods_fail_closed() {
        let (fx, engine, _, source) = file_fixture();
        engine.controller().enable_fake_mount(true);
        let mut old = OldWrapper(MockEngine::with_controller(engine.controller()));
        drop(engine);
        let vault = fx.root.join("v2");
        old.initialize(&vault, &pw("pw")).unwrap();
        let h = old.authenticate(&vault, &pw("pw")).unwrap();
        let none = CancelToken::new();
        let code = |e: LwError| (e.code, e.message.contains("doesn't implement"));
        assert_eq!(
            code(old.import_file(&h, &source, "content/x", &mut NoProgress, &none).unwrap_err()),
            (ErrorCode::Internal, true)
        );
        assert_eq!(
            code(old.export_file(&h, "content/x", &fx.root.join("o"), &mut NoProgress, &none).unwrap_err()),
            (ErrorCode::Internal, true)
        );
        assert_eq!(code(old.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap_err()), (ErrorCode::Internal, true));
        assert_eq!(code(old.read_metadata(&h, ITEM_METADATA_PATH).unwrap_err()), (ErrorCode::Internal, true));
        let target = MountTarget::Directory(fx.root.join("m"));
        assert_eq!(
            code(old.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some("content")).unwrap_err()),
            (ErrorCode::Internal, true)
        );
        // Without a root it's the same as `mount`.
        old.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", None).unwrap();
        assert_eq!(old.unmount(&h).unwrap(), CloseReport::Clean);
    }

    mod test_links {
        use std::path::Path;

        /// Create a directory link at `link` pointing to `target`: a symbolic link on Unix,
        /// a junction on Windows (junctions don't need administrator rights).
        pub fn make_dir_link(link: &Path, target: &Path) {
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, link).unwrap();
            #[cfg(windows)]
            super::super::win_junction::create(link, target).unwrap();
        }
    }
}

/// Junction creation for tests on Windows (no administrator rights needed, unlike symlinks).
#[cfg(all(test, windows))]
pub(crate) mod win_junction {
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    pub fn create(link: &Path, target: &Path) -> io::Result<()> {
        let target = fs::canonicalize(target)?;
        let target = target.to_str().ok_or_else(|| io::Error::other("target isn't Unicode"))?;
        let target = target.strip_prefix(r"\\?\").unwrap_or(target);
        let substitute: Vec<u16> = format!(r"\??\{target}").encode_utf16().collect();
        let print: Vec<u16> = target.encode_utf16().collect();
        let sub_bytes = substitute.len() * 2;
        let print_bytes = print.len() * 2;
        let data_len = 8 + sub_bytes + 2 + print_bytes + 2;
        let to_u16 = |n: usize| u16::try_from(n).map_err(|_| io::Error::other("junction target too long"));

        let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len);
        buf.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend(to_u16(data_len)?.to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        buf.extend(to_u16(sub_bytes)?.to_le_bytes());
        buf.extend(to_u16(sub_bytes + 2)?.to_le_bytes());
        buf.extend(to_u16(print_bytes)?.to_le_bytes());
        for unit in substitute.iter().chain(std::iter::once(&0)).chain(print.iter()).chain(std::iter::once(&0)) {
            buf.extend(unit.to_le_bytes());
        }

        fs::create_dir(link)?;
        let dir = OpenOptions::new()
            .access_mode(GENERIC_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(link)?;
        let mut returned = 0u32;
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("reparse buffer too long"))?;
        // SAFETY: `dir` keeps the handle open for the whole call. `buf` is an initialised
        // buffer of `len` bytes that outlives the call. There is no output buffer and no
        // OVERLAPPED structure (synchronous call), and `returned` is a valid u32 location.
        let ok = unsafe {
            DeviceIoControl(
                dir.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr().cast(),
                len,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
