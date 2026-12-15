//! The engine boundary (plan sections 3.2, 4.2 and 12.1).
//!
//! [`VaultEngine`] is the only way the rest of Lockwell touches encrypted data. The real
//! implementation is [`crate::worker::WorkerEngine`], which drives the Java worker. Tests of
//! higher layers use `MockEngine` (feature `mock`).
//!
//! Every error is a core [`LwError`]. Implementations fail closed: anything unexpected
//! from the backend becomes an error, never a guess.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use lockwell_core::{
    AccessMode, CancelToken, EngineVaultId, ErrorCode, LwError, LwResult, OperationId, ProgressSink, Secret,
};

/// Name of the Cryptomator masterkey file inside a vault directory.
pub const MASTERKEY_FILE: &str = "masterkey.cryptomator";
/// Name of the Cryptomator vault config file inside a vault directory.
pub const VAULT_CONFIG_FILE: &str = "vault.cryptomator";
/// Prefix of the staged masterkey written by `rewrapStage`.
pub const REWRAP_STAGED_PREFIX: &str = "masterkey.cryptomator.lockwell-new-";
/// Prefix of the masterkey backup written by `rewrapCommit`.
pub const REWRAP_BACKUP_PREFIX: &str = "masterkey.cryptomator.lockwell-old-";

/// Folder of Lockwell's own encrypted metadata inside a vault. `write_metadata` and
/// `read_metadata` only accept paths under it (protocol section 4.16).
pub const METADATA_DIR: &str = ".lockwell";
/// Vault path of a protected file's app metadata (`{"schemaVersion":1,"kind":"file",...}`).
pub const ITEM_METADATA_PATH: &str = ".lockwell/item.json";
/// Vault folder that holds a protected file and whatever its editors add next to it. A file's
/// vault is mounted with this folder as the mount root, so `.lockwell/` is never visible.
pub const FILE_CONTENT_DIR: &str = "content";
/// Largest metadata document, in UTF-8 bytes (protocol section 4.16).
pub const METADATA_MAX_BYTES: usize = 64 * 1024;
/// Deepest nesting of objects and arrays in a metadata document. The top-level object is 1.
pub const METADATA_MAX_DEPTH: usize = 32;

/// File name of the staged new masterkey for a password change (protocol section 4.8).
pub fn rewrap_staged_name(op: OperationId) -> String {
    format!("{REWRAP_STAGED_PREFIX}{}", op.to_canonical())
}

/// File name of the old masterkey backup for a password change (protocol section 4.9).
pub fn rewrap_backup_name(op: OperationId) -> String {
    format!("{REWRAP_BACKUP_PREFIX}{}", op.to_canonical())
}

/// Kind of an item inside a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TreeEntryKind {
    File,
    Dir,
    /// Only reported by `list_tree` for vaults made by other clients. Lockwell treats it
    /// as unsupported content.
    Symlink,
}

/// One item reported by `import_tree`, `list_tree` or `export_tree`, or the one file copied by
/// `import_file` or `export_file`.
///
/// `path` is relative to the vault root, `/` separated, NFC, with no empty, `.` or `..`
/// component (checked by [`crate::protocol::is_valid_vault_path`]). It's a decrypted inner
/// name: never log it or put it on shared storage. `Debug` shows only its length and a
/// per-process tag, and only whether a hash is present.
#[derive(Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub kind: TreeEntryKind,
    /// Bytes for files. 0 for directories.
    pub size: u64,
    /// Milliseconds since the Unix epoch, if known.
    pub mtime_ms: Option<i64>,
    /// SHA-256 of the cleartext bytes. Always present for files from `import_tree` and
    /// `export_tree`, and from `list_tree` with `hashes == true`. Never present for
    /// directories and links.
    pub sha256: Option<[u8; 32]>,
}

impl fmt::Debug for TreeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The path is a decrypted inner name and the hash identifies the cleartext content.
        // A stray `{:?}` in a log must reveal neither.
        f.debug_struct("TreeEntry")
            .field("path", &RedactedPath(&self.path))
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("mtime_ms", &self.mtime_ms)
            .field("sha256", &self.sha256.map(|_| HashPresent))
            .finish()
    }
}

/// `Debug` form of a decrypted path: its length in bytes and a 32-bit tag from SipHash
/// with a random key made once per process. The tag tells paths apart within 1 process
/// (the same path always gets the same tag), but it can't be compared across processes or
/// checked against guessed names without the key, which never leaves memory.
struct RedactedPath<'a>(&'a str);

impl fmt::Debug for RedactedPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use std::hash::BuildHasher;
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let tag = KEY.get_or_init(RandomState::new).hash_one(self.0) >> 32;
        write!(f, "<redacted, {} bytes, tag {tag:08x}>", self.0.len())
    }
}

/// `Debug` form of a present hash.
struct HashPresent;

impl fmt::Debug for HashPresent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Counts returned by the tree operations. They always match the entries reported:
/// `files` file entries, `dirs` directory entries, `bytes` the sum of file sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeSummary {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// What the engine supports on this machine. Operations it doesn't support fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EngineCapabilities {
    pub initialize: bool,
    pub authenticate: bool,
    pub import_tree: bool,
    pub list_tree: bool,
    pub export_tree: bool,
    pub rewrap: bool,
    /// `import_file` (protocol section 4.14).
    pub import_file: bool,
    /// `export_file` (protocol section 4.15).
    pub export_file: bool,
    /// `write_metadata` and `read_metadata` (protocol section 4.16).
    pub metadata: bool,
    /// `mount_with_root` with a root (protocol section 4.11).
    pub mount_root: bool,
    /// `audit_vault` (protocol section 4.18).
    pub audit_vault: bool,
    /// `list_readable` and `export_readable` (protocol sections 4.5 and 4.6, `skipDamaged`).
    pub skip_damaged: bool,
    /// `mount_activity` (protocol section 4.17).
    pub mount_activity: bool,
    /// Unmounts and mount activity count the files whose changes failed to reach storage, and
    /// an unmount says whether the mount is still there (protocol section 4.11).
    pub failed_writes: bool,
    /// `set_read_only` (protocol section 4.19).
    pub read_only_switch: bool,
    /// True only when at least one local, single-user mount provider is available.
    pub mount: bool,
    pub mount_providers: Vec<String>,
}

/// Engine identity from `hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInfo {
    pub protocol_version: u32,
    /// Vault format family, for example `cryptomator-v8` (matches the descriptor `engine`).
    pub engine: String,
    pub engine_version: String,
    /// Version of the runtime hosting the engine (the Java version for the worker).
    pub runtime_version: String,
    pub capabilities: EngineCapabilities,
}

/// Where to mount a decrypted view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountTarget {
    /// A drive letter root on Windows, for example `V` gives `V:\`.
    DriveLetter(char),
    /// An existing, empty, private directory (macOS, Linux, or a verified local directory
    /// mount on Windows). Must be absolute.
    Directory(PathBuf),
}

impl MountTarget {
    /// The `mountPoint` string sent to the engine. Fails with `PATH_UNSAFE` for anything
    /// that isn't an ASCII drive letter on Windows or an absolute UTF-8 directory path.
    pub fn to_wire(&self) -> LwResult<String> {
        match self {
            MountTarget::DriveLetter(c) => {
                if !cfg!(windows) {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "drive letter mounts exist only on Windows"));
                }
                if !c.is_ascii_alphabetic() {
                    return Err(LwError::new(ErrorCode::PathUnsafe, "mount drive letter must be A to Z"));
                }
                Ok(format!("{}:\\", c.to_ascii_uppercase()))
            }
            MountTarget::Directory(p) => Ok(absolute_utf8(p, "mount point")?.to_string()),
        }
    }
}

/// A ready mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_point: PathBuf,
    pub provider: String,
}

/// What is happening on a mount, from [`VaultEngine::mount_activity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountActivity {
    /// Files and folders open through the mount right now.
    pub open_handles: u64,
    /// Time since a file or folder was last opened or closed through the mount. Zero while
    /// anything is open.
    pub idle: Duration,
    /// Files whose changes failed to reach storage through the mount so far. 0 from an engine
    /// that doesn't count them.
    pub failed_writes: u64,
}

/// The result of [`VaultEngine::audit_vault`]: how many items the vault's storage holds and
/// how many a listing shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VaultAudit {
    pub listed_items: u64,
    pub stored_items: u64,
    /// Items in the storage that no listing shows (names that don't decrypt, damaged folder
    /// records, folders no item points to). Only 0 means every item can be read and copied.
    pub hidden_items: u64,
}

/// One key file of a password change, compared byte for byte with the live key file
/// (protocol section 4.10, `rewrapStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyFileState {
    Missing,
    /// The same bytes as the live key file.
    SameAsLive,
    /// Different bytes, or there's no live key file to compare with.
    Differs,
}

/// The key files of one password change, as [`VaultEngine::rewrap_status`] found them.
/// Whether a change was committed is decided from these, never from which password opens
/// the vault: a vault opens with whichever password its live key file has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewrapStatus {
    /// `masterkey.cryptomator` exists.
    pub live: bool,
    /// `masterkey.cryptomator.lockwell-new-<op>`.
    pub staged: KeyFileState,
    /// `masterkey.cryptomator.lockwell-old-<op>`.
    pub backup: KeyFileState,
}

/// Outcome of a graceful unmount (plan section 12.1). Anything but `Clean` means the mount
/// is still in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReport {
    /// The mount is gone and the filesystem was flushed.
    Clean,
    /// Files are open in the mount. Ask the user to close them.
    OpenHandles,
    /// The backing storage can't be reached. Writes may be pending.
    StorageUnavailable,
    /// The engine can't tell whether writes reached storage.
    Uncertain,
}

/// The whole answer of a graceful unmount, from [`VaultEngine::unmount_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnmountOutcome {
    pub report: CloseReport,
    /// Whether the mount is still there. `None` when the engine doesn't say: then only
    /// [`CloseReport::Clean`] means it's gone.
    pub mounted: Option<bool>,
    /// Files whose changes failed to reach storage through the handle's mounts. The count
    /// stays with the handle, so a repeated unmount reports it again. 0 from an engine that
    /// doesn't count them. A clean unmount with failed writes left a consistent vault, but the
    /// last changes to those files are lost.
    pub failed_writes: u64,
}

impl UnmountOutcome {
    /// The mount is gone, but the engine couldn't confirm that every change reached storage
    /// (the volume went away by itself, its file system didn't stop in time, or the final
    /// flush failed). Retrying can't change that: the engine answers the same from now on.
    pub fn gone_uncertain(&self) -> bool {
        self.report != CloseReport::Clean && self.mounted == Some(false)
    }
}

/// An authenticated vault inside one engine instance.
///
/// Holds the engine's opaque handle and the vault ID taken from the verified vault config.
/// It's bound to the engine instance that issued it and can't be cloned, so a handle can't
/// outlive or escape its session by accident.
pub struct VaultHandle {
    wire: String,
    vault_id: EngineVaultId,
    instance: u64,
    key_file_restored: bool,
}

impl VaultHandle {
    pub(crate) fn new(wire: String, vault_id: EngineVaultId, instance: u64) -> Self {
        Self { wire, vault_id, instance, key_file_restored: false }
    }

    pub(crate) fn with_key_file_restored(mut self, restored: bool) -> Self {
        self.key_file_restored = restored;
        self
    }

    /// The item's key file was missing or damaged when it was opened, and the engine put its
    /// spare copy back. The user should know that something happened to the item's files.
    pub fn key_file_restored(&self) -> bool {
        self.key_file_restored
    }

    /// The authenticated engine vault ID. Compare it with the descriptor's `engineVaultId`.
    pub fn engine_vault_id(&self) -> EngineVaultId {
        self.vault_id
    }

    pub(crate) fn wire(&self) -> &str {
        &self.wire
    }

    /// Fails with `INTERNAL` unless this handle was issued by the engine instance `instance`.
    pub(crate) fn check_owner(&self, instance: u64) -> LwResult<()> {
        if self.instance == instance {
            Ok(())
        } else {
            Err(LwError::internal("vault handle belongs to a different engine instance"))
        }
    }
}

impl fmt::Debug for VaultHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The wire handle is a capability for the worker. Keep it out of logs.
        f.debug_struct("VaultHandle")
            .field("vault_id", &self.vault_id)
            .field("engine_instance", &self.instance)
            .finish()
    }
}

/// A new process-unique engine instance number, used to bind handles to their engine.
pub(crate) fn next_engine_instance() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The engine boundary. One engine instance serves one operation or one unlocked item.
///
/// Calls run one at a time (`&mut self`). Passwords are borrowed and never stored.
/// Paths must be absolute: relative paths fail with `PATH_UNSAFE`.
pub trait VaultEngine: Send {
    /// Engine identity and capabilities.
    fn hello(&mut self) -> LwResult<EngineInfo>;

    /// Create a new vault in `vault_dir`, which mustn't exist yet (its parent must).
    /// `DESTINATION_EXISTS` if it does. Returns the new vault's ID.
    fn initialize(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<EngineVaultId>;

    /// Unlock the vault in `vault_dir` without mounting it. Wrong password or damaged key
    /// file: `AUTH_FAILED_OR_KEY_METADATA_INVALID`. Missing files: `PAYLOAD_MISSING`.
    fn authenticate(&mut self, vault_dir: &Path, password: &Secret) -> LwResult<VaultHandle>;

    /// Copy the cleartext tree under `source_root` into the empty vault root, never
    /// following links. Each copied item is reported to `on_entry` with the size and
    /// SHA-256 of the bytes actually read. Links, reparse points and special files stop the
    /// copy with `PATH_UNSAFE`. A non-empty vault gives `DESTINATION_EXISTS`.
    fn import_tree(
        &mut self,
        vault: &VaultHandle,
        source_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary>;

    /// Report every item in the vault. With `hashes`, every file is read in full and its
    /// SHA-256 included.
    fn list_tree(
        &mut self,
        vault: &VaultHandle,
        hashes: bool,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary>;

    /// Copy the whole vault to `dest_root`, which mustn't exist (its parent must). Each
    /// written item is reported with the hash of the bytes written. On failure `dest_root`
    /// is left in place for the caller to inspect.
    fn export_tree(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary>;

    /// [`VaultEngine::list_tree`] with hashes that goes on past damage: the path of each file
    /// whose content doesn't decrypt, and of each folder whose record can't be read, goes to
    /// `on_damaged` instead of ending the listing. What a damaged folder holds isn't listed,
    /// and the summary counts only what can be read. An error of the storage still ends it.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn list_readable(
        &mut self,
        vault: &VaultHandle,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let _ = (vault, on_entry, on_damaged, progress, cancel);
        Err(not_implemented("listing past damaged items"))
    }

    /// [`VaultEngine::export_tree`] that leaves damaged items out and reports them as
    /// [`VaultEngine::list_readable`] does. Nothing of a damaged item is left in `dest_root`.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn export_readable(
        &mut self,
        vault: &VaultHandle,
        dest_root: &Path,
        on_entry: &mut dyn FnMut(TreeEntry),
        on_damaged: &mut dyn FnMut(String),
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeSummary> {
        let _ = (vault, dest_root, on_entry, on_damaged, progress, cancel);
        Err(not_implemented("exporting past damaged items"))
    }

    /// Close the vault and destroy the engine's key copy. Unmount first: closing a mounted
    /// handle fails with `ITEM_BUSY`, and the vault then stays open inside the engine until
    /// `shutdown`, which unmounts gracefully.
    fn close(&mut self, vault: VaultHandle) -> LwResult<()>;

    /// Stage a password change: write `masterkey.cryptomator.lockwell-new-<op>` next to the
    /// live key file and verify it. The live key file is unchanged.
    fn rewrap_stage(&mut self, vault_dir: &Path, op: OperationId, old: &Secret, new: &Secret) -> LwResult<()>;

    /// Back up the live key file to `...lockwell-old-<op>` and atomically replace it with the
    /// staged one, then verify `new` against it. `WRITE_OUTCOME_UNKNOWN` if the outcome of
    /// the replace can't be known.
    fn rewrap_commit(&mut self, vault_dir: &Path, op: OperationId, new: &Secret) -> LwResult<()>;

    /// Check that the live key file accepts `new` and rejects `old`, then delete the backup
    /// and any leftover staged file. Returns whether `old` is now rejected. Refuses with
    /// `RECOVERY_REQUIRED`, changing nothing, when the key files show the commit didn't happen
    /// (a staged file that differs from the live one, or a backup equal to it). With no live
    /// key file and only the staged one left, that one is put at the live name first.
    fn rewrap_finish(&mut self, vault_dir: &Path, op: OperationId, new: &Secret, old: &Secret) -> LwResult<bool>;

    /// Delete the staged file for `op` if the commit didn't happen (the live file still
    /// equals the backup, or no backup exists). With no live key file, the backup is put back
    /// at the live name first. Refuses with `RECOVERY_REQUIRED`, deleting nothing, when the
    /// commit happened or no key file could be the live one.
    fn rewrap_abort(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<()>;

    /// Which key files of password change `op` exist and how they compare with the live key
    /// file, byte for byte (protocol section 4.10). Reads only, needs no password.
    ///
    /// The default implementation refuses with `INTERNAL`, so recovery fails closed with an
    /// engine that can't tell. Wrappers must forward this method.
    fn rewrap_status(&mut self, vault_dir: &Path, op: OperationId) -> LwResult<RewrapStatus> {
        let _ = (vault_dir, op);
        Err(not_implemented("reporting a password change's key files"))
    }

    /// Mount the decrypted view. `DEPENDENCY_MISSING` without a local mount provider,
    /// `MOUNT_FAILED` if mounting fails.
    fn mount(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        mode: AccessMode,
        volume_name: &str,
    ) -> LwResult<MountInfo>;

    /// Graceful unmount only. Anything but [`CloseReport::Clean`] leaves the mount in place,
    /// unless [`VaultEngine::unmount_outcome`] says it's gone.
    fn unmount(&mut self, vault: &VaultHandle) -> LwResult<CloseReport>;

    /// [`VaultEngine::unmount`] with the whole answer: whether the mount is still there, and
    /// how many files' changes failed to reach storage (protocol section 4.11).
    ///
    /// The default implementation calls `unmount` and reports no failed writes, and a mount
    /// state only for a clean unmount. Wrappers must forward this method.
    fn unmount_outcome(&mut self, vault: &VaultHandle) -> LwResult<UnmountOutcome> {
        let report = self.unmount(vault)?;
        Ok(UnmountOutcome { report, mounted: (report == CloseReport::Clean).then_some(false), failed_writes: 0 })
    }

    /// Like [`VaultEngine::mount`], but with `root` the mount shows only that vault folder
    /// (a `/` separated vault path such as [`FILE_CONTENT_DIR`]) and nothing outside it can be
    /// reached through the mount: no path leads out, and no link is ever followed. Open files
    /// block the unmount as for a whole vault. `None` mounts the whole vault, exactly like
    /// `mount`.
    ///
    /// `root` must follow the vault path grammar (`PATH_UNSAFE`) and name an existing folder
    /// with no link on the way: missing is `PAYLOAD_MISSING`, a link `PATH_UNSAFE`, a file
    /// `INVALID_SELECTION`. Nothing is mounted when it's refused.
    ///
    /// The default implementation serves `None` through `mount` and refuses a root with
    /// `INTERNAL`. Wrappers must forward this method.
    fn mount_with_root(
        &mut self,
        vault: &VaultHandle,
        target: &MountTarget,
        mode: AccessMode,
        volume_name: &str,
        root: Option<&str>,
    ) -> LwResult<MountInfo> {
        match root {
            None => self.mount(vault, target, mode, volume_name),
            Some(_) => Err(not_implemented("mounting a vault folder")),
        }
    }

    /// Copy the one regular local file `source_file` to the new vault path `dest_path` (for
    /// example `content/Passport.pdf`), never following a link and never overwriting. Missing
    /// folders on the vault path are created. Returns the one entry, with the size and SHA-256
    /// of the bytes actually read and the source's modification time, which the copy gets too.
    ///
    /// Refusals: a mounted handle `ITEM_BUSY`. `source_file` missing or a folder
    /// `INVALID_SELECTION`, a link, junction, reparse point (cloud placeholders included) or
    /// special file `PATH_UNSAFE`. `dest_path` outside the vault path grammar or with a name
    /// that isn't portable `PATH_UNSAFE`, an existing item there `DESTINATION_EXISTS`, a link on
    /// the way `PATH_UNSAFE`, a file on the way `INVALID_SELECTION`. On a failure after the copy
    /// started, the partial file stays in the vault, as for `import_tree`: discard the vault.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn import_file(
        &mut self,
        vault: &VaultHandle,
        source_file: &Path,
        dest_path: &str,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        let _ = (vault, source_file, dest_path, progress, cancel);
        Err(not_implemented("importing a single file"))
    }

    /// Copy the regular vault file `src_path` to the new local file `dest_file`, whose parent
    /// must exist. Never follows a link in the vault and never overwrites. Returns the one
    /// entry, with the SHA-256 of the bytes written. The copy gets the vault file's
    /// modification time.
    ///
    /// Refusals: `src_path` outside the grammar `PATH_UNSAFE`, missing `PAYLOAD_MISSING`, a
    /// folder (or a file on the way) `INVALID_SELECTION`, a link anywhere on the way
    /// `PATH_UNSAFE`. `dest_file` relative `PATH_UNSAFE`, existing `DESTINATION_EXISTS`, parent
    /// missing `INVALID_SELECTION`. On a failure after `dest_file` was created it's left in
    /// place for the caller to inspect, as for `export_tree`.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn export_file(
        &mut self,
        vault: &VaultHandle,
        src_path: &str,
        dest_file: &Path,
        progress: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> LwResult<TreeEntry> {
        let _ = (vault, src_path, dest_file, progress, cancel);
        Err(not_implemented("exporting a single file"))
    }

    /// Write the JSON object `json` to the vault path `path` under [`METADATA_DIR`],
    /// replacing an existing document atomically inside the vault, then read it back. It's
    /// encrypted like any vault file.
    ///
    /// Refusals: a mounted handle `ITEM_BUSY`. `path` not under `.lockwell/` or with a name
    /// that isn't portable `PATH_UNSAFE`, a link at or on the way to it `PATH_UNSAFE`, a folder
    /// there `INVALID_SELECTION`. A document that breaks [`metadata_json_problem`] is a caller
    /// bug: `INTERNAL`, and nothing is written.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn write_metadata(&mut self, vault: &VaultHandle, path: &str, json: &str) -> LwResult<()> {
        let _ = (vault, path, json);
        Err(not_implemented("writing metadata"))
    }

    /// Read the metadata document at `path` under [`METADATA_DIR`]. `Ok(None)` when it (or a
    /// folder on the way) doesn't exist. Path rules as for `write_metadata`. A document that
    /// is larger than [`METADATA_MAX_BYTES`], isn't UTF-8 or breaks [`metadata_json_problem`]
    /// is `UNSUPPORTED_FORMAT`.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn read_metadata(&mut self, vault: &VaultHandle, path: &str) -> LwResult<Option<String>> {
        let _ = (vault, path);
        Err(not_implemented("reading metadata"))
    }

    /// Count the items the vault's storage holds against the items a listing shows (protocol
    /// section 4.18). A listing silently leaves out items the engine can't read, so every check
    /// built on listings agrees with a tree that lacks them. Before anything deletes a vault
    /// whose contents were copied out, this must report no hidden items. Nothing is changed.
    ///
    /// Refusals: a mounted handle `ITEM_BUSY`, a missing content folder `PAYLOAD_MISSING`.
    ///
    /// The default implementation refuses with `INTERNAL`, so a caller that requires the
    /// check fails closed. Wrappers must forward this method.
    fn audit_vault(&mut self, vault: &VaultHandle, cancel: &CancelToken) -> LwResult<VaultAudit> {
        let _ = (vault, cancel);
        Err(not_implemented("auditing a vault"))
    }

    /// What is happening on the mount of `vault` (protocol section 4.17): open files and
    /// folders, the time since one was last opened or closed, and the files whose changes
    /// failed to reach storage. `INVALID_SELECTION` when the handle isn't mounted.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn mount_activity(&mut self, vault: &VaultHandle) -> LwResult<MountActivity> {
        let _ = vault;
        Err(not_implemented("reporting mount activity"))
    }

    /// Make the mount of `vault` refuse every change from now on, until it's unmounted
    /// (protocol section 4.19). Reading still works. A change refused because of it counts as
    /// a failed write. The controller uses it when another device took the item over while it
    /// was unlocked here.
    ///
    /// The default implementation refuses with `INTERNAL`. Wrappers must forward this method.
    fn set_read_only(&mut self, vault: &VaultHandle) -> LwResult<()> {
        let _ = vault;
        Err(not_implemented("switching a mount to read-only"))
    }

    /// True when the engine's process has exited (it crashed or was killed). Every mount it
    /// served is then gone with it on Windows (a WinFsp volume lives in the process that
    /// serves it), and nothing it had open can be flushed any more. The default says false,
    /// so a wrapper that doesn't forward it never makes a live engine look gone.
    fn has_exited(&mut self) -> bool {
        false
    }

    /// Close every vault (graceful unmounts only) and stop the engine. `OPEN_HANDLES` if a
    /// mount can't be removed. The engine then keeps the mount alive and retries by itself.
    fn shutdown(self: Box<Self>) -> LwResult<()>;
}

fn not_implemented(what: &str) -> LwError {
    LwError::internal(format!("engine: this engine doesn't implement {what}"))
}

/// The portable name rule of the worker (`Names.java`, protocol section 3) and of
/// `lockwell_storage::names::check_portable_name`, for an NFC name: not empty, `.` or `..`, no
/// character below U+0020, none of `< > : " | ? * / \`, no trailing dot or space, not a Windows
/// device name, at most 255 UTF-16 units and 255 UTF-8 bytes. Returns a short reason that
/// never repeats the name.
pub(crate) fn portable_name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty name");
    }
    if name == "." || name == ".." {
        return Some("'.' or '..'");
    }
    if name.chars().any(|c| u32::from(c) < 0x20) {
        return Some("control character in a name");
    }
    if name.chars().any(|c| "<>:\"|?*/\\".contains(c)) {
        return Some("a name contains a character that isn't allowed on every platform");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Some("a name ends with a dot or a space");
    }
    // Windows ignores trailing spaces (U+0020 only) in a device name. `trim_end` would also
    // drop other white space and refuse names the worker and `check_portable_name` accept.
    let base = name.split('.').next().unwrap_or_default().to_uppercase();
    let base = base.trim_end_matches(' ');
    let device_digit = |c: char| c.is_ascii_digit() || matches!(c, '\u{b9}' | '\u{b2}' | '\u{b3}');
    let numbered = base.chars().count() == 4
        && (base.starts_with("COM") || base.starts_with("LPT"))
        && base.chars().nth(3).is_some_and(device_digit);
    if matches!(base, "CON" | "PRN" | "AUX" | "NUL") || numbered {
        return Some("a name is a reserved Windows device name");
    }
    if name.encode_utf16().count() > 255 || name.len() > 255 {
        return Some("a name is longer than 255 characters");
    }
    None
}

/// True when `path` follows the vault path grammar
/// ([`crate::protocol::is_valid_vault_path`]) and every name in it is portable, which a path
/// that creates an item must be (`import_file`'s `dest_path`, metadata paths).
pub fn is_portable_vault_path(path: &str) -> bool {
    crate::protocol::is_valid_vault_path(path) && path.split('/').all(|name| portable_name_problem(name).is_none())
}

/// True for a metadata path: [`METADATA_DIR`], `/`, then at least one more name, every name
/// portable (protocol section 4.16).
pub fn is_metadata_path(path: &str) -> bool {
    is_portable_vault_path(path)
        && path.strip_prefix(METADATA_DIR).is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

/// `PATH_UNSAFE` unless `path` follows the vault path grammar. The message never repeats it.
pub(crate) fn check_vault_path(path: &str, what: &str) -> LwResult<()> {
    if crate::protocol::is_valid_vault_path(path) {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PathUnsafe, format!("{what} isn't a valid path inside the vault")))
    }
}

/// `PATH_UNSAFE` unless `path` follows the grammar and every name is portable.
pub(crate) fn check_portable_vault_path(path: &str, what: &str) -> LwResult<()> {
    if is_portable_vault_path(path) {
        Ok(())
    } else {
        Err(LwError::new(ErrorCode::PathUnsafe, format!("{what} isn't a valid, portable path inside the vault")))
    }
}

/// `PATH_UNSAFE` unless `path` is a metadata path.
pub(crate) fn check_metadata_path(path: &str) -> LwResult<()> {
    if is_metadata_path(path) {
        Ok(())
    } else {
        Err(LwError::new(
            ErrorCode::PathUnsafe,
            format!("a metadata path must be a portable path inside the {METADATA_DIR} folder"),
        ))
    }
}

/// `None` if `json` is a metadata document the worker accepts, else a short reason that never
/// repeats the content (protocol section 4.16). The rule, the same as the worker's: at most
/// [`METADATA_MAX_BYTES`] UTF-8 bytes, strict JSON (no comments, no `NaN`, no trailing
/// commas, no lone surrogate in a `\u` escape), one top-level object and only white space after
/// it, no duplicate key in any object, at most [`METADATA_MAX_DEPTH`] levels of objects and
/// arrays, and every number finite as a double.
pub fn metadata_json_problem(json: &str) -> Option<&'static str> {
    if json.len() > METADATA_MAX_BYTES {
        return Some("the metadata document is larger than 64 KiB");
    }
    match serde_json::from_str::<strict_json::TopObject>(json) {
        Ok(_) => None,
        Err(_) => Some("the metadata document isn't a valid JSON object"),
    }
}

mod strict_json {
    //! A JSON check that refuses what serde_json would accept silently: duplicate keys (it
    //! keeps the last) and deep nesting below the metadata limit.

    use std::collections::HashSet;
    use std::fmt;

    use serde::Deserializer;
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

    use super::METADATA_MAX_DEPTH;

    /// A top-level JSON object, checked through.
    pub(super) struct TopObject;

    impl<'de> serde::Deserialize<'de> for TopObject {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_map(Any { depth: 1, object_only: true })?;
            Ok(TopObject)
        }
    }

    /// Any JSON value at nesting `depth` (the value itself counts if it's an object or array).
    #[derive(Clone, Copy)]
    struct Any {
        depth: usize,
        object_only: bool,
    }

    impl<'de> DeserializeSeed<'de> for Any {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Any {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(if self.object_only {
                "a JSON object"
            } else {
                "a JSON value"
            })
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
            self.scalar()
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
            self.scalar()
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
            self.scalar()
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
            if !v.is_finite() {
                return Err(E::custom("number out of range"));
            }
            self.scalar()
        }

        fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
            self.scalar()
        }

        fn visit_unit<E: de::Error>(self) -> Result<(), E> {
            self.scalar()
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            if self.object_only {
                return Err(de::Error::custom("not an object"));
            }
            self.check_depth()?;
            let inner = Any { depth: self.depth + 1, object_only: false };
            while seq.next_element_seed(inner)?.is_some() {}
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            self.check_depth()?;
            let inner = Any { depth: self.depth + 1, object_only: false };
            let mut keys = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key) {
                    return Err(de::Error::custom("duplicate key"));
                }
                map.next_value_seed(inner)?;
            }
            Ok(())
        }
    }

    impl Any {
        fn scalar<E: de::Error>(self) -> Result<(), E> {
            if self.object_only {
                Err(E::custom("not an object"))
            } else {
                Ok(())
            }
        }

        fn check_depth<E: de::Error>(self) -> Result<(), E> {
            if self.depth > METADATA_MAX_DEPTH {
                Err(E::custom("nested too deeply"))
            } else {
                Ok(())
            }
        }
    }
}

/// `path` as UTF-8, if the worker accepts it (protocol section 3). `PATH_UNSAFE` otherwise:
/// a relative path, one that isn't Unicode or contains NUL, one with a `.` or `..` segment,
/// or on Windows one with a device namespace prefix (`\\?\` or `\\.\`). Those prefixes skip
/// path normalisation and can name raw devices. `std::fs::canonicalize` returns such paths
/// on Windows, so callers must not pass its result unchanged.
pub(crate) fn absolute_utf8<'p>(path: &'p Path, what: &str) -> LwResult<&'p str> {
    let unsafe_path = |why: &str| LwError::new(ErrorCode::PathUnsafe, format!("{what} {why}"));
    if !path.is_absolute() {
        return Err(unsafe_path("must be an absolute path"));
    }
    let text = path.to_str().ok_or_else(|| unsafe_path("isn't valid Unicode"))?;
    if text.contains('\0') {
        return Err(unsafe_path("isn't a valid path"));
    }
    let separators: &[char] = if cfg!(windows) { &['\\', '/'] } else { &['/'] };
    if cfg!(windows) {
        let head: String = text.chars().take(4).map(|c| if c == '/' { '\\' } else { c }).collect();
        if head == r"\\?\" || head == r"\\.\" {
            return Err(unsafe_path("must not use a device namespace prefix"));
        }
    }
    if text.split(separators).any(|segment| segment == "." || segment == "..") {
        return Err(unsafe_path("must not contain . or .. segments"));
    }
    Ok(text)
}

/// Longest mount volume name, in characters (protocol section 4.11).
pub const VOLUME_NAME_MAX_CHARS: usize = 32;

/// Validate a mount volume name with the worker's rule (protocol section 4.11): 1 to 32
/// characters, each a letter (Unicode `Alphabetic`), a digit (Unicode `Numeric`), a space,
/// `.`, `-` or `_`. It starts with a letter or digit and doesn't end with a space or dot.
/// FUSE treats commas and equals signs as option syntax, so they never reach a mount.
pub(crate) fn check_volume_name(name: &str) -> LwResult<()> {
    let first_ok = name.chars().next().is_some_and(char::is_alphanumeric);
    let chars_ok = name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'));
    let end_ok = !name.ends_with(' ') && !name.ends_with('.');
    if !(first_ok && chars_ok && end_ok && name.chars().count() <= VOLUME_NAME_MAX_CHARS) {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "volume name must be 1 to 32 letters, digits, spaces, dots, dashes or underscores",
        ));
    }
    Ok(())
}

/// The structural limits every password must meet before it reaches an engine (protocol
/// section 3): 1 to 1024 UTF-8 bytes and no NUL. The worker refuses anything else as a
/// malformed request. Callers validate passwords first with
/// [`lockwell_core::secret::validate_existing_password`] or
/// [`lockwell_core::secret::validate_new_password`], so a failure here is a caller bug and
/// gives `INTERNAL`. The password itself is never sent.
pub(crate) fn check_password(password: &Secret) -> LwResult<()> {
    lockwell_core::secret::validate_existing_password(password)
        .map_err(|problem| LwError::internal(format!("engine: password refused before sending: {problem}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrap_names_follow_protocol() {
        let op = OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap();
        assert_eq!(rewrap_staged_name(op), "masterkey.cryptomator.lockwell-new-11111111-2222-4333-8444-555555555555");
        assert_eq!(rewrap_backup_name(op), "masterkey.cryptomator.lockwell-old-11111111-2222-4333-8444-555555555555");
    }

    #[test]
    fn mount_targets() {
        #[cfg(windows)]
        {
            assert_eq!(MountTarget::DriveLetter('v').to_wire().unwrap(), "V:\\");
            assert_eq!(MountTarget::DriveLetter('1').to_wire().unwrap_err().code, ErrorCode::PathUnsafe);
            assert_eq!(MountTarget::Directory(PathBuf::from("C:\\m")).to_wire().unwrap(), "C:\\m");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(MountTarget::DriveLetter('V').to_wire().unwrap_err().code, ErrorCode::PathUnsafe);
            assert_eq!(MountTarget::Directory(PathBuf::from("/m")).to_wire().unwrap(), "/m");
        }
        assert_eq!(MountTarget::Directory(PathBuf::from("rel")).to_wire().unwrap_err().code, ErrorCode::PathUnsafe);
    }

    #[test]
    fn paths_follow_the_worker_rule() {
        #[cfg(windows)]
        {
            assert_eq!(absolute_utf8(Path::new(r"C:\Shared\vault"), "p").unwrap(), r"C:\Shared\vault");
            assert_eq!(absolute_utf8(Path::new(r"\\nas\share\vault"), "p").unwrap(), r"\\nas\share\vault");
            assert!(absolute_utf8(Path::new(r"C:\Shared\..vault..\x"), "p").is_ok(), "dots inside a name are fine");
            for bad in [
                r"relative\vault",
                r"\\?\C:\Shared\vault",
                r"\\?\UNC\nas\share",
                r"\\.\PhysicalDrive0",
                r"//?/C:/Shared",
                r"C:\Shared\..\Windows",
                r"C:\Shared\.\vault",
                r"C:/Shared/../x",
            ] {
                assert_eq!(absolute_utf8(Path::new(bad), "p").unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
            }
        }
        #[cfg(not(windows))]
        {
            assert_eq!(absolute_utf8(Path::new("/mnt/nas/vault"), "p").unwrap(), "/mnt/nas/vault");
            for bad in ["relative/vault", "/mnt/../etc", "/mnt/./vault", "/mnt/a\0b"] {
                assert_eq!(absolute_utf8(Path::new(bad), "p").unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
            }
        }
    }

    #[test]
    fn handle_debug_hides_wire_handle() {
        let id = EngineVaultId::parse("b5d77645-c6e4-4b1a-9b75-292837438940").unwrap();
        let h = VaultHandle::new("0123456789abcdef0123456789abcdef".into(), id, 9);
        let dbg = format!("{h:?}");
        assert!(!dbg.contains("0123456789abcdef"));
        assert!(dbg.contains("b5d77645"));
        assert!(h.check_owner(9).is_ok());
        assert_eq!(h.check_owner(10).unwrap_err().code, ErrorCode::Internal);
    }

    #[test]
    fn tree_entry_debug_hides_the_decrypted_path_and_hash() {
        let entry = |path: &str| TreeEntry {
            path: path.to_string(),
            kind: TreeEntryKind::File,
            size: 42,
            mtime_ms: Some(1_700_000_000_000),
            sha256: Some([0xab; 32]),
        };
        let secret = entry("Finance/2024/salaries-of-alice.xlsx");
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("Finance"), "{dbg}");
        assert!(!dbg.contains("salaries"), "{dbg}");
        assert!(!dbg.contains("abab") && !dbg.contains("171"), "the cleartext hash stays out too: {dbg}");
        assert!(!format!("{secret:#?}").contains("salaries"));
        // What helps a diagnosis stays: the kind, size, time, the path length in bytes and
        // a tag that tells 2 paths apart within this process.
        assert!(dbg.contains("File") && dbg.contains("42") && dbg.contains("1700000000000"), "{dbg}");
        assert!(dbg.contains("35 bytes"), "{dbg}");
        assert_eq!(dbg, format!("{:?}", secret.clone()), "the same path gives the same tag");
        assert_ne!(dbg, format!("{:?}", entry("Finance/2024/salaries-of-bobby.xlsx")));
        // Clone and PartialEq still compare every field.
        assert_eq!(secret.clone(), secret);
        assert_ne!(entry("a"), entry("b"));
    }

    #[test]
    fn volume_names_follow_the_worker_rule() {
        for ok in [
            "Personal",
            "Q3 Reports_2024-final",
            "a",
            "Caf\u{e9} \u{fc}ber",
            "\u{939}\u{93f}\u{902}\u{926}\u{940}",
            "\u{216b} chapter",
            &"x".repeat(32),
        ] {
            assert!(check_volume_name(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            " leading",
            ".hidden",
            "-dash",
            "trailing ",
            "trailing.",
            "a,allow_other",
            "a=b",
            "a\tb",
            "a/b",
            "a\\b",
            "\u{1f4c1} Fotos",
            &"x".repeat(33),
        ] {
            assert_eq!(check_volume_name(bad).unwrap_err().code, ErrorCode::InvalidSelection, "{bad:?}");
        }
    }

    fn nested(depth: usize) -> String {
        format!("{}{{}}{}", "{\"a\":".repeat(depth - 1), "}".repeat(depth - 1))
    }

    /// The same cases as the worker's `MetadataTest.theJsonRuleIsStrict`, so both sides keep
    /// one rule.
    #[test]
    fn metadata_json_rule_matches_the_worker() {
        let big = format!("{{\"big\":{}}}", "9".repeat(300));
        let at_limit = format!("{{\"x\":\"{}\"}}", "a".repeat(METADATA_MAX_BYTES - 8));
        assert_eq!(at_limit.len(), METADATA_MAX_BYTES);
        let deepest = nested(METADATA_MAX_DEPTH);
        for ok in [
            "{}",
            " {\"a\":1} \n",
            r#"{"schemaVersion":1,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1733300000}"#,
            r#"{"a":[1,2.5,-0,1e-400,true,null,"\u0000"]}"#,
            "{\"emoji\":\"\u{1f512}\",\"escaped\":\"\\ud83d\\udd12\"}",
            deepest.as_str(),
            big.as_str(),
            at_limit.as_str(),
        ] {
            assert_eq!(metadata_json_problem(ok), None, "{ok}");
        }
        let over_limit = format!("{{\"x\":\"{}\"}}", "a".repeat(METADATA_MAX_BYTES - 7));
        let too_deep = nested(METADATA_MAX_DEPTH + 1);
        let huge_number = format!("{{\"a\":{}}}", "9".repeat(400));
        for bad in [
            "",
            " ",
            "[]",
            "1",
            "\"x\"",
            "null",
            "{} {}",
            "{}x",
            "{",
            r#"{"a":1,"a":2}"#,
            r#"{"o":{"k":1,"k":2}}"#,
            too_deep.as_str(),
            r#"{"a":1e400}"#,
            r#"{"a":-1e400}"#,
            huge_number.as_str(),
            r#"{"a":NaN}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"\udc00":1}"#,
            "{'a':1}",
            r#"{"a":1,}"#,
            "{/*c*/}",
            r#"{"a":01}"#,
            "\u{feff}{}",
            "{\"a\":\"line\nbreak\"}",
            over_limit.as_str(),
        ] {
            assert!(metadata_json_problem(bad).is_some(), "{bad:?}");
        }
        // Reasons never repeat the content.
        assert!(!metadata_json_problem(r#"{"secret-name":1,"secret-name":2}"#).unwrap().contains("secret"));
    }

    #[test]
    fn vault_paths_for_files_and_metadata() {
        for ok in ["content/Passport.pdf", "content/README", "content/with space.txt", "a", "x/y/z"] {
            assert!(is_portable_vault_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/content/x",
            "content/",
            "content//x",
            "./x",
            "content/../x",
            "content/a:b",
            "content/con.txt",
            "content/trailing.",
            "content/trailing ",
            "content/a\\b",
            "content/tab\tname",
            "content/cafe\u{301}",
        ] {
            assert!(!is_portable_vault_path(bad), "{bad:?}");
        }
        assert!(is_metadata_path(ITEM_METADATA_PATH));
        assert!(is_metadata_path(".lockwell/sub/deeper.json"));
        for bad in [
            "item.json",
            ".lockwell",
            ".lockwell/",
            "content/item.json",
            ".lockwell/../item.json",
            ".lockwell//item.json",
            "/.lockwell/item.json",
            ".lockwell/a:b.json",
            ".lockwell/con",
            ".Lockwell/item.json",
            ".lockwellx/item.json",
            ".lockwell/item.json.",
        ] {
            assert!(!is_metadata_path(bad), "{bad:?}");
        }
        assert_eq!(check_metadata_path("content/x").unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(check_vault_path("a/../b", "p").unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(check_portable_vault_path("a/b:c", "p").unwrap_err().code, ErrorCode::PathUnsafe);
        // Messages never repeat the path.
        assert!(!check_portable_vault_path("content/Secret:plans", "p").unwrap_err().message.contains("Secret"));
        assert!(is_metadata_path(&format!("{METADATA_DIR}/item.json")));
        assert!(is_portable_vault_path(&format!("{FILE_CONTENT_DIR}/x")));
    }

    #[test]
    fn password_limits_are_checked_before_sending() {
        assert!(check_password(&Secret::from_string("x".into())).is_ok());
        assert!(check_password(&Secret::from_string("\u{fc}".repeat(512))).is_ok());
        for bad in [String::new(), "a".repeat(1025), "nul\0inside".to_string()] {
            let err = check_password(&Secret::from_string(bad)).unwrap_err();
            assert_eq!(err.code, ErrorCode::Internal);
            assert!(!err.message.contains("inside"), "the message never repeats the password");
        }
    }
}
