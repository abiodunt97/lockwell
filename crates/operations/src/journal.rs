//! Durable local operation journal (plan section 6.1).
//!
//! One JSON file per operation, `<journal_dir>/<operationId>.json`, in the private
//! per-user app data folder. It's the controller's authoritative record of what it was
//! doing. It holds outer paths and names, IDs, phases and the claim token, and for a
//! password change the new password reminder (which is kept unencrypted on the share
//! anyway). It never holds passwords, keys or names from inside a vault. Conversion records
//! can hold one aggregate digest to verify completeness after partial plaintext cleanup. It
//! stays in local state.
//!
//! Records are rewritten with a durable atomic replace before each destructive step.
//! Records read back are treated as hints: every name is validated as a single path
//! component and the parent must be absolute.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lockwell_core::{
    APP_VERSION, ClaimToken, EngineVaultId, ErrorCode, ItemKind, LwError, LwResult, OperationId, OperationKind,
    PackageId,
};
use lockwell_storage::fsx;
use serde::{Deserialize, Serialize};

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;
/// Maximum size of one journal file.
pub const JOURNAL_MAX_BYTES: usize = 64 * 1024;

/// One operation's durable state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JournalRecord {
    pub schema_version: u32,
    pub operation_id: OperationId,
    pub kind: OperationKind,
    /// Short ASCII phase name, same rules as the shared marker phase.
    pub phase: String,
    /// Absolute directory that holds the launcher, the reserved data root and the source.
    pub parent: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<PackageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_vault_id: Option<EngineVaultId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_tree_digest: Option<String>,
    /// Protect of a single file: its original content's SHA-256. The vault digest also
    /// covers the encrypted item metadata and cannot be compared directly to that file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_kind: Option<ItemKind>,
    /// Protect: the original folder or file name. Remove protection: the restore target name.
    /// This journal is local and private: a protected file's original name is kept here and
    /// inside its vault, never on the share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_name: Option<String>,
    /// Protect: the sibling name the original was renamed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_name: Option<String>,
    /// Protect: the original's volume and file ID observed just before retirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_id: Option<(u64, u128)>,
    /// Protect: the staging package folder name inside the data root. Remove protection:
    /// the restoring sibling name in the parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_name: Option<String>,
    /// Protect: whether the user authorised deleting the original after verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_original: Option<bool>,
    /// Protect with `delete_original`: the cleanup kept the retired original, or part of it,
    /// because it changed after it was copied or couldn't be read. Journaled with `complete`,
    /// so recovery at `complete` accepts what's left at the retired name. `None` in records
    /// written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_kept: Option<bool>,
    /// Remove protection: whether the user asked to delete the package afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_package: Option<bool>,
    /// Remove protection: the user asked to leave out what's damaged inside the package. The
    /// package is always kept then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_damaged: Option<bool>,
    /// Remove protection of a file whose vault holds other files next to it (editor sidecars,
    /// backups): the new folder in the parent they're restored into
    /// (`<target>.lockwell-extra-files`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_files_name: Option<String>,
    /// Token of the coordination claim this operation holds, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_token: Option<ClaimToken>,
    /// Change password: the reminder chosen for the new password, so a change that
    /// recovery finishes gets it too. `None` in a record written before this field existed:
    /// recovery then leaves the reminder as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_reminder: Option<ReminderChange>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<ErrorCode>,
    pub app_version: String,
}

/// The password reminder a password change puts in place when it finishes. Not secret: the
/// reminder is kept unencrypted next to the vault anyway, and it was checked against both
/// passwords before it was journaled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReminderChange {
    /// The new reminder. `None` removes the old one, which describes the old password.
    pub reminder: Option<String>,
}

impl JournalRecord {
    /// A new record in phase `phase`. Optional fields start empty.
    pub fn new(operation_id: OperationId, kind: OperationKind, phase: &str, parent: &Path) -> LwResult<Self> {
        let now = now_unix();
        let record = Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            operation_id,
            kind,
            phase: phase.to_string(),
            parent: parent.to_path_buf(),
            package_id: None,
            engine_vault_id: None,
            verified_tree_digest: None,
            original_file_digest: None,
            item_kind: None,
            source_name: None,
            launcher_name: None,
            retired_name: None,
            original_file_id: None,
            staging_name: None,
            delete_original: None,
            original_kept: None,
            delete_package: None,
            skip_damaged: None,
            extra_files_name: None,
            claim_token: None,
            new_reminder: None,
            created_at_unix: now,
            updated_at_unix: now,
            last_error: None,
            app_version: APP_VERSION.to_string(),
        };
        record.validate()?;
        Ok(record)
    }

    /// Structural checks on a record, used on write and on every read.
    pub fn validate(&self) -> LwResult<()> {
        let bad = |what: &str| LwError::new(ErrorCode::RecoveryRequired, format!("journal record invalid: {what}"));
        if self.schema_version != JOURNAL_SCHEMA_VERSION {
            return Err(LwError::new(
                ErrorCode::UnsupportedFormat,
                format!("journal schema version {} isn't supported", self.schema_version),
            ));
        }
        lockwell_coordinator::validate_phase(&self.phase).map_err(|e| bad(&format!("phase: {e}")))?;
        if !self.parent.is_absolute() {
            return Err(bad("parent isn't absolute"));
        }
        for (field, value) in [
            ("sourceName", &self.source_name),
            ("launcherName", &self.launcher_name),
            ("retiredName", &self.retired_name),
            ("stagingName", &self.staging_name),
            ("extraFilesName", &self.extra_files_name),
        ] {
            if let Some(name) = value
                && !is_single_component(name)
            {
                return Err(bad(&format!("{field} isn't a single name")));
            }
        }
        if self.app_version.is_empty() || self.app_version.len() > 64 {
            return Err(bad("appVersion"));
        }
        if self
            .new_reminder
            .as_ref()
            .and_then(|change| change.reminder.as_ref())
            .is_some_and(|text| text.chars().count() > crate::reminder::REMINDER_MAX_CHARS)
        {
            return Err(bad("newReminder"));
        }
        for (field, digest) in
            [("verifiedTreeDigest", &self.verified_tree_digest), ("originalFileDigest", &self.original_file_digest)]
        {
            if digest
                .as_ref()
                .is_some_and(|digest| digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return Err(bad(field));
            }
        }
        Ok(())
    }

    /// Absolute path of a name recorded relative to `parent`.
    pub fn in_parent(&self, name: &str) -> LwResult<PathBuf> {
        if !is_single_component(name) {
            return Err(LwError::new(ErrorCode::RecoveryRequired, "journal name isn't a single component"));
        }
        Ok(self.parent.join(name))
    }
}

/// True for a non-empty name with no separators, no NUL and not `.` or `..`.
pub fn is_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !(cfg!(windows) && name.contains(':'))
        && name.len() <= 255
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The journal directory.
#[derive(Debug, Clone)]
pub struct Journal {
    dir: PathBuf,
}

pub(crate) struct ConversionLock(File);

impl Drop for ConversionLock {
    fn drop(&mut self) {
        // A Unix child briefly inherits the descriptor between fork and exec. Explicitly
        // release the lock even if that child still has the same open file description.
        let _ = self.0.unlock();
    }
}

impl Journal {
    /// Use `dir` (created if missing, must be a real directory). The caller is responsible
    /// for making it private (platform `ensure_private_dir`).
    pub fn open(dir: &Path) -> LwResult<Journal> {
        if !dir.is_absolute() {
            return Err(LwError::new(ErrorCode::PathUnsafe, "journal directory must be absolute"));
        }
        match fsx::lstat(dir) {
            Ok(_) => fsx::ensure_real_dir(dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)
                    .map_err(|e| LwError::from_io(ErrorCode::PermissionDenied, "creating the journal directory", &e))?;
                fsx::ensure_real_dir(dir)?;
            }
            Err(e) => return Err(fsx::map_io_error(ErrorCode::Internal, "reading the journal directory", &e)),
        }
        Ok(Journal { dir: dir.to_path_buf() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Serialize conversion and recovery processes that share this private local journal.
    /// The OS releases the lock on process exit, including after a crash.
    pub(crate) fn lock_conversion(&self) -> LwResult<ConversionLock> {
        let path = self.dir.join("conversion.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| fsx::map_io_error(ErrorCode::Internal, "opening the conversion lock", &e))?;
        match file.try_lock() {
            Ok(()) => Ok(ConversionLock(file)),
            Err(TryLockError::WouldBlock) => {
                Err(LwError::new(ErrorCode::ItemBusy, "another conversion or recovery is active"))
            }
            Err(TryLockError::Error(e)) => {
                Err(fsx::map_io_error(ErrorCode::Internal, "locking the conversion journal", &e))
            }
        }
    }

    fn path_for(&self, op: OperationId) -> PathBuf {
        self.dir.join(format!("{}.json", op.to_canonical()))
    }

    /// Write the first version of a record. Fails if a record for this operation exists.
    pub fn begin(&self, record: &JournalRecord) -> LwResult<()> {
        record.validate()?;
        let bytes = encode(record)?;
        fsx::publish_file_no_replace(&self.path_for(record.operation_id), &bytes, record.operation_id)
            .map_err(|e| fsx::map_io_error(ErrorCode::Internal, "writing the operation journal", &e))
    }

    /// Durably replace a record. Updates `updated_at_unix`.
    pub fn update(&self, record: &mut JournalRecord) -> LwResult<()> {
        record.updated_at_unix = now_unix();
        record.validate()?;
        let bytes = encode(record)?;
        fsx::replace_file_durable(&self.path_for(record.operation_id), &bytes, record.operation_id)
            .map_err(|e| fsx::map_io_error(ErrorCode::Internal, "updating the operation journal", &e))
    }

    /// Read one record.
    pub fn load(&self, op: OperationId) -> LwResult<JournalRecord> {
        let path = self.path_for(op);
        let bytes = fsx::read_file_bounded(&path, JOURNAL_MAX_BYTES).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                LwError::new(ErrorCode::InvalidSelection, format!("no pending operation {op}"))
            } else {
                fsx::map_io_error(ErrorCode::RecoveryRequired, "reading the operation journal", &e)
            }
        })?;
        matching(op, decode(&bytes)?)
    }

    /// Read a record that [`Journal::list`] found. `None` when it's gone: the operation
    /// finished after the folder was listed. A read error is tried once more after a short
    /// pause, because Windows can refuse to open a record while it's being replaced.
    fn load_listed(&self, op: OperationId) -> LwResult<Option<JournalRecord>> {
        let path = self.path_for(op);
        let mut retried = false;
        loop {
            match fsx::read_file_bounded(&path, JOURNAL_MAX_BYTES) {
                Ok(bytes) => return matching(op, decode(&bytes)?).map(Some),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    if fsx::lstat(&path).is_err_and(|gone| gone.kind() == std::io::ErrorKind::NotFound) {
                        return Ok(None);
                    }
                    if retried {
                        return Err(fsx::map_io_error(
                            ErrorCode::RecoveryRequired,
                            "reading the operation journal",
                            &e,
                        ));
                    }
                    retried = true;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }

    /// Every record in the journal. Unreadable files are returned as errors with their
    /// path, never silently skipped and never deleted. A record that is gone by the time
    /// it's read belongs to an operation that finished meanwhile and isn't listed.
    pub fn list(&self) -> LwResult<Vec<Result<JournalRecord, (PathBuf, LwError)>>> {
        self.list_with(|_| {})
    }

    /// [`Journal::list`], calling `before_load` between listing the folder and reading each
    /// record. Tests use it to finish an operation at that moment.
    fn list_with(
        &self,
        mut before_load: impl FnMut(OperationId),
    ) -> LwResult<Vec<Result<JournalRecord, (PathBuf, LwError)>>> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "listing the operation journal", &e))?;
        let mut found = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|e| LwError::from_io(ErrorCode::Internal, "listing the operation journal", &e))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(stem) = name.strip_suffix(".json") else { continue };
            let Ok(op) = OperationId::parse(stem) else { continue };
            found.push((entry.path(), op));
        }
        let mut out = Vec::new();
        for (path, op) in found {
            before_load(op);
            match self.load_listed(op) {
                Ok(Some(record)) => out.push(Ok(record)),
                Ok(None) => {}
                Err(error) => out.push(Err((path, error))),
            }
        }
        out.sort_by_key(|r| match r {
            Ok(rec) => (rec.created_at_unix, rec.operation_id.to_canonical()),
            Err((p, _)) => (u64::MAX, p.to_string_lossy().into_owned()),
        });
        Ok(out)
    }

    /// Remove a finished operation's record.
    pub fn complete(&self, op: OperationId) -> LwResult<()> {
        match fsx::remove_file_nofollow(&self.path_for(op)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(fsx::map_io_error(ErrorCode::Internal, "removing a finished journal record", &e)),
        }
    }
}

fn encode(record: &JournalRecord) -> LwResult<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(record).map_err(|e| LwError::internal(format!("journal encode: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > JOURNAL_MAX_BYTES {
        return Err(LwError::internal("journal record too large"));
    }
    Ok(bytes)
}

/// Parse and check a record. The error names only the kind of problem and its position:
/// serde messages can quote content from the file.
fn decode(bytes: &[u8]) -> LwResult<JournalRecord> {
    // A record a newer Lockwell wrote may have fields this build doesn't know, so it can't be
    // parsed. Its schema version says what it is: that version, not damage.
    #[derive(Deserialize)]
    struct VersionProbe {
        #[serde(rename = "schemaVersion")]
        schema_version: Option<serde_json::Value>,
    }
    if let Ok(VersionProbe { schema_version: Some(version) }) = serde_json::from_slice::<VersionProbe>(bytes)
        && let Some(version) = version.as_u64()
        && version != u64::from(JOURNAL_SCHEMA_VERSION)
    {
        return Err(LwError::new(
            ErrorCode::UnsupportedFormat,
            format!(
                "journal schema version {version} isn't supported: the record was written by {} Lockwell. Recover \
                 it with that version",
                if version > u64::from(JOURNAL_SCHEMA_VERSION) {
                    "a newer"
                } else {
                    "another"
                }
            ),
        ));
    }
    let record: JournalRecord = serde_json::from_slice(bytes).map_err(|e| {
        let problem = match e.classify() {
            serde_json::error::Category::Syntax => "isn't valid JSON",
            serde_json::error::Category::Eof => "is cut off",
            serde_json::error::Category::Data => "has unexpected content",
            serde_json::error::Category::Io => "couldn't be read",
        };
        LwError::new(
            ErrorCode::RecoveryRequired,
            format!("journal record unreadable: it {problem} (line {}, column {})", e.line(), e.column()),
        )
    })?;
    record.validate()?;
    Ok(record)
}

fn matching(op: OperationId, record: JournalRecord) -> LwResult<JournalRecord> {
    if record.operation_id != op {
        return Err(LwError::new(ErrorCode::RecoveryRequired, "journal file names another operation"));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(dir: &Path) -> JournalRecord {
        let mut r = JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "validated", dir).unwrap();
        r.source_name = Some("Personal".into());
        r.claim_token = Some(ClaimToken::new_random());
        r
    }

    #[test]
    fn begin_update_load_complete() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(&tmp.path().join("journal")).unwrap();
        let mut r = sample(tmp.path());
        j.begin(&r).unwrap();
        assert!(j.begin(&r).is_err(), "begin must not overwrite");
        r.phase = "staged".into();
        j.update(&mut r).unwrap();
        let back = j.load(r.operation_id).unwrap();
        assert_eq!(back, r);
        assert_eq!(j.list().unwrap().len(), 1);
        j.complete(r.operation_id).unwrap();
        assert!(j.list().unwrap().is_empty());
        j.complete(r.operation_id).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ending_a_conversion_releases_its_lock_even_with_an_inherited_descriptor() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = Journal::open(&tmp.path().join("journal")).unwrap();
        let lock = journal.lock_conversion().unwrap();
        let inherited = lock.0.try_clone().unwrap();
        assert!(matches!(journal.lock_conversion(), Err(error) if error.code == ErrorCode::ItemBusy));
        drop(lock);
        let _next = journal.lock_conversion().unwrap();
        drop(inherited);
    }

    #[test]
    fn rejects_traversal_names_and_relative_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = sample(tmp.path());
        r.retired_name = Some("../evil".into());
        assert_eq!(r.validate().unwrap_err().code, ErrorCode::RecoveryRequired);
        assert!(JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "x", Path::new("rel")).is_err());
        let r2 = sample(tmp.path());
        assert!(r2.in_parent("..").is_err());
        assert!(r2.in_parent("a/b").is_err());
        assert!(r2.in_parent("ok").is_ok());
    }

    #[test]
    fn unreadable_records_are_reported_not_hidden() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(&tmp.path().join("journal")).unwrap();
        let op = OperationId::new_random();
        std::fs::write(j.dir().join(format!("{op}.json")), b"{not json").unwrap();
        let list = j.list().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].is_err());
        assert!(j.dir().join(format!("{op}.json")).exists(), "never deleted");
    }

    #[test]
    fn a_record_that_finishes_while_listing_is_gone_not_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(&tmp.path().join("journal")).unwrap();
        let finishing = sample(tmp.path());
        let staying = sample(tmp.path());
        j.begin(&finishing).unwrap();
        j.begin(&staying).unwrap();
        // The operation finishes after the folder was listed and before its file is read.
        let list = j
            .list_with(|op| {
                if op == finishing.operation_id {
                    j.complete(op).unwrap();
                }
            })
            .unwrap();
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0].as_ref().unwrap().operation_id, staying.operation_id);
    }

    #[test]
    fn unreadable_messages_never_quote_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(&tmp.path().join("journal")).unwrap();
        let op = OperationId::new_random();
        let mut v: serde_json::Value = serde_json::to_value(sample(tmp.path())).unwrap();
        v["operationId"] = serde_json::Value::String(op.to_canonical());
        // serde_json would quote an unknown variant name in its message.
        v["kind"] = serde_json::Value::String("synthetic quoted content".into());
        std::fs::write(j.dir().join(format!("{op}.json")), serde_json::to_vec(&v).unwrap()).unwrap();
        let error = j.load(op).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("line 1"), "{}", error.message);
        assert!(!error.message.contains("synthetic quoted content"), "{}", error.message);
    }

    /// A record a newer Lockwell wrote, with a field this build doesn't know: reported as
    /// that format (`UNSUPPORTED_FORMAT`), not as an unreadable record, and never deleted.
    #[test]
    fn a_record_from_a_newer_lockwell_is_unsupported_not_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(&tmp.path().join("journal")).unwrap();
        let op = OperationId::new_random();
        let mut v: serde_json::Value = serde_json::to_value(sample(tmp.path())).unwrap();
        v["operationId"] = serde_json::Value::String(op.to_canonical());
        v["schemaVersion"] = serde_json::Value::from(JOURNAL_SCHEMA_VERSION + 1);
        v["somethingNew"] = serde_json::Value::from(true);
        let path = j.dir().join(format!("{op}.json"));
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        let error = j.load(op).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedFormat, "{error}");
        assert!(error.message.contains("newer Lockwell"), "{error}");
        let listed = j.list().unwrap();
        assert!(matches!(&listed[0], Err((_, e)) if e.code == ErrorCode::UnsupportedFormat), "{listed:?}");
        assert!(path.exists(), "never deleted");
    }

    /// `originalKept` is optional: a record written before it existed still reads, and one
    /// that has it keeps it.
    #[test]
    fn original_kept_is_optional() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = sample(tmp.path());
        r.phase = "complete".into();
        let old = serde_json::to_value(&r).unwrap();
        assert!(old.get("originalKept").is_none(), "not written when unset");
        assert_eq!(decode(&serde_json::to_vec(&old).unwrap()).unwrap(), r);
        r.original_kept = Some(true);
        let new = serde_json::to_vec(&r).unwrap();
        assert!(String::from_utf8_lossy(&new).contains("\"originalKept\":true"));
        assert_eq!(decode(&new).unwrap().original_kept, Some(true));
    }

    #[test]
    fn unknown_fields_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let r = sample(tmp.path());
        let mut v: serde_json::Value = serde_json::to_value(&r).unwrap();
        v["password"] = serde_json::Value::String("x".into());
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
}
