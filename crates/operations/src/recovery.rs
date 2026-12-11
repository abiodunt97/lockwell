//! Listing and reconciling interrupted operations (plan section 6.1).
//!
//! The dispatcher here is shared. The per-kind logic lives in `protect`, `rewrap` and
//! `restore`.

use std::path::{Path, PathBuf};

use lockwell_core::{
    CancelToken, ErrorCode, ItemKind, ItemState, LwError, LwResult, OperationId, OperationKind, ProgressSink, Secret,
};

use crate::context::OpContext;
use crate::journal::JournalRecord;

/// What the user chose in the guided recovery dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// The safe default for the recorded phase: roll back before the commit point, roll
    /// forward after it.
    Automatic,
    /// Undo the operation where that is still possible without losing the verified copy.
    RollBack,
    /// Complete the operation. May need the password for verification.
    RollForward,
}

#[derive(Debug, Clone)]
pub struct PendingOperation {
    pub operation_id: OperationId,
    pub kind: OperationKind,
    pub phase: String,
    pub parent: PathBuf,
    /// What was interrupted, in words a user knows, naming the item: "Removing protection
    /// from the folder Finance was interrupted". Where it stopped is `phase`.
    pub description: String,
    pub needs_password: bool,
    pub last_error: Option<ErrorCode>,
}

/// A journal file that couldn't be read. It's never deleted. Recovery needs a person to
/// look at it, so it's reported next to the readable operations instead of hiding them.
#[derive(Debug, Clone)]
pub struct UnreadableRecord {
    pub path: PathBuf,
    pub error: LwError,
}

/// Every operation in the local journal that didn't finish.
#[derive(Debug, Clone, Default)]
pub struct PendingReport {
    pub operations: Vec<PendingOperation>,
    pub unreadable: Vec<UnreadableRecord>,
}

#[derive(Debug, Clone)]
pub struct RecoveryOutcome {
    pub operation_id: OperationId,
    /// State of the item after recovery.
    pub state: ItemState,
    pub message: String,
}

/// Every operation in the local journal that didn't finish. A journal file that can't be
/// read is reported on its own, with its path and the error, and never hides the others.
/// A record that disappears while the journal is read belongs to an operation that just
/// finished and isn't listed.
pub fn list_pending(ctx: &OpContext) -> LwResult<PendingReport> {
    let mut report = PendingReport::default();
    for entry in ctx.journal.list()? {
        match entry {
            Ok(record) => {
                let (description, needs_password) = match record.kind {
                    OperationKind::Protect => crate::protect::describe(&record),
                    OperationKind::ChangePassword => crate::rewrap::describe(&record),
                    OperationKind::RemoveProtection => crate::restore::describe(&record),
                    _ => (interrupted(&record), false),
                };
                report.operations.push(PendingOperation {
                    operation_id: record.operation_id,
                    kind: record.kind,
                    phase: record.phase.clone(),
                    parent: record.parent.clone(),
                    description,
                    needs_password,
                    last_error: record.last_error,
                });
            }
            Err((path, error)) => {
                tracing::warn!(
                    code = %error.code,
                    file = %lockwell_core::layout::path_tag(&path),
                    "unreadable journal record"
                );
                report.unreadable.push(UnreadableRecord { path, error });
            }
        }
    }
    Ok(report)
}

/// The item an operation works on, as a user knows it: "the folder Finance", "the file
/// Passport.pdf". A protect knows the original's name. The others know the launcher, whose
/// name is the item's. This journal is local, so the names stay on this computer.
fn item_named(record: &JournalRecord) -> String {
    let noun = match record.item_kind {
        Some(ItemKind::Directory) => "folder",
        Some(ItemKind::File) => "file",
        None => "item",
    };
    let name = match record.kind {
        OperationKind::Protect => record.source_name.clone(),
        _ => record
            .launcher_name
            .as_deref()
            .and_then(|launcher| lockwell_descriptor::classify(Path::new(launcher)).ok())
            .map(|launcher| launcher.display_name),
    };
    match name {
        Some(name) => format!("the {noun} {name}"),
        None if noun == "item" => "an item".to_string(),
        None => format!("a {noun}"),
    }
}

/// What an operation of `kind` on `item` does, as the start of a sentence.
fn doing(kind: OperationKind, item: &str) -> String {
    match kind {
        OperationKind::Protect => format!("Protecting {item}"),
        OperationKind::RemoveProtection => format!("Removing protection from {item}"),
        OperationKind::ChangePassword => format!("Changing the password of {item}"),
        OperationKind::Move => format!("Moving {item}"),
        OperationKind::Duplicate => format!("Duplicating {item}"),
        OperationKind::Export => format!("Exporting {item}"),
        OperationKind::Import => format!("Importing {item}"),
        OperationKind::Delete => format!("Deleting {item}"),
        OperationKind::ClearStaleClaim => format!("Clearing the claim on {item}"),
    }
}

/// Where an operation of `record` stopped, for the pending list: "Protecting the folder
/// Finance was interrupted". The phase is reported on its own.
pub(crate) fn interrupted(record: &JournalRecord) -> String {
    format!("{} was interrupted", doing(record.kind, &item_named(record)))
}

/// Reconcile one interrupted operation.
pub fn recover(
    ctx: &OpContext,
    operation_id: OperationId,
    password: Option<&Secret>,
    decision: RecoveryDecision,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<RecoveryOutcome> {
    let record = ctx.journal.load(operation_id)?;
    match record.kind {
        OperationKind::Protect => crate::protect::recover(ctx, record, password, decision, progress, cancel),
        OperationKind::ChangePassword => crate::rewrap::recover(ctx, record, password, decision, progress, cancel),
        OperationKind::RemoveProtection => crate::restore::recover(ctx, record, password, decision, progress, cancel),
        other => Err(LwError::new(
            ErrorCode::UnsupportedFormat,
            format!("recovery for {} operations isn't implemented yet", other.as_str()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use lockwell_engine_api::{MockEngine, VaultEngine};

    use super::*;
    use crate::context::{EngineFactory, FakePlatform, NoFaults};
    use crate::journal::{Journal, JournalRecord};

    struct MockFactory;

    impl EngineFactory for MockFactory {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::new()))
        }
    }

    #[test]
    fn a_corrupt_record_is_reported_next_to_the_readable_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = OpContext {
            engines: Arc::new(MockFactory),
            journal: Journal::open(&tmp.path().join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&tmp.path().join("mounts"))),
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        };
        let mut readable = Vec::new();
        for (kind, phase) in [(OperationKind::Protect, "copying"), (OperationKind::RemoveProtection, "staging")] {
            let record = JournalRecord::new(OperationId::new_random(), kind, phase, tmp.path()).unwrap();
            ctx.journal.begin(&record).unwrap();
            readable.push(record.operation_id);
        }
        let corrupt = ctx.journal.dir().join(format!("{}.json", OperationId::new_random()));
        std::fs::write(&corrupt, b"{\"schemaVersion\": 1, cut off").unwrap();

        let report = list_pending(&ctx).unwrap();
        let mut listed: Vec<OperationId> = report.operations.iter().map(|op| op.operation_id).collect();
        listed.sort();
        readable.sort();
        assert_eq!(listed, readable, "every readable operation is listed");
        assert_eq!(report.unreadable.len(), 1);
        assert_eq!(report.unreadable[0].path, corrupt);
        assert_eq!(report.unreadable[0].error.code, ErrorCode::RecoveryRequired);
        assert!(corrupt.exists(), "an unreadable record is never deleted");
    }

    /// Pending operations are described in words a user knows, naming the item and what was
    /// interrupted, never by an internal phase name.
    #[test]
    fn pending_operations_name_the_item_and_what_was_interrupted() {
        let tmp = tempfile::tempdir().unwrap();
        let record = |kind, phase: &str, item: Option<ItemKind>, source: Option<&str>, launcher: Option<&str>| {
            let mut record = JournalRecord::new(OperationId::new_random(), kind, phase, tmp.path()).unwrap();
            record.item_kind = item;
            record.source_name = source.map(str::to_string);
            record.launcher_name = launcher.map(str::to_string);
            record
        };
        let folder = Some(ItemKind::Directory);
        let file = Some(ItemKind::File);
        for (record, expected) in [
            (
                record(OperationKind::Protect, "copying", folder, Some("Finance"), Some("Finance.lwfolder")),
                "Protecting the folder Finance was interrupted",
            ),
            (
                record(OperationKind::Protect, "retired", file, Some("Passport.pdf"), Some("Document.lwfile")),
                "Protecting the file Passport.pdf was interrupted",
            ),
            (
                record(
                    OperationKind::RemoveProtection,
                    "quarantining",
                    folder,
                    Some("Restored"),
                    Some("Finance.lwfolder"),
                ),
                "Removing protection from the folder Finance was interrupted",
            ),
            (
                record(OperationKind::ChangePassword, "committing", file, None, Some("Passport.pdf.lwfile")),
                "Changing the password of the file Passport.pdf was interrupted",
            ),
            (record(OperationKind::Protect, "validated", None, None, None), "Protecting an item was interrupted"),
            (record(OperationKind::Move, "copying", folder, None, None), "Moving a folder was interrupted"),
        ] {
            let description = match record.kind {
                OperationKind::Protect => crate::protect::describe(&record).0,
                OperationKind::ChangePassword => crate::rewrap::describe(&record).0,
                OperationKind::RemoveProtection => crate::restore::describe(&record).0,
                _ => interrupted(&record),
            };
            assert_eq!(description, expected);
            assert!(!description.contains(&record.phase), "{description}");
        }
    }
}
