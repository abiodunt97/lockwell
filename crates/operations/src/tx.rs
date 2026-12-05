//! Phase transitions: local journal first, then the shared marker, with fault points
//! around each transition (plan section 6.1: "Record intent before each destructive
//! transition").
//!
//! Fault point names are `<kind>:before-<phase>` and `<kind>:after-<phase>`, for example
//! `protect:before-retired`. Workflows add their own points around individual steps with
//! [`OpContext::fault`].

use std::path::{Path, PathBuf};

use lockwell_coordinator::{TxnMarker, clear_txn_marker, write_txn_marker};
use lockwell_core::{ErrorCode, LwError, LwResult};

use crate::context::{OpContext, is_injected_crash};
use crate::journal::JournalRecord;

pub struct Tx<'a> {
    ctx: &'a OpContext,
    record: JournalRecord,
    marker_dir: Option<PathBuf>,
}

impl<'a> Tx<'a> {
    /// Write the first journal record and return the transaction.
    ///
    /// Only the record exists at this point. If anything fails right after writing it, the
    /// record is taken back, so the caller's error doesn't leave a pending operation behind.
    /// If taking it back fails too: `RECOVERY_REQUIRED`.
    pub fn begin(ctx: &'a OpContext, record: JournalRecord) -> LwResult<Tx<'a>> {
        ctx.fault(&format!("{}:before-begin", record.kind.as_str()))?;
        ctx.journal.begin(&record)?;
        if let Err(error) = ctx.fault(&format!("{}:after-begin", record.kind.as_str())) {
            if is_injected_crash(&error) {
                return Err(error);
            }
            if let Err(cleanup) = ctx.journal.complete(record.operation_id) {
                return Err(LwError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "operation {} stopped ({}) and its journal record couldn't be removed ({}): {}",
                        record.operation_id, error.code, cleanup.code, cleanup.message
                    ),
                ));
            }
            return Err(error);
        }
        Ok(Tx { ctx, record, marker_dir: None })
    }

    /// Continue a transaction from a journal record (recovery).
    pub fn resume(ctx: &'a OpContext, record: JournalRecord, marker_dir: Option<PathBuf>) -> Tx<'a> {
        Tx { ctx, record, marker_dir }
    }

    pub fn ctx(&self) -> &'a OpContext {
        self.ctx
    }

    pub fn record(&self) -> &JournalRecord {
        &self.record
    }

    /// Change fields, then call [`Tx::save`] or [`Tx::phase`] to make them durable.
    pub fn record_mut(&mut self) -> &mut JournalRecord {
        &mut self.record
    }

    /// Persist the current record without changing phase.
    pub fn save(&mut self) -> LwResult<()> {
        self.ctx.journal.update(&mut self.record)
    }

    /// The coordination directory that holds this operation's shared marker, if any. The
    /// marker moves with the package (staging dir, then final package dir).
    pub fn set_marker_dir(&mut self, dir: Option<&Path>) {
        self.marker_dir = dir.map(Path::to_path_buf);
    }

    pub fn marker_dir(&self) -> Option<&Path> {
        self.marker_dir.as_deref()
    }

    /// Record a new phase durably: fault point, journal, shared marker, fault point.
    pub fn phase(&mut self, phase: &str) -> LwResult<()> {
        let kind = self.record.kind.as_str();
        self.ctx.fault(&format!("{kind}:before-{phase}"))?;
        self.record.phase = phase.to_string();
        self.ctx.journal.update(&mut self.record)?;
        if let Some(dir) = &self.marker_dir {
            let marker = TxnMarker::new(self.record.operation_id, self.record.kind, phase, self.record.package_id)?;
            write_txn_marker(dir, &marker)?;
        }
        self.ctx.fault(&format!("{kind}:after-{phase}"))?;
        Ok(())
    }

    /// Best effort: note the error code in the journal. Skipped for injected crashes,
    /// because a crashed process can't write anything.
    pub fn note_error(&mut self, err: &lockwell_core::LwError) {
        if is_injected_crash(err) {
            return;
        }
        self.record.last_error = Some(err.code);
        let _ = self.ctx.journal.update(&mut self.record);
    }

    /// Finish: clear the shared marker (if any) and remove the journal record.
    pub fn finish(self) -> LwResult<()> {
        let kind = self.record.kind.as_str();
        self.ctx.fault(&format!("{kind}:before-finish"))?;
        if let Some(dir) = &self.marker_dir {
            clear_txn_marker(dir, self.record.operation_id)?;
        }
        self.ctx.journal.complete(self.record.operation_id)?;
        self.ctx.fault(&format!("{kind}:after-finish"))?;
        Ok(())
    }

    /// Leave the record in place for recovery and give it back.
    pub fn into_record(self) -> JournalRecord {
        self.record
    }
}
