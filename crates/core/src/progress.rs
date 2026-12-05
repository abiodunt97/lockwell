//! Progress reporting and cooperative cancellation for long operations.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, LwError, LwResult};

/// Cooperative cancellation flag shared between a caller and a running operation.
///
/// Cancellation is a request, not a kill. Operations check it only at points where
/// stopping is safe. After a destructive commit has started, cancellation turns into a
/// recovery action instead of an abort (plan section 6.2).
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// `Err(CANCELLED)` if cancellation was requested.
    pub fn check(&self) -> LwResult<()> {
        if self.is_cancelled() {
            Err(LwError::new(ErrorCode::Cancelled, "cancelled by request"))
        } else {
            Ok(())
        }
    }
}

/// Phases shown in the protect progress screen (plan section 11.1) and reused by other
/// long operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProgressPhase {
    Enumerating,
    Encrypting,
    Verifying,
    Finalising,
    CleaningUp,
    Decrypting,
    Restoring,
    Rewrapping,
}

/// One progress update. Counts only. Never file names from inside a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub phase: ProgressPhase,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Receiver of progress updates.
pub trait ProgressSink: Send {
    fn report(&mut self, progress: Progress);
}

/// A sink that drops every update.
pub struct NoProgress;

impl ProgressSink for NoProgress {
    fn report(&mut self, _progress: Progress) {}
}

impl<F: FnMut(Progress) + Send> ProgressSink for F {
    fn report(&mut self, progress: Progress) {
        self(progress)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_token_is_shared() {
        let a = CancelToken::new();
        let b = a.clone();
        assert!(a.check().is_ok());
        b.cancel();
        assert_eq!(a.check().unwrap_err().code, ErrorCode::Cancelled);
    }

    #[test]
    fn closures_are_sinks() {
        let mut seen = 0u64;
        {
            let mut sink = |p: Progress| seen += p.files_done;
            sink.report(Progress {
                phase: ProgressPhase::Encrypting,
                files_done: 3,
                files_total: 5,
                bytes_done: 0,
                bytes_total: 0,
            });
        }
        assert_eq!(seen, 3);
    }
}
