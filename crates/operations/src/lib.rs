//! Lockwell durable workflows (plan section 6).
//!
//! * [`protect`]: first conversion of a folder or a file into a protected package (6.2, 10).
//! * [`session`]: unlock into a mounted view and lock again (6.3, 6.4). A protected file's
//!   vault is mounted with only its `content/` folder visible.
//! * [`rewrap`]: change password by rewrapping the masterkey (6.6).
//! * [`restore`]: remove protection by restoring verified plaintext (6.5).
//! * [`recovery`]: list and reconcile interrupted operations (6.1).
//!
//! Shared building blocks: [`context`] (engine factory, platform hooks, fault injection),
//! [`journal`] (durable local operation journal), [`tx`] (journal plus shared marker
//! phase transitions) and [`verify`] (comparing a cleartext tree with a vault listing).
//!
//! STABLE CONTRACT: the public signatures in `context`, `journal`, `tx`, `verify` and the
//! entry points in `protect`, `session`, `rewrap`, `restore` and `recovery` are used by
//! the controller. Add freely, don't change existing signatures without updating callers.

pub mod context;
#[cfg(test)]
mod crash_matrix;
#[cfg(test)]
mod file_tests;
mod item_meta;
pub mod journal;
mod maintenance;
pub mod protect;
pub mod recovery;
pub mod reminder;
pub mod restore;
pub mod rewrap;
pub mod selection;
pub mod session;
pub mod stale_claim;
pub mod tx;
pub mod verify;

pub use context::{
    EngineFactory, FaultInjector, NoFaults, OpContext, PlatformHooks, RealPlatform, WorkerEngineFactory,
};
pub use journal::{Journal, JournalRecord};
/// The text of scan warnings for people, with dropped metadata grouped per kind.
pub use lockwell_storage::describe_warnings;
pub use recovery::{
    PendingOperation, PendingReport, RecoveryDecision, RecoveryOutcome, UnreadableRecord, list_pending, recover,
};
pub use stale_claim::{
    ClaimReport, ClearClaimRequest, ClearConversionClaimRequest, ClearedClaim, ClearedConversionClaim,
    ConversionClaimReport, LocalSession, LocalUse, clear_stale_claim, clear_stale_conversion_claim,
    inspect_conversion_claim, inspect_stale_claim,
};
