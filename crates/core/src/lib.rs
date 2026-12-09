//! Lockwell core domain types.
//!
//! This crate holds the contracts that every other Lockwell crate shares:
//!
//! * [`ids`]: strict canonical identifiers (package, vault, operation, session, claim token).
//! * [`kind`]: protected item kinds and their launcher extensions.
//! * [`error`]: the error taxonomy from plan section 11.2 with user actions and retry semantics.
//! * [`state`]: the per-item state machine from plan section 6.
//! * [`secret`]: the [`secret::Secret`] password wrapper and password policy (plan section 4.2).
//! * [`layout`]: reserved names, size limits and the computed package layout (plan sections 2.1 and 5).
//!
//! The crate does no filesystem or network I/O.

pub mod error;
pub mod ids;
pub mod kind;
pub mod layout;
pub mod progress;
pub mod secret;
pub mod state;

pub use error::{ErrorCode, InnerPath, LwError, LwResult, RetryPolicy};
pub use ids::{ClaimToken, EngineVaultId, IdError, OperationId, PackageId, SessionId};
pub use kind::{AccessMode, ItemKind, OperationKind};
pub use layout::{PackageLayout, StagingLayout};
pub use progress::{CancelToken, NoProgress, Progress, ProgressPhase, ProgressSink};
pub use secret::{PasswordProblem, Secret};
pub use state::{InvalidTransition, ItemState, StateEvent};

/// Version of this Lockwell build, recorded in journals, claims and markers.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
