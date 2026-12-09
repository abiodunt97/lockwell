//! Lockwell engine boundary (plan sections 3.2, 4.2 and 12.1).
//!
//! * [`engine`]: the [`VaultEngine`] trait and the types it exchanges.
//! * [`protocol`]: wire types of the engine worker protocol, version 1
//!   (`docs/engine-worker-protocol.md`).
//! * [`client`]: the protocol client (framing, id matching, cancel and stall handling).
//! * [`worker`]: [`WorkerEngine`], which runs the Java worker as a child process.
//! * `mock` (feature `mock`, debug builds only): `MockEngine`, an in-memory engine for fast
//!   tests of higher layers.
//!
//! Passwords enter as borrowed core [`lockwell_core::Secret`] values and leave only as
//! bytes in a wiped buffer written to the worker's stdin.

#[cfg(all(feature = "mock", not(debug_assertions)))]
compile_error!("the `mock` feature of lockwell-engine-api is for tests only and mustn't be enabled in release builds");

pub mod client;
pub mod engine;
#[cfg(feature = "mock")]
pub mod mock;
pub mod protocol;
pub mod worker;

pub use client::{ClientState, ClientTimings, ProtocolClient};
pub use engine::{
    CloseReport, EngineCapabilities, EngineInfo, FILE_CONTENT_DIR, ITEM_METADATA_PATH, KeyFileState, MASTERKEY_FILE,
    METADATA_DIR, METADATA_MAX_BYTES, METADATA_MAX_DEPTH, MountActivity, MountInfo, MountTarget, REWRAP_BACKUP_PREFIX,
    REWRAP_STAGED_PREFIX, RewrapStatus, TreeEntry, TreeEntryKind, TreeSummary, UnmountOutcome, VAULT_CONFIG_FILE,
    VOLUME_NAME_MAX_CHARS, VaultAudit, VaultEngine, VaultHandle, is_metadata_path, is_portable_vault_path,
    metadata_json_problem, rewrap_backup_name, rewrap_staged_name,
};
#[cfg(feature = "mock")]
pub use mock::{MockController, MockEngine};
pub use worker::{
    RESTART_AFTER_UPDATE, WorkerConfig, WorkerEngine, after_update, program_path, program_replaced, spawn_breaking_away,
};
