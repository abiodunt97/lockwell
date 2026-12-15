//! Lockwell coordination between cooperating clients (plan sections 6.1 and 7.2).
//!
//! Everything here lives in a package's (or staging package's) `coordination/` folder on
//! the shared storage:
//!
//! ```text
//! coordination/
//!   claim/                   exists only while a claim is held
//!     claim.json             token, purpose, app version, optional device label and IDs
//!     heartbeat.json         optional, diagnostic only
//!   txn.json                 exists only while an operation is incomplete
//! ```
//!
//! * [`claim`]: the single exclusive claim per package. Created with a server-mediated
//!   atomic directory create, owned by a random token, released only with that token,
//!   never expired automatically. A stale claim is cleared only by the guided
//!   [`clear_stale`].
//! * [`txn`]: the shared incomplete-operation marker that makes other clients refuse a
//!   normal unlock and offer recovery.
//!
//! All of it is advisory between Lockwell clients. It doesn't stop other tools or
//! anyone with write access to the share. Content read from the share is untrusted: reads
//! are bounded to 16 KiB, parsing is strict, and the content is only ever a hint, never
//! authority to delete user data. Every file system call goes through the storage crate,
//! so links and reparse points are never followed at the final component and nothing is
//! overwritten except app-owned metadata through an atomic replace.

pub mod claim;
mod fsio;
pub mod txn;
pub mod validate;

pub use claim::{
    CLAIM_MAX_BYTES, CLAIM_SCHEMA_VERSION, CLAIM_TOMBSTONE_PREFIX, CLOCK_PROBE_PREFIX, ClaimIds, ClaimInfo,
    ClaimPurpose, ClaimStatus, HEARTBEAT_FILE, Heartbeat, HeldClaim, ReleaseFailed, acquire, claim_ages_on_share,
    clear_stale, heartbeat_age_on_share, inspect, marker_age_on_share, read_heartbeat, release, remove_heartbeat,
    touch_heartbeat, try_release, verify_held,
};
pub use fsio::ensure_coordination_dir;
pub use txn::{
    TXN_MARKER_MAX_BYTES, TXN_SCHEMA_VERSION, TXN_TOMBSTONE_PREFIX, TxnMarker, clear_txn_marker,
    clear_unreadable_txn_marker, read_txn_marker, write_txn_marker,
};
pub use validate::{is_disallowed_display_char, validate_device_label, validate_phase};

#[cfg(test)]
pub(crate) mod tests_support {
    use std::path::Path;

    /// Names directly inside `dir`, sorted.
    pub(crate) fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }
}
