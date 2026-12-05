//! Per-item state machine (plan section 6).
//!
//! The persistent conversion state and the local unlock session are tracked separately
//! by callers. This module only says which transitions are legal. It never decides that
//! an item is locked: callers must have evidence (mount gone, writes committed) before
//! they fire [`StateEvent::LockSucceeded`].
//!
//! Extension to the plan's diagram: a `Maintenance` state covers password change, managed
//! move, export and delete. It starts from `Locked` and ends in `Locked` or
//! `RecoveryRequired`, or `Unprotected` for a verified managed delete.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemState {
    Unprotected,
    Protecting,
    Locked,
    Unlocking,
    Unlocked,
    Locking,
    RemovingProtection,
    Maintenance,
    RecoveryRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StateEvent {
    BeginProtect,
    /// Verified commit and plaintext cleanup finished.
    ProtectCommitted,
    ProtectUncertain,
    /// Verified rollback: the original is back and app-owned staging is gone.
    ProtectRolledBack,
    BeginUnlock,
    /// Wrong password, cancel, or another safe failure. No mount exists.
    UnlockFailed,
    /// Authenticated and the mount is verified ready.
    UnlockSucceeded,
    BeginLock,
    /// Handles closed, writes committed and the mount is verified gone.
    LockSucceeded,
    /// Busy or cancelled. The mount is still there.
    LockAborted,
    /// Write state is unknown or storage disconnected.
    LockUncertain,
    BeginRemoveProtection,
    RemoveSucceeded,
    RemoveUncertain,
    /// Failed or cancelled before anything destructive. The package is still intact.
    RemoveAborted,
    BeginMaintenance,
    MaintenanceDone,
    MaintenanceUncertain,
    /// Verified managed delete of the whole package.
    MaintenanceDeleted,
    /// Missing, corrupt or conflicting package detected while locked.
    PackageProblem,
    RecoveryRepaired,
    RecoveryRolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("illegal state transition: {from:?} on {event:?}")]
pub struct InvalidTransition {
    pub from: ItemState,
    pub event: StateEvent,
}

impl ItemState {
    /// The state after `event`, or an error if the transition isn't in the diagram.
    pub fn next(self, event: StateEvent) -> Result<ItemState, InvalidTransition> {
        use ItemState as S;
        use StateEvent as E;
        let to = match (self, event) {
            (S::Unprotected, E::BeginProtect) => S::Protecting,
            (S::Protecting, E::ProtectCommitted) => S::Locked,
            (S::Protecting, E::ProtectUncertain) => S::RecoveryRequired,
            (S::Protecting, E::ProtectRolledBack) => S::Unprotected,

            (S::Locked, E::BeginUnlock) => S::Unlocking,
            (S::Unlocking, E::UnlockFailed) => S::Locked,
            (S::Unlocking, E::UnlockSucceeded) => S::Unlocked,

            (S::Unlocked, E::BeginLock) => S::Locking,
            (S::Locking, E::LockSucceeded) => S::Locked,
            (S::Locking, E::LockAborted) => S::Unlocked,
            (S::Locking, E::LockUncertain) => S::RecoveryRequired,

            (S::Locked, E::BeginRemoveProtection) => S::RemovingProtection,
            (S::RemovingProtection, E::RemoveSucceeded) => S::Unprotected,
            (S::RemovingProtection, E::RemoveUncertain) => S::RecoveryRequired,
            (S::RemovingProtection, E::RemoveAborted) => S::Locked,

            (S::Locked, E::BeginMaintenance) => S::Maintenance,
            (S::Maintenance, E::MaintenanceDone) => S::Locked,
            (S::Maintenance, E::MaintenanceUncertain) => S::RecoveryRequired,
            (S::Maintenance, E::MaintenanceDeleted) => S::Unprotected,

            (S::Locked, E::PackageProblem) => S::RecoveryRequired,
            (S::RecoveryRequired, E::RecoveryRepaired) => S::Locked,
            (S::RecoveryRequired, E::RecoveryRolledBack) => S::Unprotected,
            (from, event) => return Err(InvalidTransition { from, event }),
        };
        Ok(to)
    }

    /// True when a decrypted view may exist on this client.
    pub const fn may_have_plaintext_view(self) -> bool {
        matches!(self, ItemState::Unlocking | ItemState::Unlocked | ItemState::Locking)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ItemState as S;
    use StateEvent as E;

    #[test]
    fn happy_path() {
        let s = S::Unprotected.next(E::BeginProtect).unwrap();
        let s = s.next(E::ProtectCommitted).unwrap();
        assert_eq!(s, S::Locked);
        let s = s.next(E::BeginUnlock).unwrap().next(E::UnlockSucceeded).unwrap();
        assert_eq!(s, S::Unlocked);
        let s = s.next(E::BeginLock).unwrap().next(E::LockSucceeded).unwrap();
        assert_eq!(s, S::Locked);
    }

    #[test]
    fn cannot_lock_without_locking_phase() {
        assert!(S::Unlocked.next(E::LockSucceeded).is_err());
        assert!(S::Unlocking.next(E::LockSucceeded).is_err());
    }

    #[test]
    fn wrong_password_returns_to_locked() {
        let s = S::Locked.next(E::BeginUnlock).unwrap().next(E::UnlockFailed).unwrap();
        assert_eq!(s, S::Locked);
    }

    #[test]
    fn busy_lock_stays_unlocked() {
        let s = S::Locking.next(E::LockAborted).unwrap();
        assert_eq!(s, S::Unlocked);
        assert!(s.may_have_plaintext_view());
    }

    #[test]
    fn recovery_paths() {
        assert_eq!(S::Locked.next(E::PackageProblem).unwrap(), S::RecoveryRequired);
        assert_eq!(S::RecoveryRequired.next(E::RecoveryRepaired).unwrap(), S::Locked);
        assert_eq!(S::RecoveryRequired.next(E::RecoveryRolledBack).unwrap(), S::Unprotected);
        assert!(S::RecoveryRequired.next(E::BeginUnlock).is_err());
    }

    #[test]
    fn unprotected_cannot_unlock() {
        assert!(S::Unprotected.next(E::BeginUnlock).is_err());
    }
}
