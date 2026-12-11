//! OS session events (plan sections 6.4 and 9.1).
//!
//! This module defines an interface for events the controller can't get without them: a
//! screen lock, a switch to another user, and a suspend before it happens. Real sources still
//! have to be written: Windows `WTSRegisterSessionNotification` and
//! `RegisterSuspendResumeNotification`, macOS `NSWorkspace` notifications, the logind D-Bus
//! signals on Linux. Until then [`platform_session_events`] returns [`NoSessionEvents`], which
//! never fires.
//!
//! What the controller covers without this module (`lockwell_controller::server` and
//! `lockwell_controller::termination`): a wake from sleep, noticed by comparing the wall clock
//! with the monotonic one, after which every item is checked and, with the setting, locked;
//! and logout and shutdown, through the termination signals on macOS and Linux and the logoff
//! and shutdown messages on Windows, after which every item is locked before it stops. A
//! locked screen or a user switch without sleep isn't noticed (docs/limitations.md).

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use lockwell_core::LwResult;

/// A change in the user's OS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionEvent {
    /// The screen was locked or the user switched away.
    Locked,
    /// The session was unlocked.
    Unlocked,
    /// The machine is about to sleep or hibernate. Time to act may be very short.
    Suspending,
    /// The machine woke up. Mounts and network storage must be checked again.
    Resumed,
    /// The user is logging off or the machine is shutting down.
    ShuttingDown,
}

/// Callback that receives session events. Called from a platform thread, so it must be
/// quick and must not block on the UI.
pub type SessionEventHandler = Arc<dyn Fn(SessionEvent) + Send + Sync>;

/// A source of session events.
pub trait SessionEvents: Send + Sync {
    /// True when this source can deliver events on this platform.
    fn is_supported(&self) -> bool;

    /// Start delivering events to `handler`, replacing any earlier handler.
    fn subscribe(&self, handler: SessionEventHandler) -> LwResult<()>;

    /// Stop delivering events. Safe to call more than once.
    fn unsubscribe(&self);
}

/// Session event source that never fires. Placeholder until real sources are written (see
/// the module docs for what the controller covers meanwhile).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSessionEvents;

impl SessionEvents for NoSessionEvents {
    fn is_supported(&self) -> bool {
        false
    }

    fn subscribe(&self, handler: SessionEventHandler) -> LwResult<()> {
        drop(handler);
        Ok(())
    }

    fn unsubscribe(&self) {}
}

/// The session event source for this platform. Always [`NoSessionEvents`] for now.
pub fn platform_session_events() -> Box<dyn SessionEvents> {
    Box::new(NoSessionEvents)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn stub_never_fires() {
        let source = platform_session_events();
        assert!(!source.is_supported());
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        source
            .subscribe(Arc::new(move |_| {
                c.fetch_add(1, Ordering::SeqCst);
            }))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        source.unsubscribe();
        source.unsubscribe();
        assert_eq!(count.load(Ordering::SeqCst), 0);
        // The handler was dropped, so only the test's clone remains.
        assert_eq!(Arc::strong_count(&count), 1);
    }

    #[test]
    fn events_serialize_in_camel_case() {
        let all = [
            SessionEvent::Locked,
            SessionEvent::Unlocked,
            SessionEvent::Suspending,
            SessionEvent::Resumed,
            SessionEvent::ShuttingDown,
        ];
        let names: Vec<String> = all.iter().map(|e| serde_json::to_string(e).unwrap()).collect();
        assert_eq!(names, ["\"locked\"", "\"unlocked\"", "\"suspending\"", "\"resumed\"", "\"shuttingDown\""]);
    }
}
