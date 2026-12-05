//! OS session events (plan sections 6.4 and 9.1).
//!
//! The controller locks unlocked items when the session locks, the machine suspends or
//! the user logs off, and reconciles on resume. This module defines the interface.
//!
//! WP3 work: real sources still have to be written. Windows will use
//! `WTSRegisterSessionNotification` (lock and unlock), `RegisterSuspendResumeNotification`
//! (suspend and resume) and `WM_QUERYENDSESSION` / `WM_ENDSESSION` (shutdown) on a hidden
//! message window. macOS will use `NSWorkspace` notifications and Linux the logind D-Bus
//! signals. Until then [`platform_session_events`] returns [`NoSessionEvents`], which never
//! fires, and the controller must rely on explicit lock and the inactivity timer.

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

/// Session event source that never fires. Placeholder until WP3 adds real sources.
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
