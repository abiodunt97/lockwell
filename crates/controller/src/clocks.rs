//! 2 clocks that tell time asleep from time awake: one stops while the computer sleeps, the
//! other doesn't. Neither moves when the wall clock is set (an NTP step, a time zone trip), so
//! a clock change is never taken for sleep.
//!
//! * Linux: `CLOCK_MONOTONIC` stops during suspend, `CLOCK_BOOTTIME` doesn't.
//! * macOS: `CLOCK_UPTIME_RAW` stops during sleep, `CLOCK_MONOTONIC` doesn't.
//! * Windows: `QueryUnbiasedInterruptTime` leaves out sleep and hibernation,
//!   `QueryInterruptTime` doesn't.

use std::time::Duration;

/// Both clocks at 1 look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReading {
    /// Time awake since a fixed start.
    pub awake: Duration,
    /// Time awake and asleep since a fixed start. Only differences between 2 readings count.
    pub total: Duration,
}

impl ClockReading {
    /// How long the computer slept between `earlier` and this reading.
    pub fn asleep_since(&self, earlier: &ClockReading) -> Duration {
        let total = self.total.saturating_sub(earlier.total);
        let awake = self.awake.saturating_sub(earlier.awake);
        total.saturating_sub(awake)
    }
}

/// Both clocks now. `None` where they can't be read: no sleep is noticed then.
pub fn now() -> Option<ClockReading> {
    platform::now()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use std::time::Duration;

    use super::ClockReading;

    /// Linux: the clock that stops in suspend, then the one that doesn't.
    #[cfg(target_os = "linux")]
    const CLOCKS: (libc::clockid_t, libc::clockid_t) = (libc::CLOCK_MONOTONIC, libc::CLOCK_BOOTTIME);
    /// macOS: the clock that stops in sleep, then the one that doesn't.
    #[cfg(target_os = "macos")]
    const CLOCKS: (libc::clockid_t, libc::clockid_t) = (libc::CLOCK_UPTIME_RAW, libc::CLOCK_MONOTONIC);

    fn read(clock: libc::clockid_t) -> Option<Duration> {
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: clock_gettime writes the valid timespec above and nothing else.
        if unsafe { libc::clock_gettime(clock, &mut now) } != 0 {
            return None;
        }
        Some(Duration::new(u64::try_from(now.tv_sec).ok()?, u32::try_from(now.tv_nsec).ok()?))
    }

    pub(super) fn now() -> Option<ClockReading> {
        Some(ClockReading { awake: read(CLOCKS.0)?, total: read(CLOCKS.1)? })
    }
}

#[cfg(windows)]
mod platform {
    use std::time::Duration;

    use windows_sys::Win32::System::WindowsProgramming::{QueryInterruptTime, QueryUnbiasedInterruptTime};

    use super::ClockReading;

    pub(super) fn now() -> Option<ClockReading> {
        let (mut awake, mut total) = (0u64, 0u64);
        // SAFETY: each writes 1 count of 100 ns units to the valid place given.
        let read = unsafe { QueryUnbiasedInterruptTime(&mut awake) } != 0;
        // SAFETY: as above. It can't fail.
        unsafe { QueryInterruptTime(&mut total) };
        let at = |units: u64| Duration::from_nanos(units.saturating_mul(100));
        read.then(|| ClockReading { awake: at(awake), total: at(total) })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    pub(super) fn now() -> Option<super::ClockReading> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clocks can be read here, and awake, nothing passes while asleep.
    #[test]
    fn both_clocks_are_read_and_awake_time_is_no_sleep() {
        let before = now().expect("both clocks can be read on this platform");
        std::thread::sleep(Duration::from_millis(50));
        let after = now().unwrap();
        assert!(after.awake > before.awake && after.total > before.total, "{before:?} {after:?}");
        assert!(after.asleep_since(&before) < Duration::from_millis(50), "{before:?} {after:?}");
    }

    #[test]
    fn sleep_is_the_time_only_the_total_clock_counted() {
        let at = |awake: u64, total: u64| ClockReading {
            awake: Duration::from_secs(awake),
            total: Duration::from_secs(total),
        };
        assert_eq!(at(105, 3705).asleep_since(&at(100, 100)), Duration::from_secs(3600));
        assert_eq!(at(105, 105).asleep_since(&at(100, 100)), Duration::ZERO);
        // Readings in the wrong order never give a sleep.
        assert_eq!(at(100, 100).asleep_since(&at(105, 3705)), Duration::ZERO);
    }
}
