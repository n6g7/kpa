//! Android: `CLOCK_BOOTTIME`, as on Linux.

use std::time::Duration;

/// Android's `CLOCK_BOOTTIME`: `CLOCK_MONOTONIC` plus the time spent
/// suspended.
pub(super) fn counting_sleep() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        now.tv_sec.try_into().unwrap_or(0),
        now.tv_nsec.try_into().unwrap_or(0),
    )
}
