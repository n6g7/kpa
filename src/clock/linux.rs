//! Linux: `CLOCK_BOOTTIME`.

use std::time::Duration;

/// Linux's `CLOCK_BOOTTIME`: `CLOCK_MONOTONIC` plus the time spent
/// suspended.
pub(super) fn counting_sleep() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        now.tv_sec.try_into().unwrap_or(0),
        now.tv_nsec.try_into().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use rustix::time::{ClockId, clock_gettime};

    use super::super::Moment;
    use super::*;

    fn read(id: ClockId) -> Duration {
        let now = clock_gettime(id);
        Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
    }

    /// A moment is a `CLOCK_BOOTTIME` reading, which includes the time the
    /// machine has spent suspended: it is never behind an earlier reading of
    /// the monotonic clock, and a reading taken between two of the boot
    /// clock's lies between them.
    #[test]
    fn now_is_on_the_clock_that_counts_sleep() {
        let monotonic = read(ClockId::Monotonic);
        let before = read(ClockId::Boottime);
        let now = Moment::now();
        let after = read(ClockId::Boottime);

        assert!(Moment(before) <= now && now <= Moment(after));
        assert!(now.0 >= monotonic);
    }
}
