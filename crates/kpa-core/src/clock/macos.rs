//! macOS: `CLOCK_MONOTONIC_RAW`.

use std::time::Duration;

/// macOS's `CLOCK_MONOTONIC_RAW`, which counts the time the machine spends
/// asleep (`CLOCK_MONOTONIC` and `Instant` don't).
pub(super) fn counting_sleep() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a live `timespec`, which the call fills in.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut now) };
    if rc != 0 {
        // The clock is always there on macOS; zero reads as a clock that
        // hasn't moved, which never expires an idle timer early.
        return Duration::ZERO;
    }
    Duration::new(
        now.tv_sec.try_into().unwrap_or(0),
        now.tv_nsec.try_into().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::Moment;
    use super::*;

    /// A moment is a `CLOCK_MONOTONIC_RAW` reading: a reading taken between
    /// two of the clock's lies between them.
    #[test]
    fn now_is_on_the_clock_that_counts_sleep() {
        let before = counting_sleep();
        let now = Moment::now();
        let after = counting_sleep();

        assert!(Moment(before) <= now && now <= Moment(after));
        assert!(after >= before && after > Duration::ZERO);
    }
}
