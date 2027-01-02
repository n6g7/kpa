//! Time that counts the machine's sleep.
//!
//! The idle timer is what still locks a database when nothing tells kpa of
//! a suspend (`docs/threat-model.md` ASM-7), so the time it measures has to
//! pass while the machine is asleep too. `std::time::Instant` doesn't: on
//! Linux it stops across a suspend, which would leave a database unlocked
//! after a night's sleep with most of its `idle_timeout` still to run. A
//! [`Moment`] keeps counting.
//!
//! The OS's reading of that clock is in `linux.rs`, `macos.rs` and `android.rs`.
//!
//! Only the idle timer needs this. A prompt's or an approval's deadline is
//! awake time, and stays an `Instant`.

use std::ops::{Add, Sub};
use std::time::Duration;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "android")]
#[path = "android.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// A point on a clock that keeps counting while the machine sleeps. Only
/// differences between two of them mean anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment(Duration);

impl Moment {
    /// The clock now.
    pub fn now() -> Moment {
        Moment(imp::counting_sleep())
    }

    /// This moment as the clock's reading: the time since the clock began
    /// counting. It is for a record that outlasts the process and is read
    /// again by one that starts before the machine restarts, with
    /// [`Moment::from_reading`]. After a restart the clock began again and a
    /// reading means nothing, so the record says which start it belongs to.
    pub fn reading(self) -> Duration {
        self.0
    }

    /// The moment a reading of the clock, taken since the machine last
    /// started counting, names.
    pub fn from_reading(reading: Duration) -> Moment {
        Moment(reading)
    }

    /// How long after `earlier` this is, zero if `earlier` is later.
    pub fn saturating_duration_since(self, earlier: Moment) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

impl Add<Duration> for Moment {
    type Output = Moment;

    fn add(self, later: Duration) -> Moment {
        Moment(self.0 + later)
    }
}

impl Sub<Duration> for Moment {
    type Output = Moment;

    fn sub(self, earlier: Duration) -> Moment {
        Moment(self.0.saturating_sub(earlier))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_saturate_at_zero_and_add_and_subtract() {
        let early = Moment(Duration::from_secs(10));
        let late = early + Duration::from_secs(5);

        assert_eq!(
            late.saturating_duration_since(early),
            Duration::from_secs(5)
        );
        assert_eq!(early.saturating_duration_since(late), Duration::ZERO);
        assert_eq!(late - Duration::from_secs(5), early);
        assert_eq!(early - Duration::from_secs(60), Moment(Duration::ZERO));
        assert_eq!(Moment::from_reading(late.reading()), late);
    }
}
