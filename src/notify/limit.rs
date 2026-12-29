//! The flood cap: at most [`MAX_PER_MINUTE`] posts in any minute, and one
//! warning a minute for the uses past it. A notice that has waited a whole
//! minute is stale, and not posted either. Pure: the time is passed in.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Posts allowed in any [`WINDOW`].
pub(super) const MAX_PER_MINUTE: usize = 6;
pub(super) const WINDOW: Duration = Duration::from_secs(60);

/// What the cap says of one use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Admit {
    Post,
    /// Not posted. `warn` is true for the first one in a minute, the one the
    /// log hears of.
    Drop {
        warn: bool,
    },
}

pub(super) struct Limiter {
    /// The minute, shorter in a test.
    window: Duration,
    /// When each of the last posts was admitted, oldest first.
    admitted: VecDeque<Instant>,
    last_warned: Option<Instant>,
}

impl Default for Limiter {
    fn default() -> Limiter {
        Limiter::with_window(WINDOW)
    }
}

impl Limiter {
    /// A cap of [`MAX_PER_MINUTE`] in any `window`, which is a minute outside
    /// a test.
    pub(super) fn with_window(window: Duration) -> Limiter {
        Limiter {
            window,
            admitted: VecDeque::new(),
            last_warned: None,
        }
    }

    /// Whether a notice taken at `noticed` is too old at `now` to be shown as
    /// news: a window has passed since the use.
    pub(super) fn is_stale(&self, noticed: Instant, now: Instant) -> bool {
        now.saturating_duration_since(noticed) >= self.window
    }

    /// Whether a use at `now` would be admitted, counting nothing.
    pub(super) fn would_admit(&mut self, now: Instant) -> bool {
        self.expire(now);
        self.admitted.len() < MAX_PER_MINUTE
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&oldest) = self.admitted.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                self.admitted.pop_front();
            } else {
                break;
            }
        }
    }

    /// Whether a use at `now` may post: it is counted if it may.
    pub(super) fn admit(&mut self, now: Instant) -> Admit {
        self.expire(now);
        if self.admitted.len() < MAX_PER_MINUTE {
            self.admitted.push_back(now);
            return Admit::Post;
        }
        self.dropped(now)
    }

    /// A use dropped for another reason than the cap (the worker's queue is
    /// full, or the notice is stale), on the same warning clock.
    pub(super) fn dropped(&mut self, now: Instant) -> Admit {
        let warn = self
            .last_warned
            .is_none_or(|at| now.saturating_duration_since(at) >= self.window);
        if warn {
            self.last_warned = Some(now);
        }
        Admit::Drop { warn }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    #[test]
    fn six_post_and_the_seventh_is_dropped_with_one_warning() {
        let start = Instant::now();
        let mut limiter = Limiter::default();
        for i in 0..MAX_PER_MINUTE as u64 {
            assert_eq!(limiter.admit(at(start, i)), Admit::Post);
        }
        assert_eq!(limiter.admit(at(start, 10)), Admit::Drop { warn: true });
        assert_eq!(limiter.admit(at(start, 11)), Admit::Drop { warn: false });
    }

    #[test]
    fn the_window_slides() {
        let start = Instant::now();
        let mut limiter = Limiter::default();
        for _ in 0..MAX_PER_MINUTE {
            limiter.admit(start);
        }
        assert_eq!(limiter.admit(at(start, 59)), Admit::Drop { warn: true });
        assert_eq!(limiter.admit(at(start, 60)), Admit::Post);
    }

    #[test]
    fn the_warning_comes_again_a_minute_later() {
        let start = Instant::now();
        let mut limiter = Limiter::default();
        for _ in 0..MAX_PER_MINUTE {
            limiter.admit(start);
        }
        assert_eq!(limiter.admit(at(start, 1)), Admit::Drop { warn: true });
        for _ in 0..MAX_PER_MINUTE {
            assert_eq!(limiter.admit(at(start, 61)), Admit::Post);
        }
        assert_eq!(limiter.admit(at(start, 62)), Admit::Drop { warn: true });
    }

    #[test]
    fn a_notice_is_stale_once_a_window_has_passed() {
        let start = Instant::now();
        let limiter = Limiter::default();
        assert!(!limiter.is_stale(start, at(start, 59)));
        assert!(limiter.is_stale(start, at(start, 60)));
    }

    #[test]
    fn a_full_queue_shares_the_warning_clock() {
        let start = Instant::now();
        let mut limiter = Limiter::default();
        assert_eq!(limiter.dropped(start), Admit::Drop { warn: true });
        assert_eq!(limiter.dropped(at(start, 5)), Admit::Drop { warn: false });
    }
}
