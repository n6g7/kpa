//! The flood cap: at most [`MAX_PER_MINUTE`] posts in any minute, and one
//! warning a minute for the uses past it. Pure: the time is passed in.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Posts allowed in any [`WINDOW`].
pub(super) const MAX_PER_MINUTE: usize = 6;
const WINDOW: Duration = Duration::from_secs(60);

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

#[derive(Default)]
pub(super) struct Limiter {
    /// When each of the last posts was admitted, oldest first.
    admitted: VecDeque<Instant>,
    last_warned: Option<Instant>,
}

impl Limiter {
    /// Whether a use at `now` may post.
    pub(super) fn admit(&mut self, now: Instant) -> Admit {
        while let Some(&oldest) = self.admitted.front() {
            if now.saturating_duration_since(oldest) >= WINDOW {
                self.admitted.pop_front();
            } else {
                break;
            }
        }
        if self.admitted.len() < MAX_PER_MINUTE {
            self.admitted.push_back(now);
            return Admit::Post;
        }
        self.dropped(now)
    }

    /// A use dropped for another reason than the cap (the worker's queue is
    /// full), on the same warning clock.
    pub(super) fn dropped(&mut self, now: Instant) -> Admit {
        let warn = self
            .last_warned
            .is_none_or(|at| now.saturating_duration_since(at) >= WINDOW);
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
    fn a_full_queue_shares_the_warning_clock() {
        let start = Instant::now();
        let mut limiter = Limiter::default();
        assert_eq!(limiter.dropped(start), Admit::Drop { warn: true });
        assert_eq!(limiter.dropped(at(start, 5)), Admit::Drop { warn: false });
    }
}
