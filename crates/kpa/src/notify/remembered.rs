//! The last few things a backend posted, kept to take down later.

use std::collections::VecDeque;

/// At most `capacity` values, the newest last. A value that doesn't fit is
/// handed back, so that whoever holds the thing it names can let it go.
pub(super) struct Remembered<T> {
    capacity: usize,
    kept: VecDeque<T>,
}

impl<T> Remembered<T> {
    pub(super) fn new(capacity: usize) -> Remembered<T> {
        Remembered {
            capacity,
            kept: VecDeque::new(),
        }
    }

    /// Keeps `value`. When that pushes the oldest out, `let_go` is given it,
    /// so that whoever holds the thing it names ends it at once.
    pub(super) fn push_closing(&mut self, value: T, let_go: impl FnOnce(T)) {
        self.kept.push_back(value);
        if self.kept.len() > self.capacity
            && let Some(oldest) = self.kept.pop_front()
        {
            let_go(oldest);
        }
    }

    /// Gives `let_go` everything kept, oldest first, and keeps nothing.
    pub(super) fn let_go_all(&mut self, let_go: impl FnOnce(&[T])) {
        let all: Vec<T> = self.kept.drain(..).collect();
        let_go(&all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_is_let_go_when_a_newer_one_does_not_fit() {
        let mut remembered = Remembered::new(3);
        let mut let_go = Vec::new();
        for n in 1..=4 {
            remembered.push_closing(n, |oldest| let_go.push(oldest));
        }
        assert_eq!(let_go, [1]);
    }

    #[test]
    fn everything_still_kept_is_let_go_once_and_then_nothing_is() {
        let mut remembered = Remembered::new(3);
        for n in 1..=4 {
            remembered.push_closing(n, |_| {});
        }
        let mut let_go = Vec::new();
        remembered.let_go_all(|all| let_go.extend_from_slice(all));
        assert_eq!(let_go, [2, 3, 4]);
        remembered.let_go_all(|all| assert!(all.is_empty()));
    }
}
