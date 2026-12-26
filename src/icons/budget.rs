//! The budget of base64 icon data one answer carries, which each front end
//! sets for itself and this keeps.

use std::collections::HashSet;
use std::hash::Hash;

/// What a front end spends on the images of one answer. An icon is named by
/// a key (its id, with the database if the front end serves each database's
/// own) and costs the length of its base64 once, however many entries name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget<K: Hash + Eq> {
    limit: usize,
    used: usize,
    admitted: HashSet<K>,
}

impl<K: Hash + Eq> Budget<K> {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            admitted: HashSet::new(),
        }
    }

    /// Whether the image under `key`, `cost` base64 bytes long, is in the
    /// answer: it is if it was admitted before, which costs nothing more, or
    /// if it fits what is left. One that doesn't fit is not admitted, and a
    /// smaller one after it still can be.
    pub fn admit(&mut self, key: K, cost: usize) -> bool {
        if self.admitted.contains(&key) {
            return true;
        }
        if self.used.saturating_add(cost) > self.limit {
            return false;
        }
        self.used += cost;
        self.admitted.insert(key);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_icon_costs_once_and_one_past_the_limit_is_refused() {
        let mut budget = Budget::new(10);
        assert!(budget.admit("a", 6));
        assert!(budget.admit("a", 6));
        assert!(!budget.admit("b", 5));
        assert!(budget.admit("c", 4));
        assert!(!budget.admit("d", 1));
    }
}
