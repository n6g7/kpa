//! What the front ends register to hear of unlocks and locks, and the order
//! they hear them in.

use super::{Covered, Databases};
use crate::cancel::CancelToken;
use crate::lock_cause::LockCause;

/// Told of every unlock and lock, in the thread that caused the change, before
/// the call that caused it returns. `unlocked` and `locked` come after the
/// core's lock is released: an observer may call back into the core, and may
/// block. `during_lock` comes with it held. An observer doesn't panic: a panic
/// skips the observers after it.
///
/// Each observer tags what it holds with the token of the unlock it belongs
/// to and compares on every use, so a late notification for an old unlock
/// can't touch the state of a new one: `locked(db, unlock)` drops the state
/// tagged with `unlock` and nothing else, and a use that finds state tagged
/// with another unlock's token starts afresh.
///
/// Observers are told in the order they were registered, each told of every
/// database a lock covered before the next is told anything, so what holds a
/// secret is registered before what releases the sleep delay. Lock order: the
/// core's lock, then the agent's state, then approvals. `locked` takes only
/// its observer's own lock; `unlocked` may take the core's lock first
/// (the agent's state does, to scan under it) and its own second. Nothing
/// takes them the other way round, and a guard from `open` must not outlive a
/// call that needs the core.
pub trait Observer: Send + Sync {
    /// `db` was unlocked; `unlock` is the unlock's token.
    fn unlocked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {}

    /// A lock covered `db`, unlocked or not, for `cause`, and its unlock's
    /// token is cancelled. It runs in the thread that locks, with the core's
    /// lock still held and before [`Observer::locked`]: what must be gone
    /// before any later unlock can start (the password cache's sealed
    /// password) goes here, since an unlock waits for the core's lock.
    ///
    /// Because the core's lock is held, this must not call the core or
    /// block. Lock order: the core's lock first, then the observer's own
    /// lock, never the other way round; an observer that takes a lock here
    /// holds it for a moment only.
    fn during_lock(&self, _db: &str, _cause: LockCause) {}

    /// A lock covered `db`, unlocked or not; `unlock` is the token of the
    /// unlock it ended, which is cancelled.
    fn locked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {}
}

impl Databases {
    /// In registration order, each observer is told of every database
    /// before the next is told anything.
    pub(super) fn tell_locked(&self, covered: &[Covered]) {
        for observer in &self.observers {
            for lock in covered {
                observer.locked(self, &lock.name, &lock.token);
            }
        }
    }

    pub(super) fn tell_unlocked(&self, name: &str, token: &CancelToken) {
        for observer in &self.observers {
            observer.unlocked(self, name, token);
        }
    }
}
