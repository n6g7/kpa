//! The one answer to "may a detail be shown now?".
//!
//! A detail (a title, a key's name, a host, a site) is shown only while the
//! display session is known to be unlocked and the user is not known to have
//! gone away. The display session says the first, as far as the locker tells
//! logind or the Mac; the second covers what it can't: a suspend, a lock that
//! logind is only asked for, a user switch, a lost watch. Those leave the
//! user away until something shows them back ([`Notifier::user_back`]).
//!
//! [`Notifier::user_back`]: super::Notifier::user_back

use std::sync::atomic::{AtomicBool, Ordering};

use crate::display_session::DisplayHandle;

pub(super) struct DetailGate {
    display: DisplayHandle,
    away: AtomicBool,
}

impl DetailGate {
    pub(super) fn new(display: DisplayHandle) -> DetailGate {
        DetailGate {
            display,
            away: AtomicBool::new(false),
        }
    }

    /// The user may have left: no detail until [`back`](DetailGate::back).
    pub(super) fn away(&self) {
        self.away.store(true, Ordering::SeqCst);
    }

    /// The user is known to be at the screen again.
    pub(super) fn back(&self) {
        self.away.store(false, Ordering::SeqCst);
    }

    /// Whether a detail may be shown at this moment. A session kpa can't
    /// read counts as locked.
    pub(super) fn allows_detail(&self) -> bool {
        !self.away.load(Ordering::SeqCst) && self.display.get().is_unlocked()
    }
}
