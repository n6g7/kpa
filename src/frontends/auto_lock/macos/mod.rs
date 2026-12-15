//! macOS: the display session is the daemon's own audit session while it has
//! graphic access. Its screen lock comes from the `com.apple.screenIsLocked`
//! notification and from the session dictionary, read at start and every
//! second; a switch to another user and a sleep come from their own
//! notifications. A daemon whose session has no graphic access (a `kpa serve`
//! started from an SSH login) watches nothing: it runs as a Linux one does
//! with no display session (`docs/headless.md` § 7), and the idle timer, an
//! explicit lock and a changed file still lock.
//!
//! The notifications and the power messages arrive on the main thread, from
//! AppKit's run loop (`daemon/macos.rs`), so `AutoLock::watching` runs on it.

mod dictionary;
mod notifications;
mod own_session;
mod power;
mod session;
mod watch;

use std::sync::Arc;
use std::sync::mpsc::Sender;

use objc2::MainThreadMarker;

use self::power::Power;
use self::watch::Watch;
use super::{AutoLock, Event};
use crate::log;

/// Where the lock triggers come from: macOS's own session. What
/// `AutoLock::watching` takes.
pub struct Source;

impl Source {
    /// The OS's own source: this process's login session.
    pub fn system() -> Source {
        Source
    }
}

impl AutoLock {
    /// This loop, watching the display session: reads it now, and from then
    /// on on every notification, wake and tick, sending its events to it. A
    /// sleep is answered once everything is locked. Must run on the main
    /// thread.
    pub fn watching(mut self, _source: Source) -> AutoLock {
        let power = start(self.events.clone());
        self.hold = Some(Box::new(move |after| {
            // Nothing is held while a database is unlocked: macOS holds a
            // sleep only once it announces it, and waits for the answer.
            if after.was_sleep
                && let Some(power) = &power
            {
                power.release();
            }
        }));
        self
    }
}

/// Whether this process's audit session has graphic access: it has a display
/// session to watch and an event loop to run.
pub fn has_graphic_access() -> bool {
    own_session::graphic_session().is_some()
}

/// The display session as the session dictionary says it now, for the tests
/// of a daemon started from this process's session: none where there is no
/// graphic access.
#[doc(hidden)]
pub fn display_session_now() -> crate::display_session::DisplaySession {
    match own_session::graphic_session() {
        Some(session) => dictionary::read(&session),
        None => crate::display_session::DisplaySession::None,
    }
}

fn start(events: Sender<Event>) -> Option<Arc<Power>> {
    let Some(session) = own_session::graphic_session() else {
        log::info(format_args!(
            "no display session: this process's audit session has no graphic access"
        ));
        return None;
    };
    let Some(mtm) = MainThreadMarker::new() else {
        log::warn(format_args!(
            "no display session: not started on the main thread"
        ));
        return None;
    };
    let watch = Arc::new(Watch::new(events, move || dictionary::read(&session)));
    watch.refresh();
    notifications::observe(mtm, Arc::clone(&watch));
    let power = power::register(Arc::clone(&watch));
    if power.is_none() {
        log::warn(format_args!(
            "could not register for power messages: a sleep will not wait for the lock"
        ));
    }
    watch::tick(watch);
    power
}
