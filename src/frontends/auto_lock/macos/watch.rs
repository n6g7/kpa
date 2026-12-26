//! The watch on the display session: what every source of lock triggers
//! (the notifications, the power messages, the clock's tick) shares. Each
//! reads the session dictionary and sends what it shows as an [`Event`], in
//! the order the reads happened, and a read that shows nothing new sends
//! nothing.

use std::sync::Mutex;
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

use super::super::Event;
use crate::display_session::DisplaySession;

/// How far apart two reads of the session dictionary are at most: a lock
/// notification macOS never sent is caught within this.
const TICK: Duration = Duration::from_secs(1);

/// Whether a session is sent when it equals the last one sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sending {
    /// Not if the loop has it already: a read that shows nothing new.
    OnChange,
    /// Even if it equals the last one sent: a notification, which says
    /// something happened that the read may not show yet.
    Always,
}

pub(super) struct Watch {
    events: Sender<Event>,
    /// Reads the display session now.
    read: Box<dyn Fn() -> DisplaySession + Send + Sync>,
    /// The display session last sent, held while the next is read and sent
    /// so that the loop hears the reads in the order they were made. A read
    /// is a CoreGraphics call that needs nothing from the thread that waits
    /// on this lock, so holding the lock across it can't deadlock.
    last: Mutex<Option<DisplaySession>>,
}

impl Watch {
    pub(super) fn new(
        events: Sender<Event>,
        read: impl Fn() -> DisplaySession + Send + Sync + 'static,
    ) -> Watch {
        Watch {
            events,
            read: Box::new(read),
            last: Mutex::new(None),
        }
    }

    /// Reads the display session and sends it if it differs from the last
    /// one sent. Called at start, on every tick, on every wake and when
    /// the screen unlocks or the session comes back to the console.
    pub(super) fn refresh(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let session = (self.read)();
        self.send(&mut last, session, Sending::OnChange);
    }

    /// The screen locked, as the notification says. Sent whether or not the
    /// last read already showed it: a notification always locks, and the
    /// read behind it may not have caught up.
    pub(super) fn screen_locked(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let session = (self.read)().with_locked(true);
        self.send(&mut last, session, Sending::Always);
    }

    /// The user switched to another account, as the notification says. The
    /// dictionary may not show it yet, so the session is sent as locked and
    /// inactive whatever the read shows, and sent again even if it was
    /// already: that event is what has `auto_lock` lock everything for
    /// `LockCause::UserSwitch`, which discards what outlives a plain lock,
    /// without waiting for the next tick. Then everything is locked again.
    pub(super) fn session_resigned(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let session = (self.read)().locked_and_inactive();
        self.send(&mut last, session, Sending::Always);
        let _ = self.events.send(Event::LockRequested);
    }

    /// The Mac is about to sleep. Returns whether the loop has the message:
    /// if not, the caller must let the sleep go itself.
    pub(super) fn sleeping(&self) -> bool {
        self.events.send(Event::Sleeping).is_ok()
    }

    /// The Mac woke: the session may have changed while it slept.
    pub(super) fn woke(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.events.send(Event::Resumed);
        let session = (self.read)();
        self.send(&mut last, session, Sending::OnChange);
    }

    /// Sends `session` as the display session, or as a lost watch if there
    /// is none, unless it is the last one sent and `sending` says to send only
    /// what changed.
    fn send(&self, last: &mut Option<DisplaySession>, session: DisplaySession, sending: Sending) {
        if sending == Sending::OnChange && last.as_ref() == Some(&session) {
            return;
        }
        *last = Some(session.clone());
        let event = match session {
            DisplaySession::None => Event::WatchLost,
            session => Event::DisplayChanged(session),
        };
        let _ = self.events.send(event);
    }
}

/// Reads the display session every [`TICK`], for as long as the daemon
/// runs.
pub(super) fn tick(watch: std::sync::Arc<Watch>) {
    thread::Builder::new()
        .name("display-tick".to_string())
        .spawn(move || {
            loop {
                thread::sleep(TICK);
                watch.refresh();
            }
        })
        .expect("spawn the display session's tick thread");
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A watch whose display session is whatever the test sets.
    fn watch() -> (Watch, Arc<Mutex<DisplaySession>>, Receiver<Event>) {
        let (events, sent) = mpsc::channel();
        let shown = Arc::new(Mutex::new(DisplaySession::None));
        let reading = shown.clone();
        let watch = Watch::new(events, move || reading.lock().unwrap().clone());
        (watch, shown, sent)
    }

    fn unlocked() -> DisplaySession {
        DisplaySession::new("1", false, true)
    }

    fn locked() -> DisplaySession {
        DisplaySession::new("1", true, true)
    }

    #[test]
    fn a_read_that_shows_a_change_is_sent_once() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = unlocked();
        watch.refresh();
        watch.refresh();
        *shown.lock().unwrap() = locked();
        watch.refresh();
        watch.refresh();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(unlocked()),
                Event::DisplayChanged(locked())
            ]
        );
    }

    #[test]
    fn no_display_session_is_a_lost_watch() {
        let (watch, shown, sent) = watch();
        watch.refresh();
        *shown.lock().unwrap() = unlocked();
        watch.refresh();
        *shown.lock().unwrap() = DisplaySession::None;
        watch.refresh();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::WatchLost,
                Event::DisplayChanged(unlocked()),
                Event::WatchLost
            ]
        );
    }

    /// The notification beats the dictionary, and locks again even when the
    /// last read had shown the lock.
    #[test]
    fn a_lock_notification_marks_the_session_locked_whatever_the_dictionary_shows() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = unlocked();
        watch.screen_locked();
        *shown.lock().unwrap() = locked();
        watch.screen_locked();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(locked()),
                Event::DisplayChanged(locked())
            ]
        );
    }

    /// The dictionary has the last word on the state: a read that shows the
    /// session unlocked after the notification says so.
    #[test]
    fn a_read_after_a_lock_notification_that_shows_it_unlocked_unlocks_it() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = unlocked();
        watch.screen_locked();
        watch.refresh();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(locked()),
                Event::DisplayChanged(unlocked())
            ]
        );
    }

    #[test]
    fn a_user_switch_sends_the_session_then_locks_everything() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = DisplaySession::new("1", true, false);
        watch.session_resigned();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(DisplaySession::new("1", true, false)),
                Event::LockRequested
            ]
        );
    }

    /// The notification is believed over a read that still shows the session on
    /// the console, and says the same again when the read had shown it left.
    #[test]
    fn a_user_switch_marks_the_session_left_whatever_the_read_shows() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = unlocked();
        watch.refresh();
        watch.session_resigned();
        watch.session_resigned();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(unlocked()),
                Event::DisplayChanged(DisplaySession::new("1", true, false)),
                Event::LockRequested,
                Event::DisplayChanged(DisplaySession::new("1", true, false)),
                Event::LockRequested
            ]
        );
    }

    #[test]
    fn a_wake_reads_the_session_again() {
        let (watch, shown, sent) = watch();
        *shown.lock().unwrap() = locked();
        watch.refresh();
        *shown.lock().unwrap() = unlocked();
        watch.woke();
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [
                Event::DisplayChanged(locked()),
                Event::Resumed,
                Event::DisplayChanged(unlocked())
            ]
        );
    }

    /// A tick whose read started before the lock notification can't send
    /// its stale `Unlocked` after the `Locked`: the notification waits for
    /// the tick's read and send.
    #[test]
    fn a_slow_read_cannot_send_unlocked_after_a_lock_notification() {
        let (events, sent) = mpsc::channel();
        let (reading, started) = mpsc::channel::<()>();
        let reading = Mutex::new(reading);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let watch = Arc::new(Watch::new(events, move || {
            // The tick's read: it has started, and returns after the
            // notification thread has had time to send.
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                reading.lock().unwrap().send(()).unwrap();
                thread::sleep(Duration::from_millis(200));
                unlocked()
            } else {
                locked()
            }
        }));
        let tick = {
            let watch = watch.clone();
            thread::spawn(move || watch.refresh())
        };
        started.recv().unwrap();
        let notified = {
            let watch = watch.clone();
            thread::spawn(move || watch.screen_locked())
        };
        tick.join().unwrap();
        notified.join().unwrap();
        let events: Vec<_> = sent.try_iter().collect();
        assert_eq!(events.last(), Some(&Event::DisplayChanged(locked())));
    }

    #[test]
    fn a_sleep_is_sent_and_says_whether_the_loop_heard() {
        let (watch, _shown, sent) = watch();
        assert!(watch.sleeping());
        assert_eq!(sent.try_iter().collect::<Vec<_>>(), [Event::Sleeping]);
        drop(sent);
        assert!(!watch.sleeping());
    }
}
