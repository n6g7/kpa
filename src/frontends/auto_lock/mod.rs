//! The front end that locks without a request: when the screen locks, the
//! machine suspends, the watch on the display session is lost, or a
//! database sits idle (`docs/design.md` § Locking).
//!
//! This file is OS-neutral and names no D-Bus type. The OS's own side
//! ([`logind`] on Linux) watches the OS and sends what it sees as
//! [`Event`]s; [`SleepHold`] sends the other one,
//! whether anything is unlocked; and [`AutoLock`], the one reader of that
//! channel, says what each event means for the databases and whether the
//! sleep inhibitor is held.
//!
//! The display session is this front end's to write ([`DisplayWriter`]) and
//! everyone else's to read ([`DisplayHandle`](crate::display_session::DisplayHandle)).
//! A locked display session is written before anything is locked, so no
//! observer or later reader sees a lock without it.

#[cfg(target_os = "linux")]
pub mod logind;
#[cfg(target_os = "macos")]
mod macos;

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(target_os = "linux")]
use self::logind as os;
#[cfg(target_os = "macos")]
use self::macos as os;
pub use self::os::Source;
#[cfg(target_os = "macos")]
pub use self::os::{display_session_now, has_graphic_access};
use crate::cancel::CancelToken;
use crate::clock::Moment;
use crate::databases::{Databases, Observer};
use crate::display_session::{DisplaySession, DisplayWriter};
use crate::lock_cause::LockCause;
use crate::log;
use crate::notify::Notifier;

/// What `auto_lock` reacts to, on one channel with one reader. The OS side
/// sends all but [`Event::Unlocked`], which [`SleepHold`] sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The display session is new, or its locked or active state changed.
    /// Read on subscribing, whenever the display session changes, and on
    /// each change of its locked state or whether it is in front.
    DisplayChanged(DisplaySession),
    /// The display session's lock request. A locker that only sends this
    /// never reports the unlock (ASM-7), so it doesn't change the display
    /// session's state.
    LockRequested,
    /// The machine is about to suspend.
    Sleeping,
    /// The machine has resumed.
    Resumed,
    /// A subscription that had been working has dropped: the display
    /// session's state is unknown until it is back.
    WatchLost,
    /// Whether anything is unlocked now.
    Unlocked(bool),
}

/// Returns the observer that reports what is unlocked, to register after the
/// observers that hold secrets, and the loop that reacts to everything. The
/// loop tells `notifier` the user may be away each time it locks every
/// database, and tells it when a screen that was locked unlocks. It watches
/// nothing of the OS until `AutoLock::watching` (the OS file's) says where;
/// the idle timer runs without it.
pub fn start(display: DisplayWriter, notifier: Arc<Notifier>) -> (SleepHold, AutoLock) {
    let (events, incoming) = mpsc::channel();
    (
        SleepHold {
            events: events.clone(),
            order: Mutex::new(()),
        },
        AutoLock {
            incoming,
            events,
            display,
            hold: None,
            sleep: SleepState::default(),
            notifier,
        },
    )
}

/// What the OS side is told once an event has been reacted to, so that it
/// settles the machine's sleep after everything is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfterEvent {
    /// Whether the delay of a sleep is to be held now: exactly while
    /// something is unlocked, and never while the machine sleeps.
    pub hold_sleep: bool,
    /// Whether the event was the machine about to sleep, which has now
    /// locked everything: the OS may let it sleep.
    pub was_sleep: bool,
}

/// The loop that reacts to the events: the one reader of the channel.
pub struct AutoLock {
    incoming: Receiver<Event>,
    /// For the OS side that `AutoLock::watching` starts; dropped when the loop
    /// runs, so that the loop ends once every sender is gone.
    events: Sender<Event>,
    display: DisplayWriter,
    /// Told after each event ([`AfterEvent`]), where there is an OS side to
    /// hold the delay of a sleep and to let one go ahead.
    hold: Option<Box<dyn Fn(AfterEvent) + Send>>,
    sleep: SleepState,
    /// Told that the user may be away wherever the loop locks every database,
    /// and that they are back when a locked screen unlocks.
    notifier: Arc<Notifier>,
}

impl AutoLock {
    /// Spawns the idle tick, then blocks reacting to events for as long as
    /// the watcher lives. Each event is reacted to first and the inhibitor
    /// decided second, so a suspend's release comes after everything is
    /// locked.
    pub fn run(mut self, databases: Arc<Databases>, idle_timeout: Duration) {
        drop(self.events);
        let ticking = databases.clone();
        thread::spawn(move || watch_idle(&ticking, idle_timeout));
        for event in self.incoming {
            let held = self.sleep.hold_after(&event);
            let was_sleep = event == Event::Sleeping;
            react(&databases, &self.display, &self.notifier, event);
            if let Some(hold) = &self.hold {
                hold(AfterEvent {
                    hold_sleep: held,
                    was_sleep,
                });
            }
        }
    }
}

/// What the inhibitor decision knows.
#[derive(Debug, Default)]
pub struct SleepState {
    /// The last [`Event::Unlocked`].
    unlocked: bool,
    /// Between [`Event::Sleeping`] and [`Event::Resumed`], or until the
    /// watch is lost: the [`Event::Resumed`] of a suspend that began before
    /// the loss is never seen, and the next [`Event::Sleeping`] sets this
    /// again.
    sleeping: bool,
}

impl SleepState {
    /// Takes `event` in and says whether the inhibitor is held now: exactly
    /// while something is unlocked, and never while the machine sleeps.
    /// Pure.
    pub fn hold_after(&mut self, event: &Event) -> bool {
        match event {
            Event::Unlocked(unlocked) => self.unlocked = *unlocked,
            Event::Sleeping => self.sleeping = true,
            Event::Resumed | Event::WatchLost => self.sleeping = false,
            Event::DisplayChanged(_) | Event::LockRequested => {}
        }
        self.unlocked && !self.sleeping
    }
}

/// Tells the loop whether anything is unlocked after every change, in the
/// order the changes happened.
pub struct SleepHold {
    events: Sender<Event>,
    /// Held while reading `any_unlocked` and sending it, so the loop hears
    /// the states in the order they were read whichever threads changed
    /// them.
    order: Mutex<()>,
}

impl SleepHold {
    fn sync(&self, databases: &Databases) {
        let _turn = self.order.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.events.send(Event::Unlocked(databases.any_unlocked()));
    }
}

impl Observer for SleepHold {
    fn unlocked(&self, databases: &Databases, _db: &str, _unlock: &CancelToken) {
        self.sync(databases);
    }

    fn locked(&self, databases: &Databases, _db: &str, _unlock: &CancelToken) {
        self.sync(databases);
    }
}

/// Why `event` locks everything, if it does: a locked display session that
/// is no longer in front is the user leaving it for another account's (on a
/// Mac, a switch of user; on Linux, a locked session on another VT), any other
/// locked one is a screen lock. Pure.
fn lock_cause(event: &Event) -> Option<LockCause> {
    match event {
        Event::DisplayChanged(DisplaySession::Locked { active: false, .. }) => {
            Some(LockCause::UserSwitch)
        }
        Event::DisplayChanged(DisplaySession::Locked { .. }) | Event::LockRequested => {
            Some(LockCause::ScreenLock)
        }
        Event::Sleeping => Some(LockCause::Sleep),
        Event::WatchLost => Some(LockCause::WatchLost),
        Event::DisplayChanged(DisplaySession::None | DisplaySession::Unlocked { .. })
        | Event::Resumed
        | Event::Unlocked(_) => None,
    }
}

/// Whether the display session going from `before` to `after` shows the user
/// back at the screen: a locked screen that is now unlocked and in front. A
/// session that is unlocked when the watch (re)starts, or that comes back
/// from a lost watch, shows nothing: the user may be away, and a locker that
/// never marks the session would look the same. Pure.
fn shows_user_back(before: &DisplaySession, after: &DisplaySession) -> bool {
    before.is_locked() && matches!(after, DisplaySession::Unlocked { active: true, .. })
}

/// What one trigger means. A locked display session is written before
/// anything is locked; a lock request alone doesn't mark it; a lost watch
/// forgets it, since its state is unknown until the watch is back. Every lock
/// is for the cause [`lock_cause`] gives, so that a user switch discards a
/// quick unlock's password at once, as a screen lock doesn't. What `notifier`
/// shows is decided from the same events: whatever locks, the user may be
/// away, and a screen that unlocks after being locked shows them back.
fn react(databases: &Databases, display: &DisplayWriter, notifier: &Notifier, event: Event) {
    match &event {
        Event::DisplayChanged(session) => {
            let before = display.replace(session.clone());
            if shows_user_back(&before, session) {
                notifier.user_back();
            }
        }
        Event::WatchLost => display.set(DisplaySession::None),
        Event::LockRequested | Event::Sleeping | Event::Resumed | Event::Unlocked(_) => {}
    }
    let Some(cause) = lock_cause(&event) else {
        return;
    };
    lock_everything(databases, notifier, cause);
    match cause {
        LockCause::ScreenLock => log::info(format_args!("locked all databases (screen lock)")),
        LockCause::UserSwitch => log::info(format_args!("locked all databases (user switch)")),
        LockCause::Sleep => log::info(format_args!("locked all databases (suspending)")),
        LockCause::WatchLost => log::warn(format_args!(
            "locked all databases (logind subscription lost)"
        )),
        LockCause::UserRequest | LockCause::Idle | LockCause::FileChanged => {}
    }
}

/// Locks every database, and has the notifier treat the user as away: it
/// stops showing details and takes down what kpa has notified. A lock of the
/// screen, a lock logind is only asked for, a suspend, a user switch and a
/// lost watch all end here, so none leaves a notification, or lets a later
/// one show a detail, on a screen nobody may read. The notifier hears of it
/// before the databases lock, so a use that holds one up posts no detail.
fn lock_everything(databases: &Databases, notifier: &Notifier, cause: LockCause) {
    notifier.user_away();
    databases.lock_all(cause);
    // An answer that was already on its way when the first call came is
    // refused now that the unlocks are cancelled, or overwritten here.
    notifier.user_away();
}

/// Checks the idle timer on a fixed tick for as long as the daemon runs.
/// The tick is a tenth of `idle_timeout`, clamped to between 10 ms and 1 s.
fn watch_idle(databases: &Databases, idle_timeout: Duration) {
    let tick = (idle_timeout / 10).clamp(Duration::from_millis(10), Duration::from_secs(1));
    loop {
        thread::sleep(tick);
        databases.expire_idle(Moment::now());
    }
}

#[cfg(test)]
mod lock_cause_tests;
#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use super::*;
    use crate::config::DatabaseConfig;
    use crate::display_session::{DisplayHandle, channel};

    const HOUR: Duration = Duration::from_secs(3600);

    fn config(name: &str) -> DatabaseConfig {
        DatabaseConfig {
            name: name.to_string(),
            path: PathBuf::new(),
            keyfile: None,
            serve_ssh_keys: false,
            serve_passkeys: false,
            autofill_passkeys: false,
            quick_unlock_ttl: None,
            serve_logins: true,
            ssh_keys: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    fn databases(idle_timeout: Duration) -> Databases {
        Databases::for_test(vec![config("personal"), config("work")], idle_timeout)
    }

    /// Both databases unlocked.
    fn unlocked(databases: &Databases) {
        databases.install_for_test("personal", Vec::new());
        databases.install_for_test("work", Vec::new());
        assert!(databases.any_unlocked());
    }

    fn session(locked: bool) -> DisplaySession {
        let id = "31".into();
        if locked {
            DisplaySession::Locked { id, active: true }
        } else {
            DisplaySession::Unlocked { id, active: true }
        }
    }

    fn reacting(event: Event) -> (Databases, DisplayHandle) {
        let databases = databases(HOUR);
        unlocked(&databases);
        let (writer, display) = channel();
        react(&databases, &writer, &Notifier::off(), event);
        (databases, display)
    }

    /// Wherever the loop locks everything, what kpa notified is taken down
    /// with it, and a screen that unlocks leaves it alone.
    #[test]
    fn every_lock_of_everything_takes_down_what_was_notified() {
        use crate::notify::{Approval, Kind, Notice, Recorder, Settings};
        for (event, withdrawn) in [
            (Event::LockRequested, true),
            (Event::DisplayChanged(session(true)), true),
            (Event::Sleeping, true),
            (Event::WatchLost, true),
            (Event::DisplayChanged(session(false)), false),
            (Event::Resumed, false),
        ] {
            let databases = databases(HOUR);
            let (writer, display) = channel();
            let (recorder, shown) = Recorder::new();
            let notifier = Notifier::new(Settings::default(), Box::new(recorder), display);
            notifier.notice(Notice {
                kind: Kind::Copy,
                headline: "kpa: secret copied".to_string(),
                detail: String::new(),
                approval: Approval::NotAsked,
            });
            notifier.settle();

            react(&databases, &writer, &notifier, event.clone());
            notifier.settle();

            assert_eq!(shown.lock().unwrap()[0].withdrawn, withdrawn, "{event:?}");
        }
    }

    /// A notifier whose post waits at a latch, a display session `display`
    /// says is unlocked, and what it showed.
    fn held_notifier() -> (
        Notifier,
        crate::notify::ShownHandle,
        crate::notify::Latch,
        DisplayWriter,
    ) {
        use crate::notify::{Latch, Recorder, Settings};
        let (writer, display) = channel();
        writer.set(session(false));
        let latch = Latch::default();
        let (recorder, shown) = Recorder::new();
        let notifier = Notifier::new(
            Settings::default(),
            Box::new(recorder.held(&latch)),
            display,
        );
        (notifier, shown, latch, writer)
    }

    fn secret_copied() -> crate::notify::Notice {
        use crate::notify::{Approval, Kind, Notice};
        Notice {
            kind: Kind::Copy,
            headline: "kpa: secret copied".to_string(),
            detail: "password of \"Bank\"".to_string(),
            approval: Approval::NotAsked,
        }
    }

    fn details(shown: &crate::notify::ShownHandle) -> Vec<String> {
        shown
            .lock()
            .unwrap()
            .iter()
            .map(|one| one.detail.clone())
            .collect()
    }

    /// Whatever makes kpa lock because the user may be away leaves a post
    /// that is waiting on the server with no detail, whether or not the
    /// display session is marked locked, and takes it down once posted.
    #[test]
    fn every_lock_of_everything_leaves_a_waiting_post_with_no_detail() {
        for event in [
            Event::LockRequested,
            Event::Sleeping,
            Event::WatchLost,
            Event::DisplayChanged(session(true)),
            Event::DisplayChanged(DisplaySession::new("31", true, false)),
        ] {
            let databases = databases(HOUR);
            let (notifier, shown, latch, writer) = held_notifier();
            notifier.notice(secret_copied());
            latch.until_a_post_waits();
            react(&databases, &writer, &notifier, event.clone());
            latch.open();
            notifier.settle();
            assert_eq!(details(&shown), [""], "{event:?}");
            assert!(shown.lock().unwrap()[0].withdrawn, "{event:?}");
        }
    }

    /// What is used behind a lock that logind was only asked for, or a
    /// suspend, shows no detail, though the display session says unlocked;
    /// and what brings the details back is a locked screen that unlocks, and
    /// nothing else of what `auto_lock` hears.
    #[test]
    fn details_return_when_a_locked_screen_unlocks_and_not_for_the_other_events() {
        for away in [Event::LockRequested, Event::Sleeping, Event::WatchLost] {
            let databases = databases(HOUR);
            let (notifier, shown, latch, writer) = held_notifier();
            latch.open();
            react(&databases, &writer, &notifier, away.clone());
            let use_it = |event: Option<Event>| {
                if let Some(event) = event {
                    react(&databases, &writer, &notifier, event);
                }
                notifier.notice(secret_copied());
                notifier.settle();
            };
            // The session is unmarked (or unknown after a lost watch), so the
            // events that follow say nothing of the user.
            use_it(None);
            use_it(Some(Event::Resumed));
            use_it(Some(Event::DisplayChanged(session(false))));
            use_it(Some(Event::Unlocked(true)));
            assert_eq!(details(&shown), ["", "", "", ""], "{away:?}");
            // The screen is marked locked, then unlocked: the user is back.
            use_it(Some(Event::DisplayChanged(session(true))));
            use_it(Some(Event::DisplayChanged(session(false))));
            assert_eq!(
                details(&shown)[4..],
                ["", "password of \"Bank\""],
                "{away:?}"
            );
        }
    }

    /// The details a notifier shows after `events` were reacted to, each
    /// followed by a use.
    fn details_after(events: &[Event]) -> Vec<String> {
        let databases = databases(HOUR);
        let (notifier, shown, latch, writer) = held_notifier();
        latch.open();
        for event in events {
            react(&databases, &writer, &notifier, event.clone());
            notifier.notice(secret_copied());
            notifier.settle();
        }
        details(&shown)
    }

    /// A Mac that sleeps and wakes with its screen never locking: nothing
    /// shows the user back, and the details stay off.
    #[test]
    fn a_sleep_and_wake_that_locks_nothing_leaves_the_details_off() {
        let seen = details_after(&[
            Event::Sleeping,
            Event::Resumed,
            Event::DisplayChanged(session(false)),
        ]);
        assert_eq!(seen, ["", "", ""]);
    }

    /// Sleep, then the lock notification, then the unlock: back.
    #[test]
    fn a_sleep_then_a_lock_then_an_unlock_brings_the_details_back() {
        let seen = details_after(&[
            Event::Sleeping,
            Event::DisplayChanged(session(true)),
            Event::Resumed,
            Event::DisplayChanged(session(false)),
        ]);
        assert_eq!(seen, ["", "", "", "password of \"Bank\""]);
    }

    /// The lock seen only after the wake: still back once it unlocks.
    #[test]
    fn a_lock_seen_only_after_the_wake_brings_the_details_back_when_it_unlocks() {
        let seen = details_after(&[
            Event::Sleeping,
            Event::Resumed,
            Event::DisplayChanged(session(true)),
            Event::DisplayChanged(session(false)),
        ]);
        assert_eq!(seen, ["", "", "", "password of \"Bank\""]);
    }

    #[test]
    fn only_a_locked_screen_that_unlocks_in_front_shows_the_user_back() {
        let inactive = DisplaySession::new("31", false, false);
        for (before, after, back) in [
            (session(true), session(false), true),
            (DisplaySession::new("31", true, false), session(false), true),
            (session(true), inactive.clone(), false),
            (session(false), session(false), false),
            (DisplaySession::None, session(false), false),
            (session(true), session(true), false),
            (session(false), session(true), false),
            (session(true), DisplaySession::None, false),
        ] {
            assert_eq!(
                shows_user_back(&before, &after),
                back,
                "{before:?} {after:?}"
            );
        }
    }

    #[test]
    fn a_lock_request_a_locked_screen_a_suspend_and_a_lost_watch_each_lock_everything() {
        for event in [
            Event::LockRequested,
            Event::DisplayChanged(session(true)),
            Event::Sleeping,
            Event::WatchLost,
        ] {
            let (databases, _) = reacting(event.clone());
            assert!(!databases.any_unlocked(), "{event:?} should lock");
        }
    }

    #[test]
    fn a_display_session_that_is_not_locked_is_recorded_and_locks_nothing() {
        let (databases, display) = reacting(Event::DisplayChanged(session(false)));
        assert!(databases.any_unlocked());
        assert_eq!(display.get(), session(false));
    }

    #[test]
    fn a_lock_request_does_not_mark_the_display_session() {
        let databases = databases(HOUR);
        unlocked(&databases);
        let (writer, display) = channel();
        writer.set(session(false));
        react(&databases, &writer, &Notifier::off(), Event::LockRequested);
        assert_eq!(display.get(), session(false));
    }

    #[test]
    fn a_lost_watch_forgets_the_display_session() {
        let databases = databases(HOUR);
        let (writer, display) = channel();
        writer.set(session(false));
        react(&databases, &writer, &Notifier::off(), Event::WatchLost);
        assert_eq!(display.get(), DisplaySession::None);
    }

    /// Records what the display session was when each database was locked.
    struct SeesDisplay {
        display: DisplayHandle,
        seen: Mutex<Vec<DisplaySession>>,
    }

    impl Observer for SeesDisplay {
        fn locked(&self, _: &Databases, _: &str, _: &CancelToken) {
            self.seen.lock().unwrap().push(self.display.get());
        }
    }

    #[test]
    fn a_locked_display_session_is_marked_before_anything_is_locked() {
        let (writer, display) = channel();
        let seen = Arc::new(SeesDisplay {
            display,
            seen: Mutex::new(Vec::new()),
        });
        let mut databases = databases(HOUR);
        databases.observe(seen.clone());
        unlocked(&databases);
        react(
            &databases,
            &writer,
            &Notifier::off(),
            Event::DisplayChanged(session(true)),
        );
        assert_eq!(*seen.seen.lock().unwrap(), [session(true), session(true)]);
    }

    #[test]
    fn the_idle_tick_locks_what_is_idle() {
        let databases = Arc::new(databases(Duration::from_millis(50)));
        unlocked(&databases);
        let ticking = databases.clone();
        thread::spawn(move || watch_idle(&ticking, Duration::from_millis(50)));
        let deadline = Instant::now() + Duration::from_secs(10);
        while databases.any_unlocked() {
            assert!(Instant::now() < deadline, "the idle tick never locked");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// A database with a sleep hold registered, and what the hold tells the
    /// inhibitor.
    fn held() -> (Databases, Receiver<Event>) {
        let (events, told) = std::sync::mpsc::channel();
        let mut databases = databases(HOUR);
        databases.observe(Arc::new(SleepHold {
            events,
            order: Mutex::new(()),
        }));
        (databases, told)
    }

    /// The answers to "is anything unlocked" the inhibitor has been sent
    /// since the last call, in order.
    fn answers(told: &Receiver<Event>) -> Vec<bool> {
        told.try_iter()
            .map(|signal| match signal {
                Event::Unlocked(unlocked) => unlocked,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[test]
    fn the_inhibitor_hears_every_change_to_something_is_unlocked_in_order() {
        let (databases, told) = held();
        databases.install_for_test("personal", Vec::new());
        databases.install_for_test("work", Vec::new());
        databases.lock("personal", LockCause::UserRequest).unwrap();
        databases.lock("work", LockCause::UserRequest).unwrap();
        assert_eq!(answers(&told), [true, true, true, false]);
    }

    /// What `hold_after` says after each event, from a fresh state.
    fn holds(events: &[Event]) -> Vec<bool> {
        let mut sleep = SleepState::default();
        events.iter().map(|event| sleep.hold_after(event)).collect()
    }

    #[test]
    fn the_inhibitor_is_held_exactly_while_something_is_unlocked() {
        use Event::Unlocked;
        assert_eq!(
            holds(&[Unlocked(true), Unlocked(true), Unlocked(false)]),
            [true, true, false]
        );
    }

    #[test]
    fn nothing_is_held_while_the_machine_sleeps() {
        use Event::*;
        assert_eq!(
            holds(&[Unlocked(true), Sleeping, Unlocked(true), Unlocked(false)]),
            [true, false, false, false]
        );
    }

    #[test]
    fn a_suspend_releases_the_inhibitor_on_its_own_event() {
        use Event::*;
        // The loop reacts to `Sleeping` (locking everything) before it acts
        // on this answer, so the release comes after the lock.
        assert_eq!(holds(&[Unlocked(true), Sleeping]), [true, false]);
    }

    #[test]
    fn resuming_holds_again_only_if_something_is_unlocked() {
        use Event::*;
        assert_eq!(
            holds(&[Unlocked(true), Sleeping, Resumed]),
            [true, false, true]
        );
        assert_eq!(
            holds(&[Unlocked(true), Sleeping, Unlocked(false), Resumed]),
            [true, false, false, false]
        );
        assert_eq!(
            holds(&[Sleeping, Unlocked(true), Resumed]),
            [false, false, true]
        );
    }

    #[test]
    fn other_events_leave_the_decision_as_it_was() {
        use Event::*;
        assert_eq!(
            holds(&[Unlocked(true), LockRequested, DisplayChanged(session(true))]),
            [true; 3]
        );
    }

    /// A watch lost during a suspend never sees the resume. Whatever is
    /// unlocked afterwards is held again, or logind would not wait for kpa
    /// at the next suspend.
    #[test]
    fn a_lost_watch_ends_a_suspend_whose_resume_it_missed() {
        use Event::*;
        assert_eq!(
            holds(&[Unlocked(true), Sleeping, WatchLost, Unlocked(true)]),
            [true, false, true, true]
        );
        assert_eq!(
            holds(&[Unlocked(true), Sleeping, WatchLost, Unlocked(false)]),
            [true, false, true, false]
        );
    }

    #[test]
    fn on_suspend_the_inhibitor_is_released_only_after_everything_is_locked() {
        let (databases, told) = held();
        unlocked(&databases);
        let (writer, _) = channel();
        assert_eq!(answers(&told), [true, true]);
        react(&databases, &writer, &Notifier::off(), Event::Sleeping);
        assert!(!databases.any_unlocked());
        // Nothing released it while something was still unlocked: every
        // answer it got after the lock says nothing is unlocked.
        let after = answers(&told);
        assert!(!after.is_empty() && after.iter().all(|held| !held));
    }

    #[test]
    fn concurrent_changes_leave_the_inhibitor_with_the_last_state() {
        let (databases, told) = held();
        let databases = Arc::new(databases);
        let threads: Vec<_> = ["personal", "work"]
            .into_iter()
            .map(|name| {
                let databases = databases.clone();
                thread::spawn(move || {
                    for _ in 0..50 {
                        databases.install_for_test(name, Vec::new());
                        databases.lock(name, LockCause::UserRequest).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(
            answers(&told).last().copied(),
            Some(databases.any_unlocked())
        );
    }
}
