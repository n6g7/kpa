use std::path::PathBuf;
use std::sync::Mutex;

use super::*;
use crate::config::DatabaseConfig;
use crate::display_session::channel;

/// Locked and out of front: the user left for another account's session.
fn left() -> DisplaySession {
    DisplaySession::new("1", true, false)
}

/// Only a locked session out of front is the user leaving it; any other
/// locked one is a screen lock; a session that isn't locked locks nothing.
#[test]
fn each_event_that_locks_has_its_cause() {
    for (event, cause) in [
        (Event::DisplayChanged(left()), Some(LockCause::UserSwitch)),
        (
            Event::DisplayChanged(DisplaySession::new("1", true, true)),
            Some(LockCause::ScreenLock),
        ),
        (Event::LockRequested, Some(LockCause::ScreenLock)),
        (Event::Sleeping, Some(LockCause::Sleep)),
        (Event::WatchLost, Some(LockCause::WatchLost)),
        (
            Event::DisplayChanged(DisplaySession::new("1", false, false)),
            None,
        ),
        (
            Event::DisplayChanged(DisplaySession::new("1", false, true)),
            None,
        ),
        (Event::DisplayChanged(DisplaySession::None), None),
        (Event::Resumed, None),
        (Event::Unlocked(true), None),
    ] {
        assert_eq!(lock_cause(&event), cause, "{event:?}");
    }
}

/// What each database was locked for, as the core says it with its lock held.
struct Causes(Mutex<Vec<(String, LockCause)>>);

impl Observer for Causes {
    fn during_lock(&self, db: &str, cause: LockCause) {
        self.0.lock().unwrap().push((db.to_string(), cause));
    }
}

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

/// Every database is locked for the cause of the event, and an event that
/// isn't a lock locks nothing, so that a user switch discards at once and a
/// plain screen lock doesn't.
#[test]
fn react_locks_every_database_for_the_cause_of_the_event() {
    for event in [
        Event::DisplayChanged(left()),
        Event::DisplayChanged(DisplaySession::new("1", true, true)),
        Event::LockRequested,
        Event::Sleeping,
        Event::WatchLost,
        Event::DisplayChanged(DisplaySession::new("1", false, false)),
        Event::Resumed,
    ] {
        let causes = Arc::new(Causes(Mutex::new(Vec::new())));
        let mut databases = Databases::new(
            vec![config("personal"), config("work")],
            Duration::from_secs(3600),
        );
        databases.observe(causes.clone());
        let (writer, _display) = channel();

        react(
            &databases,
            &writer,
            &crate::notify::Notifier::off(),
            event.clone(),
        );

        let expected: Vec<(String, LockCause)> = lock_cause(&event)
            .into_iter()
            .flat_map(|cause| [("personal".to_string(), cause), ("work".to_string(), cause)])
            .collect();
        assert_eq!(*causes.0.lock().unwrap(), expected, "{event:?}");
    }
}
