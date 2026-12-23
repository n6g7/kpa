use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::config::DatabaseConfig;
use crate::display_session::channel;

fn left() -> DisplaySession {
    DisplaySession::new("1", true, false)
}

/// Only a session that is locked and out of front is one the user left: not
/// a screen lock, a suspend or a session that is in front.
#[test]
fn leaving_the_session_is_a_locked_session_out_of_front() {
    assert!(session_left(&Event::DisplayChanged(left())));
    for not_left in [
        Event::DisplayChanged(DisplaySession::new("1", true, true)),
        Event::DisplayChanged(DisplaySession::new("1", false, false)),
        Event::DisplayChanged(DisplaySession::None),
        Event::LockRequested,
        Event::Sleeping,
        Event::WatchLost,
    ] {
        assert!(!session_left(&not_left), "{not_left:?}");
    }
}

/// The hook runs after everything is locked, once for each time the session
/// is left, and for no other event.
#[test]
fn the_hook_runs_when_the_session_is_left_and_not_otherwise() {
    let (writer, _display) = channel();
    let (hold, auto) = start(writer);
    let events = auto.events.clone();
    let databases = Arc::new(Databases::new(
        vec![DatabaseConfig {
            name: "personal".to_string(),
            path: PathBuf::new(),
            keyfile: None,
            serve_ssh_keys: false,
            serve_passkeys: false,
            autofill_passkeys: false,
            quick_unlock_ttl: None,
            serve_logins: true,
            ssh_keys: Vec::new(),
            passkeys: Vec::new(),
        }],
        Duration::from_secs(3600),
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let auto = auto.on_session_left(move || {
        seen.fetch_add(1, Ordering::SeqCst);
    });
    for event in [
        Event::Sleeping,
        Event::DisplayChanged(DisplaySession::new("1", true, true)),
        Event::DisplayChanged(left()),
        Event::LockRequested,
        Event::DisplayChanged(left()),
    ] {
        events.send(event).expect("the loop is there");
    }
    drop(events);
    drop(hold);

    auto.run(databases, Duration::from_secs(3600));

    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
