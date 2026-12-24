//! `unlock` with a fingerprint: what is offered, and what happens to the
//! sealed password around an unlock and a lock.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use super::proto::{LockRequest, UnlockError, UnlockRequest};
use super::testing::{Fixture, desktop, fixture_with_quick, outside};
use crate::authn::Requester;
use crate::cancel::CancelSource;
use crate::databases::BeginError;
use crate::password_cache::State;
use crate::password_cache::testing::{Fake, Touch};
use crate::prompt::testing::{pty, read_until};
use crate::prompt::{PromptOn, PromptOutcome, Step, Terminal};

const REASON: &str = "unlock \"personal\"";

/// `personal`, a real database that `hunter2` opens, whose fingerprint
/// unlock has a TTL of an hour.
fn fixture() -> (Fixture, Fake) {
    let fake = Fake::new();
    let fx = fixture_with_quick(
        "[[database]]\nname = \"personal\"\npath = \"personal.kdbx\"\n",
        fake.password_cache(&[("personal", Duration::from_secs(3600))]),
    );
    fx.databases.write_for_test("personal", vec![]);
    (fx, fake)
}

fn typed() -> Step<Zeroizing<String>> {
    Step::new(PromptOutcome::Answer(Zeroizing::new("hunter2".to_string())))
}

fn unlock(fx: &Fixture, requester: &Requester) -> Result<String, UnlockError> {
    fx.api.unlock(
        &UnlockRequest {
            db: "personal".to_string(),
        },
        requester,
    )
}

fn personal() -> Result<String, UnlockError> {
    Ok("personal".to_string())
}

/// A database unlocked with the password, then locked as a screen lock does,
/// which leaves the sealed password.
fn unlocked_once_and_locked(fx: &Fixture) {
    fx.prompts.push(typed());
    assert_eq!(unlock(fx, &desktop()), personal());
    fx.databases.lock_all();
}

/// Nothing is sealed at a start: the first unlock of a database asks the
/// password, whatever its TTL, and what the password opened is sealed.
#[test]
fn the_first_unlock_of_a_process_asks_the_password() {
    let (fx, fake) = fixture();
    assert_eq!(fx.password_cache.state("personal"), State::Off);
    fx.prompts.push(typed());

    assert_eq!(unlock(&fx, &desktop()), personal());

    assert_eq!(fx.prompts.shown(), ["Unlock personal"]);
    assert!(fake.reasons().is_empty(), "no fingerprint was asked for");
    assert_eq!(fake.sealed(), ["hunter2"]);
}

#[test]
fn a_later_unlock_is_answered_with_a_fingerprint_and_no_password_prompt() {
    let (fx, fake) = fixture();
    unlocked_once_and_locked(&fx);

    assert_eq!(unlock(&fx, &desktop()), personal());

    assert_eq!(fx.prompts.shown().len(), 1, "no second password prompt");
    assert_eq!(fake.reasons(), [REASON]);
    assert!(
        !matches!(
            fx.databases.begin_unlock("personal"),
            Err(BeginError::InProgress)
        ),
        "the claim was given back"
    );
}

#[test]
fn a_cancelled_sheet_falls_to_the_password_prompt_and_the_next_unlock_waits_out_a_cooldown() {
    let (fx, fake) = fixture();
    unlocked_once_and_locked(&fx);
    fake.push(Touch::Cancel);
    fx.prompts.push(Step::new(PromptOutcome::Cancelled));
    fx.prompts.push(typed());

    assert_eq!(
        unlock(&fx, &desktop()),
        Err(UnlockError::PromptCancelled {
            db: "personal".to_string()
        })
    );
    assert_eq!(unlock(&fx, &desktop()), personal());

    assert_eq!(fx.prompts.shown().len(), 3, "the password both times");
    assert_eq!(fake.reasons().len(), 1, "one sheet");
}

/// A recalled password the database rejects is discarded, and the same
/// request asks for the password.
#[test]
fn a_recalled_password_the_database_rejects_is_discarded_and_the_prompt_asks() {
    let (fx, fake) = fixture();
    let source = CancelSource::new();
    fx.password_cache.remember(
        "personal",
        &Zeroizing::new("an old password".to_string()),
        &source.token(),
    );
    fx.prompts.push(typed());

    assert_eq!(unlock(&fx, &desktop()), personal());

    assert_eq!(fake.reasons(), [REASON]);
    assert_eq!(fx.prompts.shown(), ["Unlock personal"]);
    assert_eq!(fake.sealed(), ["an old password", "hunter2"]);
}

#[test]
fn a_request_outside_the_desktop_is_never_offered_a_fingerprint() {
    let (fx, fake) = fixture();
    unlocked_once_and_locked(&fx);

    assert_eq!(unlock(&fx, &outside()), Err(UnlockError::NoPrompt));

    assert!(fake.reasons().is_empty(), "a sheet was shown");
}

#[test]
fn a_request_preferring_the_terminal_is_never_offered_a_fingerprint() {
    let (fx, fake) = fixture();
    unlocked_once_and_locked(&fx);
    let (mut master, slave) = pty();
    let (_client, connection) = UnixStream::pair().expect("connection");
    let on_terminal = Requester {
        terminal: Some(Terminal::new(slave, &connection).expect("a terminal")),
        preferred: Some(PromptOn::Terminal),
        ..desktop()
    };

    let unlocked = std::thread::scope(|scope| {
        let unlocking = scope.spawn(|| unlock(&fx, &on_terminal));
        read_until(&mut master, "Unlock personal: ");
        master.write_all(b"hunter2\n").expect("type");
        unlocking.join().expect("unlock thread")
    });

    assert_eq!(unlocked, personal());
    assert!(fake.reasons().is_empty(), "a sheet was shown");
}

#[test]
fn a_lock_while_the_sheet_is_up_beats_the_unlock() {
    let (fx, fake) = fixture();
    unlocked_once_and_locked(&fx);
    let locker = Arc::clone(&fx.databases);
    fake.while_up(move || locker.lock_all());

    assert_eq!(
        unlock(&fx, &desktop()),
        Err(UnlockError::LockedDuringUnlock {
            db: "personal".to_string()
        })
    );

    assert!(!fx.databases.any_unlocked());
}

#[test]
fn an_explicit_lock_discards_the_sealed_password_and_status_shows_it() {
    let (fx, _fake) = fixture();
    unlocked_once_and_locked(&fx);
    let shown = |fx: &Fixture| fx.api.status()[0].quick_unlock;

    assert!(shown(&fx).is_some_and(|quick| quick.expires_in > 3500));

    fx.api
        .lock(&LockRequest {
            db: Some("personal".to_string()),
        })
        .expect("locks");

    assert_eq!(shown(&fx), None);
    fx.prompts.push(typed());
    assert_eq!(unlock(&fx, &desktop()), personal());
    assert_eq!(fx.prompts.shown().len(), 2, "the password again");
}

#[test]
fn locking_every_database_discards_them_all() {
    let (fx, _fake) = fixture();
    unlocked_once_and_locked(&fx);

    fx.api.lock(&LockRequest { db: None }).expect("locks");

    assert_eq!(fx.password_cache.state("personal"), State::Off);
}
