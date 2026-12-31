use std::time::Duration;

use super::*;
use crate::cancel::CancelSource;
use crate::password_cache::testing::{Fake, Touch};

fn password(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

/// A token that is never cancelled.
fn token() -> CancelToken {
    // A source that is dropped cancels its token, so it is leaked here.
    let source = Box::leak(Box::new(CancelSource::new()));
    source.token()
}

fn setup() -> (Fake, PasswordCache) {
    let fake = Fake::new();
    let cache = fake.password_cache(&[("personal", Duration::from_secs(3600))]);
    (fake, cache)
}

fn typed(text: &str) -> io::Result<PromptOutcome<Zeroizing<String>>> {
    Ok(PromptOutcome::Answer(password(text)))
}

/// One attempt of `run` for `personal`, against a database that accepts `opens`
/// only: what it answers, and what `finish` was given. `prompt` is what the
/// password prompt answers, or none if it is not to be asked.
fn attempt(
    cache: &PasswordCache,
    fingerprint: bool,
    prompt: Option<&str>,
    opens: &str,
) -> (Attempt<&'static str>, Vec<Option<String>>) {
    let mut seen = Vec::new();
    let answered = run(
        Target {
            cache,
            db: "personal",
            reason: "unlock",
            unlock_token: &token(),
            requester_left: None,
        },
        fingerprint,
        |_| match prompt {
            Some(text) => typed(text),
            None => panic!("the prompt was asked"),
        },
        |password| {
            seen.push(password.map(|p| p.to_string()));
            match password {
                Some(p) if p.as_str() == opens => Ok(()),
                _ => Err("wrong"),
            }
        },
        |failure| *failure == "wrong",
    );
    (answered, seen)
}

fn finished(answered: Attempt<&'static str>) -> Result<(), &'static str> {
    match answered {
        Attempt::Done(Unlock::Finished(result)) => result,
        other => panic!("not finished: {other:?}"),
    }
}

#[test]
fn a_fingerprint_is_offered_before_the_prompt_and_only_where_told() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());

    let (answered, seen) = attempt(&cache, true, None, "sealed");
    assert_eq!(finished(answered), Ok(()));
    assert_eq!(seen, [Some("sealed".to_string())]);

    let (answered, seen) = attempt(&cache, false, Some("typed"), "typed");
    assert_eq!(finished(answered), Ok(()));
    assert_eq!(seen, [Some("typed".to_string())]);
    assert_eq!(fake.reasons().len(), 1, "one sheet");
}

#[test]
fn an_empty_answer_is_no_password() {
    let (_fake, cache) = setup();

    let (answered, seen) = attempt(&cache, false, Some(""), "x");

    assert_eq!(finished(answered), Err("wrong"));
    assert_eq!(seen, [None]);
}

#[test]
fn a_typed_password_that_unlocked_is_remembered_and_a_recalled_one_is_not_again() {
    let (fake, cache) = setup();
    attempt(&cache, true, Some("typed"), "typed");
    assert_eq!(fake.sealed(), ["typed"]);

    attempt(&cache, true, None, "typed");

    assert_eq!(
        fake.sealed(),
        ["typed"],
        "nothing sealed by a recalled unlock"
    );
}

#[test]
fn a_rejected_recalled_password_is_forgotten_and_asks_again() {
    let (_fake, cache) = setup();
    cache.remember("personal", &password("old"), &token());

    let (answered, _) = attempt(&cache, true, None, "new");

    assert!(matches!(answered, Attempt::TypeAgain));
    assert_eq!(cache.expires_in("personal"), None);
}

#[test]
fn a_rejected_typed_password_remembers_nothing() {
    let (_fake, cache) = setup();

    let (answered, _) = attempt(&cache, true, Some("bad"), "new");

    assert_eq!(finished(answered), Err("wrong"));
    assert_eq!(cache.expires_in("personal"), None);
}

#[test]
fn a_prompt_that_declines_or_fails_ends_the_unlock_before_finish() {
    let (_fake, cache) = setup();
    let claim = token();
    let target = || Target {
        cache: &cache,
        db: "personal",
        reason: "unlock",
        unlock_token: &claim,
        requester_left: None,
    };

    let declined = run(
        target(),
        false,
        |_| Ok(PromptOutcome::Cancelled),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );
    assert!(matches!(
        declined,
        Attempt::Done(Unlock::Declined(Declined::Cancelled))
    ));

    let failed = run(
        target(),
        false,
        |_| Err(io::Error::other("no prompt")),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );
    assert!(matches!(failed, Attempt::Done(Unlock::PromptFailed(_))));
}

/// A sheet a lock ended is the unlock's end, as a prompt a lock ended is: the
/// password prompt is not asked after it.
#[test]
fn a_sheet_ended_from_outside_ends_the_unlock_without_the_prompt() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());
    fake.push(Touch::Ended);

    let (answered, seen) = attempt(&cache, true, None, "sealed");

    assert!(matches!(
        answered,
        Attempt::Done(Unlock::Declined(Declined::Interrupted))
    ));
    assert!(seen.is_empty(), "finish was not run");
}

/// A cancelled sheet falls to the password prompt of the same unlock.
#[test]
fn a_cancelled_sheet_falls_to_the_password_prompt() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());
    fake.push(Touch::Cancel);

    let (answered, seen) = attempt(&cache, true, Some("typed"), "typed");

    assert_eq!(finished(answered), Ok(()));
    assert_eq!(seen, [Some("typed".to_string())]);
}

/// A rejected recalled password costs the user one password prompt, in a
/// second attempt that offers no fingerprint.
#[test]
fn retrying_runs_a_second_attempt_with_the_password_alone_after_type_again() {
    let (_fake, cache) = setup();
    cache.remember("personal", &password("old"), &token());
    let mut fingerprints = Vec::new();

    let unlocked = retrying(|fingerprint| {
        fingerprints.push(fingerprint);
        run(
            Target {
                cache: &cache,
                db: "personal",
                reason: "unlock",
                unlock_token: &token(),
                requester_left: None,
            },
            fingerprint,
            |_| typed("new"),
            |password| match password {
                Some(p) if p.as_str() == "new" => Ok(()),
                _ => Err("wrong"),
            },
            |failure| *failure == "wrong",
        )
    });

    assert!(matches!(unlocked, Unlock::Finished(Ok(()))));
    assert_eq!(fingerprints, [true, false]);
}

#[test]
fn retrying_stops_after_one_attempt_that_is_done() {
    let mut attempts = 0;

    let unlocked: Unlock<&str> = retrying(|_| {
        attempts += 1;
        Attempt::failed("busy")
    });

    assert!(matches!(unlocked, Unlock::Finished(Err("busy"))));
    assert_eq!(attempts, 1);
}

/// A requester that has left ends the sheet, which takes no typing, before it
/// is shown, and no password prompt follows it.
#[test]
fn a_requester_that_has_left_ends_the_sheet_and_no_prompt_follows() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());
    let requester = CancelSource::new();
    let left = requester.token();
    drop(requester);

    let answered = run(
        Target {
            cache: &cache,
            db: "personal",
            reason: "unlock",
            unlock_token: &token(),
            requester_left: Some(&left),
        },
        true,
        |_| panic!("the prompt was asked"),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );

    assert!(matches!(
        answered,
        Attempt::Done(Unlock::Declined(Declined::Interrupted))
    ));
    assert!(fake.reasons().is_empty(), "the sheet was not shown");
}

/// The password prompt is given the requester's departure for the time before
/// it is shown, and not for the time it is up; the lock of the unlock is both.
#[test]
fn the_requester_ends_the_prompt_only_before_it_is_up() {
    let (_fake, cache) = setup();
    let lock = CancelSource::new();
    let requester = CancelSource::new();
    let lock_token = lock.token();
    let left = requester.token();

    let answered = run(
        Target {
            cache: &cache,
            db: "personal",
            reason: "unlock",
            unlock_token: &lock_token,
            requester_left: Some(&left),
        },
        false,
        |ends| {
            drop(requester);
            assert!(
                ends.sheet().is_cancelled(),
                "a requester ends it while queued"
            );
            assert!(!ends.lock().is_cancelled(), "and not once it is up");
            typed("typed")
        },
        |password| match password {
            Some(p) if p.as_str() == "typed" => Ok(()),
            _ => Err("wrong"),
        },
        |_| false,
    );

    assert_eq!(finished(answered), Ok(()));
    drop(lock);
}
