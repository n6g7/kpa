use std::time::Duration;

use super::*;
use crate::cancel::CancelSource;
use crate::password_cache::State;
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

/// What `run` hands `finish` and what it answers, for a vault that accepts
/// `opens` only. `prompt` is what the password prompt answers: none, if it is
/// not to be asked.
fn unlock(
    cache: &PasswordCache,
    offer: bool,
    prompt: Option<&str>,
    opens: &str,
) -> (Unlock<&'static str>, Vec<Option<String>>) {
    let mut seen = Vec::new();
    let answered = run(
        cache,
        "personal",
        "unlock",
        &token(),
        offer,
        || match prompt {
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

#[test]
fn a_fingerprint_is_offered_before_the_prompt_and_only_where_told() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());

    let (answered, seen) = unlock(&cache, true, None, "sealed");
    assert!(matches!(answered, Unlock::Finished(Ok(()))));
    assert_eq!(seen, [Some("sealed".to_string())]);

    let (answered, seen) = unlock(&cache, false, Some("typed"), "typed");
    assert!(matches!(answered, Unlock::Finished(Ok(()))));
    assert_eq!(seen, [Some("typed".to_string())]);
    assert_eq!(fake.reasons().len(), 1, "one sheet");
}

#[test]
fn an_empty_answer_is_no_password() {
    let (_fake, cache) = setup();

    let (answered, seen) = unlock(&cache, false, Some(""), "x");

    assert!(matches!(answered, Unlock::Finished(Err("wrong"))));
    assert_eq!(seen, [None]);
}

#[test]
fn a_typed_password_that_unlocked_is_remembered_and_a_recalled_one_is_not_again() {
    let (fake, cache) = setup();
    unlock(&cache, true, Some("typed"), "typed");
    assert_eq!(fake.sealed(), ["typed"]);

    unlock(&cache, true, None, "typed");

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

    let (answered, _) = unlock(&cache, true, None, "new");

    assert!(matches!(answered, Unlock::TypeAgain));
    assert_eq!(cache.state("personal"), State::Off);
}

#[test]
fn a_rejected_typed_password_remembers_nothing() {
    let (_fake, cache) = setup();

    let (answered, _) = unlock(&cache, true, Some("bad"), "new");

    assert!(matches!(answered, Unlock::Finished(Err("wrong"))));
    assert_eq!(cache.state("personal"), State::Off);
}

#[test]
fn a_prompt_that_declines_or_fails_ends_the_unlock_before_finish() {
    let (_fake, cache) = setup();

    let declined = run(
        &cache,
        "personal",
        "unlock",
        &token(),
        false,
        || Ok(PromptOutcome::Cancelled),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );
    assert!(matches!(declined, Unlock::Declined(Declined::Cancelled)));

    let failed = run(
        &cache,
        "personal",
        "unlock",
        &token(),
        false,
        || Err(io::Error::other("no prompt")),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );
    assert!(matches!(failed, Unlock::PromptFailed(_)));
}

/// A sheet a lock ended is the unlock's end, as a prompt a lock ended is: the
/// password prompt is not asked after it.
#[test]
fn a_sheet_ended_from_outside_ends_the_unlock_without_the_prompt() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());
    fake.push(Touch::Ended);

    let (answered, seen) = unlock(&cache, true, None, "sealed");

    assert!(matches!(answered, Unlock::Declined(Declined::Interrupted)));
    assert!(seen.is_empty(), "finish was not run");
}

/// A cancelled sheet falls to the password prompt of the same unlock.
#[test]
fn a_cancelled_sheet_falls_to_the_password_prompt() {
    let (fake, cache) = setup();
    cache.remember("personal", &password("sealed"), &token());
    fake.push(Touch::Cancel);

    let (answered, seen) = unlock(&cache, true, Some("typed"), "typed");

    assert!(matches!(answered, Unlock::Finished(Ok(()))));
    assert_eq!(seen, [Some("typed".to_string())]);
}
