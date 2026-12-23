use std::thread;

use super::testing::{Fake, Touch};
use super::*;
use crate::cancel::CancelSource;

const TTL: Duration = Duration::from_secs(3600);

fn password(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

/// A token that is never cancelled.
fn token() -> CancelToken {
    // A source that is dropped cancels its token, so it is leaked here.
    let source = Box::leak(Box::new(CancelSource::new()));
    source.token()
}

/// A token that is cancelled already.
fn cancelled() -> CancelToken {
    let source = CancelSource::new();
    let token = source.token();
    drop(source);
    token
}

fn setup() -> (Fake, QuickUnlock) {
    let fake = Fake::new();
    let quick = fake.quick_unlock(&[("personal", TTL)]);
    (fake, quick)
}

fn recalled(quick: &QuickUnlock) -> Option<String> {
    match quick.recall("personal", "unlock \"personal\"", &token()) {
        Some(PromptOutcome::Answer(password)) => Some(password.to_string()),
        _ => None,
    }
}

/// Nothing is sealed until a typed password has unlocked in this process, so
/// the first unlock after a start asks for the password, whatever the TTL.
#[test]
fn a_fresh_process_has_nothing_to_recall() {
    let (fake, quick) = setup();

    assert!(quick.recall("personal", "unlock", &token()).is_none());

    assert_eq!(quick.state("personal"), State::Off);
    assert!(fake.reasons().is_empty(), "no sheet was shown");
    assert!(fake.sealed().is_empty());
}

#[test]
fn a_typed_password_is_sealed_and_a_fingerprint_recalls_it() {
    let (fake, quick) = setup();

    quick.remember("personal", &password("hunter2"), &token());

    assert_eq!(fake.sealed(), ["hunter2"]);
    assert!(matches!(quick.state("personal"), State::Ready { .. }));
    assert_eq!(recalled(&quick).as_deref(), Some("hunter2"));
    assert_eq!(recalled(&quick).as_deref(), Some("hunter2"), "again");
}

#[test]
fn the_sheet_says_the_reason_sanitized() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());

    quick.recall("personal", "unlock \"per\u{202e}sonal\"\nnow", &token());

    assert_eq!(fake.reasons(), ["unlock \"per\\u202esonal\"\\u000anow"]);
}

#[test]
fn a_database_without_a_ttl_and_an_empty_password_are_never_sealed() {
    let (fake, quick) = setup();

    quick.remember("work", &password("pw"), &token());
    quick.remember("personal", &password(""), &token());

    assert!(fake.sealed().is_empty());
    assert_eq!(quick.state("work"), State::Off);
    assert_eq!(quick.state("personal"), State::Off);
    assert!(quick.recall("work", "unlock", &token()).is_none());
}

#[test]
fn nothing_is_sealed_where_there_is_no_enclave() {
    let quick = QuickUnlock::off();

    quick.remember("personal", &password("pw"), &token());

    assert_eq!(quick.state("personal"), State::Off);
    assert!(quick.recall("personal", "unlock", &token()).is_none());
}

#[test]
fn a_recall_does_not_extend_the_ttl() {
    let (_fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    let State::Ready { expires_in: before } = quick.state("personal") else {
        panic!("sealed");
    };
    thread::sleep(Duration::from_millis(20));

    recalled(&quick);

    let State::Ready { expires_in: after } = quick.state("personal") else {
        panic!("sealed again");
    };
    assert!(after < before, "{after:?} {before:?}");
}

#[test]
fn a_password_past_its_ttl_is_discarded() {
    let fake = Fake::new();
    let quick = fake.quick_unlock(&[("personal", Duration::from_millis(30))]);
    quick.remember("personal", &password("pw"), &token());
    thread::sleep(Duration::from_millis(60));

    assert!(quick.recall("personal", "unlock", &token()).is_none());

    assert_eq!(quick.state("personal"), State::Off);
    assert!(fake.reasons().is_empty(), "no sheet was shown");
}

#[test]
fn a_cancel_keeps_the_password_and_the_next_unlock_waits_out_a_cooldown() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Cancel);

    assert!(quick.recall("personal", "unlock", &token()).is_none());

    assert_eq!(quick.state("personal"), State::Off, "cooling");
    assert!(quick.recall("personal", "unlock", &token()).is_none());
    assert_eq!(fake.reasons().len(), 1, "no second sheet");
}

#[test]
fn three_misses_in_a_row_discard_the_password() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    for _ in 0..3 {
        fake.push(Touch::Miss);
    }

    for _ in 0..3 {
        assert!(quick.recall("personal", "unlock", &token()).is_none());
    }

    assert_eq!(quick.state("personal"), State::Off);
    assert!(quick.recall("personal", "unlock", &token()).is_none());
    assert_eq!(fake.reasons().len(), 3);
}

#[test]
fn a_match_clears_the_misses() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    for touch in [
        Touch::Miss,
        Touch::Miss,
        Touch::Match,
        Touch::Miss,
        Touch::Miss,
    ] {
        fake.push(touch);
    }

    for _ in 0..5 {
        quick.recall("personal", "unlock", &token());
    }

    assert!(matches!(quick.state("personal"), State::Ready { .. }));
}

#[test]
fn a_key_that_cannot_open_it_discards_it() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Broken);

    assert!(quick.recall("personal", "unlock", &token()).is_none());

    assert_eq!(quick.state("personal"), State::Off);
}

/// A sheet ended from outside ends its key too.
#[test]
fn a_sheet_ended_from_outside_ends_the_request_and_the_key() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Ended);

    let outcome = quick.recall("personal", "unlock", &token());

    assert!(matches!(outcome, Some(PromptOutcome::Interrupted)));
    assert_eq!(quick.state("personal"), State::Off);
}

#[test]
fn a_lock_before_the_sheets_turn_shows_nothing_and_keeps_the_password() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());

    let outcome = quick.recall("personal", "unlock", &cancelled());

    assert!(matches!(outcome, Some(PromptOutcome::Interrupted)));
    assert!(fake.reasons().is_empty());
    assert!(matches!(quick.state("personal"), State::Ready { .. }));
}

#[test]
fn forget_discards_one_database_and_forget_all_every_one() {
    let fake = Fake::new();
    let quick = fake.quick_unlock(&[("personal", TTL), ("work", TTL)]);
    quick.remember("personal", &password("a"), &token());
    quick.remember("work", &password("b"), &token());

    quick.forget("personal");
    assert_eq!(quick.state("personal"), State::Off);
    assert!(matches!(quick.state("work"), State::Ready { .. }));

    quick.remember("personal", &password("a"), &token());
    quick.forget_all();
    assert_eq!(quick.state("personal"), State::Off);
    assert_eq!(quick.state("work"), State::Off);
}

/// A lock that comes while the sheet is up wins: the recall puts nothing
/// back.
#[test]
fn a_forget_during_a_recall_is_not_undone_by_it() {
    let fake = Fake::new();
    let quick = Arc::new(fake.quick_unlock(&[("personal", TTL)]));
    quick.remember("personal", &password("pw"), &token());
    let during = Arc::clone(&quick);
    fake.while_up(move || during.forget("personal"));

    let outcome = quick.recall("personal", "unlock", &token());

    assert!(matches!(outcome, Some(PromptOutcome::Answer(_))));
    assert_eq!(quick.state("personal"), State::Off);
}

/// An unlock that a lock ended doesn't seal its password after the lock
/// forgot.
#[test]
fn a_password_of_an_unlock_a_lock_ended_is_not_sealed() {
    let (_fake, quick) = setup();

    quick.remember("personal", &password("pw"), &cancelled());

    assert_eq!(quick.state("personal"), State::Off);
}

fn typed(text: &str) -> io::Result<PromptOutcome<Zeroizing<String>>> {
    Ok(PromptOutcome::Answer(password(text)))
}

/// What `unlock` hands `finish` and what it answers, for a vault that accepts
/// `opens` only.
fn unlock(
    quick: &QuickUnlock,
    offer: bool,
    prompt: Option<&str>,
    opens: &str,
) -> (Unlock<&'static str>, Vec<Option<String>>) {
    let mut seen = Vec::new();
    let answered = quick.unlock(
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
fn unlock_offers_a_fingerprint_before_the_prompt_and_only_where_told() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("sealed"), &token());

    let (answered, seen) = unlock(&quick, true, None, "sealed");
    assert!(matches!(answered, Unlock::Finished(Ok(()))));
    assert_eq!(seen, [Some("sealed".to_string())]);

    let (answered, seen) = unlock(&quick, false, Some("typed"), "typed");
    assert!(matches!(answered, Unlock::Finished(Ok(()))));
    assert_eq!(seen, [Some("typed".to_string())]);
    assert_eq!(fake.reasons().len(), 1, "one sheet");
}

#[test]
fn an_empty_answer_is_no_password() {
    let (_fake, quick) = setup();

    let (answered, seen) = unlock(&quick, false, Some(""), "x");

    assert!(matches!(answered, Unlock::Finished(Err("wrong"))));
    assert_eq!(seen, [None]);
}

#[test]
fn a_typed_password_that_unlocked_is_sealed_and_a_recalled_one_is_not_sealed_again() {
    let (fake, quick) = setup();
    unlock(&quick, true, Some("typed"), "typed");
    assert_eq!(fake.sealed(), ["typed"]);

    unlock(&quick, true, None, "typed");

    assert_eq!(
        fake.sealed(),
        ["typed"],
        "nothing sealed by a recalled unlock"
    );
}

#[test]
fn a_rejected_recalled_password_is_discarded_and_asks_again() {
    let (_fake, quick) = setup();
    quick.remember("personal", &password("old"), &token());

    let (answered, _) = unlock(&quick, true, None, "new");

    assert!(matches!(answered, Unlock::TypeAgain));
    assert_eq!(quick.state("personal"), State::Off);
}

#[test]
fn a_rejected_typed_password_seals_nothing() {
    let (_fake, quick) = setup();

    let (answered, _) = unlock(&quick, true, Some("bad"), "new");

    assert!(matches!(answered, Unlock::Finished(Err("wrong"))));
    assert_eq!(quick.state("personal"), State::Off);
}

#[test]
fn a_prompt_that_declines_or_fails_ends_the_unlock_before_finish() {
    let (_fake, quick) = setup();

    let declined = quick.unlock(
        "personal",
        "unlock",
        &token(),
        false,
        || Ok(PromptOutcome::Cancelled),
        |_| -> Result<(), &str> { panic!("finished") },
        |_| false,
    );
    assert!(matches!(declined, Unlock::Declined(Declined::Cancelled)));

    let failed = quick.unlock(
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

#[test]
fn a_password_typed_again_replaces_the_sealed_one_and_restarts_the_ttl() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("old"), &token());

    quick.remember("personal", &password("new"), &token());

    assert_eq!(fake.sealed(), ["old", "new"]);
    assert_eq!(recalled(&quick).as_deref(), Some("new"));
}
