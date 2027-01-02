use std::sync::Arc;
use std::thread;

use super::testing::{Fake, Touch};
use super::*;
use crate::cancel::CancelSource;
use crate::lock_cause::LockCause;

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

fn setup() -> (Fake, PasswordCache) {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", TTL)]);
    (fake, quick)
}

fn recalled(quick: &PasswordCache) -> Option<String> {
    match quick.recall("personal", "unlock \"personal\"", &token()) {
        Recalled::Password(password) => Some(password.to_string()),
        _ => None,
    }
}

/// Nothing is sealed until a typed password has unlocked in this process, so
/// the first unlock after a start asks for the password, whatever the TTL.
#[test]
fn a_fresh_process_has_nothing_to_recall() {
    let (fake, quick) = setup();

    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));

    assert_eq!(quick.expires_in("personal"), None);
    assert!(fake.reasons().is_empty(), "no sheet was shown");
    assert!(fake.sealed().is_empty());
}

#[test]
fn a_typed_password_is_sealed_and_touch_id_recalls_it() {
    let (fake, quick) = setup();

    quick.remember("personal", &password("hunter2"), &token());

    assert_eq!(fake.sealed(), ["hunter2"]);
    assert!(quick.expires_in("personal").is_some());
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
    assert_eq!(quick.expires_in("work"), None);
    assert_eq!(quick.expires_in("personal"), None);
    assert!(matches!(
        quick.recall("work", "unlock", &token()),
        Recalled::AskPassword
    ));
}

#[test]
fn nothing_is_sealed_where_there_is_no_enclave() {
    let quick = PasswordCache::off();

    quick.remember("personal", &password("pw"), &token());

    assert_eq!(quick.expires_in("personal"), None);
    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));
}

#[test]
fn a_recall_does_not_extend_the_ttl() {
    let (_fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    let Some(before) = quick.expires_in("personal") else {
        panic!("sealed");
    };
    thread::sleep(Duration::from_millis(20));

    recalled(&quick);

    let Some(after) = quick.expires_in("personal") else {
        panic!("sealed again");
    };
    assert!(after < before, "{after:?} {before:?}");
}

#[test]
fn a_password_past_its_ttl_is_discarded() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", Duration::from_millis(30))]);
    quick.remember("personal", &password("pw"), &token());
    thread::sleep(Duration::from_millis(60));

    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));

    assert_eq!(quick.expires_in("personal"), None);
    assert!(fake.reasons().is_empty(), "no sheet was shown");
}

/// A sheet that was up when the TTL ran out doesn't bring the password.
#[test]
fn a_match_after_the_ttl_ran_out_during_the_sheet_is_not_used() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", Duration::from_millis(40))]);
    quick.remember("personal", &password("pw"), &token());
    fake.while_up(|| thread::sleep(Duration::from_millis(100)));

    let outcome = quick.recall("personal", "unlock", &token());

    assert!(matches!(outcome, Recalled::AskPassword));
    assert_eq!(quick.expires_in("personal"), None);
}

#[test]
fn a_cancel_keeps_the_password_and_the_next_unlock_waits_out_a_cooldown() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Cancel);

    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));

    assert_eq!(quick.expires_in("personal"), None, "cooling");
    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));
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
        assert!(matches!(
            quick.recall("personal", "unlock", &token()),
            Recalled::AskPassword
        ));
    }

    assert_eq!(quick.expires_in("personal"), None);
    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));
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

    assert!(quick.expires_in("personal").is_some());
}

#[test]
fn a_key_that_cannot_open_it_discards_it() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Broken);

    assert!(matches!(
        quick.recall("personal", "unlock", &token()),
        Recalled::AskPassword
    ));

    assert_eq!(quick.expires_in("personal"), None);
}

/// A sheet ended from outside ends its key too.
#[test]
fn a_sheet_ended_from_outside_ends_the_request_and_the_key() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());
    fake.push(Touch::Ended);

    let outcome = quick.recall("personal", "unlock", &token());

    assert!(matches!(outcome, Recalled::Interrupted));
    assert_eq!(quick.expires_in("personal"), None);
}

#[test]
fn a_lock_before_the_sheets_turn_shows_nothing_and_keeps_the_password() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("pw"), &token());

    let outcome = quick.recall("personal", "unlock", &cancelled());

    assert!(matches!(outcome, Recalled::Interrupted));
    assert!(fake.reasons().is_empty());
    assert!(quick.expires_in("personal").is_some());
}

#[test]
fn forget_discards_one_database_and_on_lock_only_for_a_cause_that_discards() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", TTL), ("work", TTL)]);
    quick.remember("personal", &password("a"), &token());
    quick.remember("work", &password("b"), &token());

    quick.forget("personal");
    assert_eq!(quick.expires_in("personal"), None);
    assert!(quick.expires_in("work").is_some());

    quick.remember("personal", &password("a"), &token());
    for cause in [
        LockCause::ScreenLock,
        LockCause::Sleep,
        LockCause::Idle,
        LockCause::WatchLost,
        LockCause::FileChanged,
    ] {
        quick.on_lock("personal", cause);
        assert!(quick.expires_in("personal").is_some(), "{cause:?}");
    }
    quick.on_lock("personal", LockCause::UserRequest);
    quick.on_lock("work", LockCause::UserSwitch);
    assert_eq!(quick.expires_in("personal"), None);
    assert_eq!(quick.expires_in("work"), None);
}

/// A lock that comes while the sheet is up wins: the recall puts nothing
/// back.
#[test]
fn a_forget_during_a_recall_is_not_undone_by_it() {
    let fake = Fake::new();
    let quick = Arc::new(fake.password_cache(&[("personal", TTL)]));
    quick.remember("personal", &password("pw"), &token());
    let during = Arc::clone(&quick);
    fake.while_up(move || during.forget("personal"));

    let outcome = quick.recall("personal", "unlock", &token());

    assert!(matches!(outcome, Recalled::Password(_)));
    assert_eq!(quick.expires_in("personal"), None);
}

/// An unlock that a lock ended doesn't seal its password after the lock
/// forgot.
#[test]
fn a_password_of_an_unlock_a_lock_ended_is_not_sealed() {
    let (_fake, quick) = setup();

    quick.remember("personal", &password("pw"), &cancelled());

    assert_eq!(quick.expires_in("personal"), None);
}

#[test]
fn a_password_typed_again_replaces_the_sealed_one_and_restarts_the_ttl() {
    let (fake, quick) = setup();
    quick.remember("personal", &password("old"), &token());

    quick.remember("personal", &password("new"), &token());

    assert_eq!(fake.sealed(), ["old", "new"]);
    assert_eq!(recalled(&quick).as_deref(), Some("new"));
}

/// Whoever listens hears of Touch ID that opened the sheet, and of
/// nothing else: not a miss, a cancel, or a sheet that a lock ended.
#[test]
fn touch_id_is_told_only_when_it_opened_the_sheet_and_no_lock_ended_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Each touch on a cache of its own: a cancel starts a cooldown.
    let told = |touch: Touch, unlock: CancelToken| {
        let (fake, quick) = setup();
        let heard = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&heard);
        quick.on_touch_id(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        quick.remember("personal", &password("pw"), &token());
        fake.push(touch);
        let _ = quick.recall("personal", "unlock", &unlock);
        heard.load(Ordering::SeqCst)
    };
    assert_eq!(told(Touch::Match, token()), 1);
    assert_eq!(told(Touch::Miss, token()), 0);
    assert_eq!(told(Touch::Cancel, token()), 0);
    assert_eq!(told(Touch::Broken, token()), 0);
    assert_eq!(told(Touch::Match, cancelled()), 0);
}

#[test]
fn a_sealed_password_an_earlier_process_left_is_seeded_within_its_ttl() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", TTL)]);
    let sealed = fake.seal("personal", &password("hunter2")).unwrap();

    // A moment a little ago: the clock may have run for little longer.
    let a_while_ago = Moment::now() - Duration::from_secs(2);
    assert!(quick.seed("personal", sealed, a_while_ago));

    assert_eq!(recalled(&quick).as_deref(), Some("hunter2"));
    // The time runs from the seal, and the recall didn't move it.
    let left = quick.expires_in("personal").unwrap();
    assert!(left <= TTL - Duration::from_secs(2), "{left:?}");
}

#[test]
fn a_sealed_password_past_its_ttl_for_no_ttl_or_over_a_held_one_is_not_seeded() {
    let fake = Fake::new();
    let short = Duration::from_secs(5);
    let quick = fake.password_cache(&[("personal", short)]);
    let seal = |text: &str| fake.seal("personal", &password(text)).unwrap();

    let long_ago = Moment::now() - Duration::from_secs(6);
    assert!(!quick.seed("personal", seal("old"), long_ago));
    assert!(!quick.seed("other", seal("other"), Moment::now()));
    assert_eq!(recalled(&quick), None);

    quick.remember("personal", &password("typed"), &token());
    assert!(!quick.seed("personal", seal("seeded"), Moment::now()));
    assert_eq!(recalled(&quick).as_deref(), Some("typed"));
}

#[test]
fn a_seeded_password_is_discarded_as_a_remembered_one_is() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", TTL)]);
    let sealed = fake.seal("personal", &password("hunter2")).unwrap();
    assert!(quick.seed("personal", sealed, Moment::now()));

    quick.on_lock("personal", LockCause::ScreenLock);
    assert_eq!(recalled(&quick).as_deref(), Some("hunter2"));
    quick.on_lock("personal", LockCause::UserRequest);
    assert_eq!(recalled(&quick), None);
}

#[test]
fn a_ttl_is_set_changed_and_taken_away_at_run_time() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[]);
    quick.remember("personal", &password("early"), &token());
    assert_eq!(recalled(&quick), None, "no TTL, nothing sealed");

    quick.set_ttl("personal", Some(TTL));
    quick.remember("personal", &password("hunter2"), &token());
    assert_eq!(recalled(&quick).as_deref(), Some("hunter2"));

    // A TTL shorter than the time gone by ends it.
    quick.set_ttl("personal", Some(Duration::from_nanos(1)));
    thread::sleep(Duration::from_millis(5));
    assert_eq!(recalled(&quick), None);

    quick.set_ttl("personal", Some(TTL));
    quick.remember("personal", &password("again"), &token());
    quick.set_ttl("personal", None);
    quick.set_ttl("personal", Some(TTL));
    assert_eq!(recalled(&quick), None, "taking the TTL away discards");
}

#[test]
fn a_longer_ttl_does_not_bring_back_a_password_that_ran_out_under_the_old_one() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", Duration::from_nanos(1))]);
    quick.remember("personal", &password("hunter2"), &token());
    thread::sleep(Duration::from_millis(5));

    quick.set_ttl("personal", Some(TTL));

    assert_eq!(recalled(&quick), None);
}

#[test]
fn a_seal_dated_in_the_future_is_not_seeded() {
    let fake = Fake::new();
    let quick = fake.password_cache(&[("personal", TTL)]);
    let sealed = fake.seal("personal", &password("hunter2")).unwrap();

    assert!(!quick.seed("personal", sealed, Moment::now() + Duration::from_secs(60)));
}

#[test]
fn a_recall_out_while_the_ttl_is_taken_away_and_set_again_puts_nothing_back() {
    let fake = Fake::new();
    let quick = Arc::new(fake.password_cache(&[("personal", TTL)]));
    quick.remember("personal", &password("old"), &token());
    let again = Arc::clone(&quick);
    fake.while_up(move || {
        again.set_ttl("personal", None);
        again.set_ttl("personal", Some(TTL));
    });

    assert_eq!(recalled(&quick).as_deref(), Some("old"));
    assert_eq!(quick.expires_in("personal"), None);
}
