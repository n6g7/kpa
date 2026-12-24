//! The tray's unlock with a fingerprint, and its lock discarding the sealed
//! password.

use std::time::Duration;

use super::testing::*;
use crate::password_cache::State;
use crate::password_cache::testing::Fake;

fn fixture() -> (Fixture, Fake) {
    let fake = Fake::new();
    let fx = fixture_with_quick(
        &["personal"],
        fake.password_cache(&[("personal", Duration::from_secs(3600))]),
    );
    fx.databases.write_for_test("personal", vec![]);
    (fx, fake)
}

#[test]
fn the_first_unlock_asks_the_password_and_a_later_one_a_fingerprint() {
    let (fx, fake) = fixture();
    fx.prompts.push(typed("hunter2"));

    assert_eq!(fx.unlock("personal"), Ok(()));
    assert!(fake.reasons().is_empty(), "no sheet at the first unlock");
    fx.databases.lock_all();

    assert_eq!(fx.unlock("personal"), Ok(()));

    assert_eq!(fx.prompts.shown().len(), 1, "no second password prompt");
    assert_eq!(fake.reasons(), ["unlock \"personal\""]);
}

#[test]
fn a_rejected_fingerprint_password_falls_to_the_password_prompt() {
    let (fx, fake) = fixture();
    let source = crate::cancel::CancelSource::new();
    fx.controls.password_cache.remember(
        "personal",
        &zeroize::Zeroizing::new("old".to_string()),
        &source.token(),
    );
    fx.prompts.push(typed("hunter2"));

    assert_eq!(fx.unlock("personal"), Ok(()));

    assert_eq!(fake.sealed(), ["old", "hunter2"]);
    assert_eq!(fx.prompts.shown().len(), 1);
}

#[test]
fn a_lock_from_the_menu_discards_the_sealed_password() {
    let (fx, _fake) = fixture();
    fx.prompts.push(typed("hunter2"));
    assert_eq!(fx.unlock("personal"), Ok(()));
    assert!(matches!(
        fx.controls.password_cache.state("personal"),
        State::Ready { .. }
    ));

    fx.controls.lock(Some("personal"));

    assert_eq!(fx.controls.password_cache.state("personal"), State::Off);
}

#[test]
fn locking_all_from_the_menu_discards_them_all() {
    let (fx, _fake) = fixture();
    fx.prompts.push(typed("hunter2"));
    assert_eq!(fx.unlock("personal"), Ok(()));

    fx.controls.lock(None);

    assert_eq!(fx.controls.password_cache.state("personal"), State::Off);
}
