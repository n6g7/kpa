//! The popup's unlock with Touch ID.

use std::time::Duration;

use zeroize::Zeroizing;

use super::proto::UnlockRequest;
use super::testing::{Fixture, config, fixture_with_quick, origin, requester_in};
use crate::prompt::{PromptOutcome, Step};
use kpa_core::databases::testing::PASSWORD;
use kpa_core::lock_cause::LockCause;
use kpa_core::password_cache::testing::Fake;

fn fixture() -> (
    Fixture,
    Fake,
    std::sync::Arc<kpa_core::password_cache::PasswordCache>,
) {
    let fake = Fake::new();
    let quick =
        std::sync::Arc::new(fake.password_cache(&[("personal", Duration::from_secs(3600))]));
    let fx = fixture_with_quick(
        vec![config("personal", true, false)],
        true,
        std::sync::Arc::clone(&quick),
    );
    fx.databases.write_for_test("personal", vec![]);
    (fx, fake, quick)
}

fn typed() -> Step<Zeroizing<String>> {
    Step::new(PromptOutcome::Answer(Zeroizing::new(PASSWORD.to_string())))
}

fn unlock(fx: &Fixture) -> Result<(), super::proto::Error> {
    fx.api.unlock(
        &UnlockRequest {
            origin: origin("https://example.com/login"),
            db: "personal".to_string(),
        },
        &requester_in(true),
    )
}

#[test]
fn the_first_unlock_asks_the_password_and_a_later_one_touch_id_that_names_the_site() {
    let (fx, fake, _quick) = fixture();
    fx.prompts.push(typed());

    assert_eq!(unlock(&fx), Ok(()));
    assert!(fake.reasons().is_empty(), "no sheet at the first unlock");
    fx.databases.lock_all(LockCause::ScreenLock);

    assert_eq!(unlock(&fx), Ok(()));

    assert_eq!(fx.prompts.shown().len(), 1, "no second password prompt");
    assert_eq!(
        fake.reasons(),
        ["unlock \"personal\" to find a login for example.com"]
    );
}

#[test]
fn a_rejected_touch_id_password_falls_to_the_password_prompt() {
    let (fx, fake, quick) = fixture();
    let source = kpa_core::cancel::CancelSource::new();
    quick.remember(
        "personal",
        &Zeroizing::new("old".to_string()),
        &source.token(),
    );
    fx.prompts.push(typed());

    assert_eq!(unlock(&fx), Ok(()));

    assert_eq!(fake.sealed(), ["old", PASSWORD]);
    assert_eq!(fx.prompts.shown().len(), 1);
}
