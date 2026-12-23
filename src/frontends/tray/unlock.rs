//! What a click on "Unlock" comes to: begin, gate, ask, finish. OS-neutral:
//! the item that draws the click is the OS's.

use crate::authz::display_allows_prompt;
use crate::databases::{Begin, BeginError, Databases, UnlockFailure, VaultError};
use crate::display_session::DisplayHandle;
use crate::log;
use crate::prompt::{PromptOutcome, Question, SecretAsker, Surfaces};
use crate::quick_unlock::QuickUnlock;

/// Unlocks `name`: begin, gate, ask, finish. The token comes before the
/// display session is read: a screen lock either shows in that read and
/// refuses, or cancels the token and ends the prompt, so no prompt is raised
/// behind a locker.
///
/// `Err` is the label the tray shows for the failure, one of the names the
/// wire uses for the same failure. A prompt the user dismissed, or left
/// unanswered, is not a failure.
pub(super) fn unlock(
    databases: &Databases,
    display: &DisplayHandle,
    prompt: &SecretAsker,
    quick: &QuickUnlock,
    name: &str,
) -> Result<(), &'static str> {
    unlock_with(databases, display, prompt, quick, name, true)
}

/// [`unlock`], which offers a fingerprint first if `fingerprint` is set and
/// one can be offered. A password it recalled that the database rejects is
/// discarded, and the unlock runs again without it.
fn unlock_with(
    databases: &Databases,
    display: &DisplayHandle,
    prompt: &SecretAsker,
    quick: &QuickUnlock,
    name: &str,
    fingerprint: bool,
) -> Result<(), &'static str> {
    let unlocking = match databases.begin_unlock(name) {
        Err(BeginError::UnknownDb) => return Err("unknown_db"),
        Err(BeginError::InProgress) => return Err("unlock_in_progress"),
        Ok(Begin::AlreadyUnlocked) => return Ok(()),
        Ok(Begin::Started(unlocking)) => unlocking,
    };
    if !display_allows_prompt(&display.get()) {
        return Err("no_prompt");
    }
    log::debug(format_args!("prompting for {name:?}"));
    let question = Question::new(format!("Unlock {name}")).with("database", name);
    let token = unlocking.unlock_token().clone();
    let recalled = if fingerprint {
        quick.recall(name, &format!("unlock \"{name}\""), &token)
    } else {
        None
    };
    let was_recalled = recalled.is_some();
    let outcome = match recalled {
        Some(outcome) => Ok(outcome),
        None => prompt.secret(&question, Surfaces::screen(), &token),
    };
    let password = match outcome {
        Ok(PromptOutcome::Answer(password)) => password,
        Ok(PromptOutcome::Cancelled) => return Ok(()),
        Ok(PromptOutcome::TimedOut) => {
            log::info(format_args!("prompt for {name:?} unanswered"));
            return Ok(());
        }
        // A lock ended the prompt.
        Ok(PromptOutcome::Interrupted) => return Err("locked"),
        Ok(PromptOutcome::Unavailable) => return Err("no_prompt"),
        Err(err) => {
            log::warn(format_args!("prompt for {name:?} failed: {err}"));
            return Err("io");
        }
    };
    // An empty answer means "no password", the way to a keyfile-only
    // database from a prompt that always asks.
    match unlocking.finish(Some(&password).filter(|password| !password.is_empty())) {
        Ok(()) => {
            if !was_recalled {
                quick.remember(name, &password, &token);
            }
            Ok(())
        }
        Err(UnlockFailure::Vault(VaultError::WrongCredentials)) if was_recalled => {
            quick.forget(name);
            unlock_with(databases, display, prompt, quick, name, false)
        }
        Err(failure) => Err(failure_label(failure)),
    }
}

/// A stable label for a failed unlock — never `Debug`, which can carry text
/// out of the database file.
fn failure_label(failure: UnlockFailure) -> &'static str {
    match failure {
        UnlockFailure::Vault(VaultError::NotFound(_) | VaultError::KeyfileNotFound(_)) => {
            "not_found"
        }
        UnlockFailure::Vault(VaultError::WrongCredentials) => "wrong_credentials",
        UnlockFailure::Vault(
            VaultError::Corrupt(_)
            | VaultError::UnsupportedFormat
            | VaultError::NotRegular(_)
            | VaultError::TooLarge(_)
            | VaultError::KdfAboveCeiling(_),
        ) => "corrupt",
        UnlockFailure::Vault(VaultError::Io(_)) => "io",
        UnlockFailure::Vault(VaultError::Changed) => "stale",
        UnlockFailure::LockedMeanwhile => "locked",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::testing::*;
    use super::*;
    use crate::databases::testing::{PASSWORD, TestEntry};
    use crate::display_session::DisplaySession;
    use crate::prompt::Step;

    #[test]
    fn an_unknown_database_and_an_unlocked_one_are_answered_before_any_prompt() {
        let fx = fixture(&["personal"]);
        assert_eq!(fx.unlock("nope"), Err("unknown_db"));
        fx.databases.install_for_test("personal", vec![]);
        assert_eq!(fx.unlock("personal"), Ok(()));
        assert!(fx.prompts.shown().is_empty());
    }

    #[test]
    fn no_prompt_is_raised_without_a_display_session_or_behind_a_locker() {
        let fx = fixture(&["personal"]);
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));

        fx.display.set(display_session(true));
        assert_eq!(fx.unlock("personal"), Err("no_prompt"));
        fx.display.set(DisplaySession::None);
        assert_eq!(fx.unlock("personal"), Err("no_prompt"));
        assert!(
            fx.prompts.shown().is_empty(),
            "a prompt ran behind a locker"
        );
        assert!(!fx.claimed(), "the refusal gave the claim back");

        fx.display.set(display_session(false));
        assert_eq!(fx.unlock("personal"), Ok(()));
        assert_eq!(
            fx.prompts.shown(),
            ["Unlock personal"],
            "the prompt runs once the display session is unlocked"
        );
    }

    /// An inactive display session (a VT switch) still shows a prompt.
    #[test]
    fn an_inactive_display_session_still_shows_the_prompt() {
        let fx = fixture(&["personal"]);
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));
        fx.display.set(DisplaySession::new(SESSION, false, false));

        assert_eq!(fx.unlock("personal"), Ok(()));
        assert_eq!(fx.prompts.shown(), ["Unlock personal"]);
        assert_eq!(
            serde_json::Value::Object(fx.prompts.shown_questions()[0].data.clone()),
            serde_json::json!({"database": "personal"})
        );
    }

    /// The claim is taken before the display session is read, so a second
    /// click on a database whose unlock is under way is `unlock_in_progress`
    /// even where it would have been `no_prompt`.
    #[test]
    fn unlock_in_progress_comes_before_no_prompt() {
        let fx = fixture(&["personal"]);
        fx.display.set(DisplaySession::None);
        let Ok(Begin::Started(unlocking)) = fx.databases.begin_unlock("personal") else {
            panic!("expected an unlock to start");
        };

        assert_eq!(fx.unlock("personal"), Err("unlock_in_progress"));
        drop(unlocking);
    }

    #[test]
    fn a_dismissed_or_unanswered_prompt_is_no_failure() {
        let fx = fixture(&["personal"]);
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));
        fx.prompts.push(Step::new(PromptOutcome::TimedOut));

        assert_eq!(fx.unlock("personal"), Ok(()));
        assert_eq!(fx.unlock("personal"), Ok(()));
        assert!(!fx.claimed());
        assert!(fx.databases.snapshot()[0].is_locked());
    }

    #[test]
    fn a_prompt_that_fails_to_show_is_an_io_failure() {
        let fx = fixture(&["personal"]);
        fx.prompts.push(Step::fails());

        assert_eq!(fx.unlock("personal"), Err("io"));
        assert!(!fx.claimed());
    }

    /// The vault is where an answered prompt ends up in these tests, and the
    /// file the core is configured with is no database.
    #[test]
    fn an_answered_prompt_goes_on_to_read_the_database() {
        let fx = fixture(&["personal"]);
        fx.prompts.push(typed(PASSWORD));

        assert_eq!(fx.unlock("personal"), Err("corrupt"));
        assert!(!fx.claimed());
    }

    #[test]
    fn an_answered_prompt_unlocks_the_database_and_tells_the_loop() {
        let fx = fixture(&["personal"]);
        fx.databases
            .write_for_test("personal", vec![TestEntry::new("site")]);
        fx.prompts.push(typed(PASSWORD));

        assert_eq!(fx.unlock("personal"), Ok(()));

        assert_eq!(fx.databases.snapshot()[0].entries, Some(1));
        assert_eq!(fx.wake.try_iter().count(), 1);
        assert_eq!(fx.prompts.shown(), ["Unlock personal"]);
    }

    #[test]
    fn an_answer_that_does_not_open_the_file_is_wrong_credentials() {
        let fx = fixture(&["personal"]);
        fx.databases
            .write_for_test("personal", vec![TestEntry::new("site")]);
        fx.prompts.push(typed("not the password"));

        assert_eq!(fx.unlock("personal"), Err("wrong_credentials"));

        assert!(fx.databases.snapshot()[0].is_locked());
        assert!(!fx.claimed());
    }

    #[test]
    fn a_screen_lock_while_the_prompt_is_up_ends_it() {
        let fx = fixture(&["personal"]);
        let (databases, display) = (Arc::clone(&fx.databases), Arc::clone(&fx.display));
        fx.prompts.push(typed(PASSWORD).while_up(move || {
            display.set(display_session(true));
            databases.lock_all();
        }));

        assert_eq!(fx.unlock("personal"), Err("locked"));
        assert!(!fx.claimed());
    }

    #[test]
    fn locking_the_database_ends_its_prompt_and_locking_another_does_not() {
        let fx = fixture(&["personal", "work"]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts
            .push(Step::new(PromptOutcome::Cancelled).while_up({
                let databases = Arc::clone(&databases);
                move || databases.lock("work").expect("configured")
            }));
        fx.prompts.push(typed(PASSWORD).while_up(move || {
            databases.lock("personal").expect("configured");
        }));

        assert_eq!(fx.unlock("personal"), Ok(()), "work's lock left it alone");
        assert_eq!(fx.unlock("personal"), Err("locked"));
    }

    #[test]
    fn every_failure_has_a_short_label_and_never_its_text() {
        use crate::databases::{KdfCeiling, VaultFile};

        let path = || std::path::PathBuf::from("/secret/path");
        let cases: [(UnlockFailure, &str); 11] = [
            (
                UnlockFailure::Vault(VaultError::NotFound(path())),
                "not_found",
            ),
            (
                UnlockFailure::Vault(VaultError::KeyfileNotFound(path())),
                "not_found",
            ),
            (
                UnlockFailure::Vault(VaultError::WrongCredentials),
                "wrong_credentials",
            ),
            (
                UnlockFailure::Vault(VaultError::Corrupt("secret stuff".to_string())),
                "corrupt",
            ),
            (
                UnlockFailure::Vault(VaultError::UnsupportedFormat),
                "corrupt",
            ),
            (
                UnlockFailure::Vault(VaultError::NotRegular(VaultFile::Database)),
                "corrupt",
            ),
            (
                UnlockFailure::Vault(VaultError::TooLarge(VaultFile::Keyfile)),
                "corrupt",
            ),
            (
                UnlockFailure::Vault(VaultError::KdfAboveCeiling(KdfCeiling::AesRounds)),
                "corrupt",
            ),
            (
                UnlockFailure::Vault(VaultError::Io(std::io::Error::other("secret stuff"))),
                "io",
            ),
            (UnlockFailure::Vault(VaultError::Changed), "stale"),
            (UnlockFailure::LockedMeanwhile, "locked"),
        ];
        for (failure, label) in cases {
            assert_eq!(failure_label(failure), label);
        }
    }
}
