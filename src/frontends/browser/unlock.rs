//! Unlocking from the browser socket: the `unlock` op, which unlocks a database
//! the popup lists as locked, asking for the password on screen with a prompt
//! that says which page it is for (`docs/browser.md` § 5.6), and the unlock on
//! screen itself.
//!
//! The core's steps: begin, check the gate, ask, finish. The gate is read
//! once the unlock has its token, so a screen lock either shows in that read
//! and refuses, or cancels the token and ends the prompt: no prompt is raised
//! behind a locker.

use super::Api;
use super::proto::{Error, UnlockRequest};
use crate::authn::Requester;
use crate::cancel::CancelToken;
use crate::databases::{Begin, BeginError, UnlockFailure, VaultError};
use crate::log;
use crate::prompt::{Declined, Question, Surfaces};

/// How an unlock that asked on screen ended without the database unlocked.
#[derive(Debug, thiserror::Error)]
pub(super) enum NotUnlocked {
    /// The prompt ended without a password: dismissed, unanswered in time, or
    /// ended by a lock.
    #[error("unlock {0}")]
    Declined(Declined),
    /// The unlock was refused or failed, for the reason the protocol gives it.
    #[error("unlock failed: {0:?}")]
    Failed(Error),
}

impl Api {
    /// Unlocks the database the request names, if it serves logins. One that
    /// is unlocked already is unlocked.
    ///
    /// An unknown database, one that opts out and one whose unlock is under
    /// way are answered before the gate, as `kpa unlock` answers them: the
    /// claim on the database is the token the gate has to come after.
    pub(super) fn unlock(
        &self,
        request: &UnlockRequest,
        requester: &Requester,
    ) -> Result<(), Error> {
        let name = request.db.as_str();
        if !self.serves_logins(name) {
            return Err(Error::UnknownDb {
                db: name.to_string(),
            });
        }
        let site = request.origin.site();
        let question = Question::new(format!(
            "Unlock database {name} to find a login for {site}?"
        ))
        .with("database", name)
        .with("site", site.clone());
        let reason = format!("unlock \"{name}\" to find a login for {site}");
        self.unlock_on_screen(name, requester, &question, &reason, &[])
            .map_err(|not_unlocked| match not_unlocked {
                NotUnlocked::Declined(declined) => {
                    if declined == Declined::TimedOut {
                        log::info(format_args!("prompt for {name:?} unanswered"));
                    }
                    Error::PromptCancelled {
                        db: name.to_string(),
                    }
                }
                NotUnlocked::Failed(err) => err,
            })
    }

    /// Unlocks the database `name`, asking for its password on screen with
    /// `question`: the core's four steps. One that is unlocked already is
    /// unlocked. The prompt ends with a lock of `name`, and when any of
    /// `also_ends` is cancelled: the popup's has none, since it outlives the
    /// popup, and a sign-in's ends with its requester.
    ///
    /// A fingerprint is offered first where one can be, with `reason` as the
    /// sheet's text after `"kpa" wants to`.
    pub(super) fn unlock_on_screen(
        &self,
        name: &str,
        requester: &Requester,
        question: &Question,
        reason: &str,
        also_ends: &[CancelToken],
    ) -> Result<(), NotUnlocked> {
        self.unlock_on_screen_with(name, requester, question, reason, also_ends, true)
    }

    /// [`Api::unlock_on_screen`], which offers a fingerprint only if `quick` is
    /// set. A password it recalled that the database rejects is discarded, and
    /// the unlock runs again without it.
    fn unlock_on_screen_with(
        &self,
        name: &str,
        requester: &Requester,
        question: &Question,
        reason: &str,
        also_ends: &[CancelToken],
        quick: bool,
    ) -> Result<(), NotUnlocked> {
        let db = || name.to_string();
        let unlocking = match self.databases.begin_unlock(name) {
            Err(BeginError::UnknownDb) => {
                return Err(NotUnlocked::Failed(Error::UnknownDb { db: db() }));
            }
            Err(BeginError::InProgress) => {
                return Err(NotUnlocked::Failed(Error::UnlockInProgress { db: db() }));
            }
            Ok(Begin::AlreadyUnlocked) => return Ok(()),
            Ok(Begin::Started(unlocking)) => unlocking,
        };

        self.gate(requester).map_err(NotUnlocked::Failed)?;

        log::debug(format_args!("prompting for {name:?}"));
        let token = unlocking.unlock_token().clone();
        let mut ends = vec![token.clone()];
        ends.extend_from_slice(also_ends);
        let ends = CancelToken::any(&ends);
        let recalled = if quick {
            self.quick_unlock.recall(name, reason, &ends)
        } else {
            None
        };
        let was_recalled = recalled.is_some();
        let outcome = match recalled {
            Some(outcome) => Ok(outcome),
            None => self
                .screen_unlock
                .secret(question, Surfaces::screen(), &ends),
        };
        let password = match outcome {
            Ok(outcome) => outcome.answered().map_err(NotUnlocked::Declined)?,
            Err(_) => {
                return Err(NotUnlocked::Failed(Error::UnlockFailed {
                    db: db(),
                    detail: Some("the prompt could not be shown".to_string()),
                }));
            }
        };

        // An empty answer means "no password", the only way to reach a
        // keyfile-only database from a prompt that always asks.
        match unlocking.finish(Some(&password).filter(|password| !password.is_empty())) {
            Ok(()) => {
                if !was_recalled {
                    self.quick_unlock.remember(name, &password, &token);
                }
                Ok(())
            }
            Err(UnlockFailure::Vault(VaultError::WrongCredentials)) if was_recalled => {
                self.quick_unlock.forget(name);
                self.unlock_on_screen_with(name, requester, question, reason, also_ends, false)
            }
            Err(UnlockFailure::Vault(err)) => Err(NotUnlocked::Failed(unlock_failed(name, err))),
            Err(UnlockFailure::LockedMeanwhile) => {
                Err(NotUnlocked::Declined(Declined::Interrupted))
            }
        }
    }
}

/// How a database that can't be opened is told to the extension. Never what
/// is inside the file: a malformed one says nothing of why, since the parser's
/// own text can carry bytes out of the decrypted database.
fn unlock_failed(name: &str, err: VaultError) -> Error {
    let db = name.to_string();
    match err {
        VaultError::WrongCredentials => Error::WrongCredentials { db },
        VaultError::Changed => Error::Stale { db },
        VaultError::Corrupt(_) => Error::UnlockFailed { db, detail: None },
        // These say what is wrong in words kpa wrote: which file, which
        // ceiling, which formats it reads.
        refused @ (VaultError::UnsupportedFormat
        | VaultError::NotRegular(_)
        | VaultError::TooLarge(_)
        | VaultError::KdfAboveCeiling(_)) => Error::UnlockFailed {
            db,
            detail: Some(refused.to_string()),
        },
        VaultError::NotFound(_) | VaultError::KeyfileNotFound(_) => Error::UnlockFailed {
            db,
            detail: Some("the database file or its keyfile was not found".to_string()),
        },
        VaultError::Io(_) => Error::UnlockFailed {
            db,
            detail: Some("the database file could not be read".to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use zeroize::Zeroizing;

    use super::super::testing::{Fixture, SESSION, fixture, origin, requester_in, site};
    use super::*;
    use crate::databases::testing::{PASSWORD, TestEntry};
    use crate::display_session::DisplaySession;
    use crate::prompt::{PromptOutcome, Step};

    fn unlock_from(fx: &Fixture, name: &str, requester: &Requester) -> Result<(), Error> {
        fx.api.unlock(
            &UnlockRequest {
                origin: origin("https://example.com/login"),
                db: name.to_string(),
            },
            requester,
        )
    }

    fn unlock(fx: &Fixture, name: &str) -> Result<(), Error> {
        unlock_from(fx, name, &requester_in(true))
    }

    /// `personal` (which serves logins) and `private` (which doesn't),
    /// locked, behind an active, unlocked display session.
    fn locked() -> Fixture {
        fixture(&[("personal", true), ("private", false)])
    }

    fn answer(text: &str) -> Step<Zeroizing<String>> {
        Step::new(PromptOutcome::Answer(Zeroizing::new(text.to_string())))
    }

    fn in_personal(make: fn(String) -> Error) -> Result<(), Error> {
        Err(make("personal".to_string()))
    }

    /// Whether `personal`'s one unlock is taken.
    fn claimed(fx: &Fixture) -> bool {
        matches!(
            fx.databases.begin_unlock("personal"),
            Err(BeginError::InProgress)
        )
    }

    /// The question the user sees, and the data a prompt program gets.
    #[test]
    fn the_prompt_names_the_database_and_the_site_the_login_is_for() {
        let fx = locked();
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));

        assert_eq!(
            unlock(&fx, "personal"),
            in_personal(|db| Error::PromptCancelled { db })
        );

        assert_eq!(
            fx.prompts.shown(),
            ["Unlock database personal to find a login for example.com?"]
        );
        assert_eq!(
            serde_json::Value::Object(fx.prompts.shown_questions()[0].data.clone()),
            json!({"database": "personal", "site": "example.com"})
        );
        assert!(!claimed(&fx), "the unlock gave its claim back");
    }

    #[test]
    fn the_site_is_the_pages_host_whatever_its_path_scheme_and_port() {
        let fx = locked();
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));
        let asked = UnlockRequest {
            origin: origin("http://[::1]:8080/a?b#c"),
            db: "personal".to_string(),
        };

        let _ = fx.api.unlock(&asked, &requester_in(true));

        assert_eq!(
            fx.prompts.shown(),
            ["Unlock database personal to find a login for [::1]?"]
        );
    }

    #[test]
    fn an_unknown_database_one_that_opts_out_and_an_unlocked_one_are_answered_before_any_prompt() {
        let fx = locked();
        for name in ["nope", "private"] {
            assert_eq!(
                unlock_from(&fx, name, &requester_in(false)),
                Err(Error::UnknownDb {
                    db: name.to_string()
                }),
                "{name}"
            );
        }
        fx.databases.install_for_test("personal", vec![]);

        assert_eq!(unlock(&fx, "personal"), Ok(()));
        assert!(fx.prompts.shown().is_empty());
    }

    /// `docs/browser.md` § 5.6: the claim is taken first, so a second request
    /// for a database whose unlock is under way is `unlock_in_progress` even
    /// from where it would be `no_display`.
    #[test]
    fn unlock_in_progress_comes_before_the_gate() {
        let fx = locked();
        let unlocking = match fx.databases.begin_unlock("personal") {
            Ok(Begin::Started(unlocking)) => unlocking,
            _ => panic!("expected an unlock to start"),
        };

        assert_eq!(
            unlock_from(&fx, "personal", &requester_in(false)),
            in_personal(|db| Error::UnlockInProgress { db })
        );
        drop(unlocking);
        assert!(fx.prompts.shown().is_empty());
    }

    /// A second unlock that comes while the first is on screen is told so
    /// and raises no prompt of its own.
    #[test]
    fn a_second_unlock_while_one_is_on_screen_is_in_progress() {
        let fx = locked();
        let (up, is_up) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        fx.prompts
            .push(Step::new(PromptOutcome::Cancelled).while_up(move || {
                up.send(()).expect("the test is waiting");
                held.recv().expect("the test releases the prompt");
            }));

        std::thread::scope(|scope| {
            let first = scope.spawn(|| unlock(&fx, "personal"));
            is_up.recv().expect("the first prompt comes up");

            assert_eq!(
                unlock(&fx, "personal"),
                in_personal(|db| Error::UnlockInProgress { db })
            );

            release.send(()).expect("the prompt is up");
            assert_eq!(
                first.join().expect("the first unlock"),
                in_personal(|db| Error::PromptCancelled { db })
            );
        });
        assert_eq!(fx.prompts.shown().len(), 1);
    }

    #[test]
    fn nothing_is_asked_off_the_desktop_or_while_the_screen_is_locked() {
        let fx = locked();
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));

        assert_eq!(
            unlock_from(&fx, "personal", &requester_in(false)),
            Err(Error::NoDisplay)
        );
        assert!(!claimed(&fx), "the refusal gave the claim back");
        for display_session in [
            DisplaySession::Locked {
                id: SESSION.into(),
                active: true,
            },
            DisplaySession::Unlocked {
                id: SESSION.into(),
                active: false,
            },
            DisplaySession::None,
        ] {
            fx.display.set(display_session.clone());
            assert_eq!(
                unlock(&fx, "personal"),
                Err(Error::NoDisplay),
                "{display_session:?}"
            );
        }
        assert!(fx.prompts.shown().is_empty(), "a prompt was raised");

        // Once the screen is unlocked again, the prompt runs.
        fx.display.set(DisplaySession::Unlocked {
            id: SESSION.into(),
            active: true,
        });
        assert_eq!(
            unlock(&fx, "personal"),
            in_personal(|db| Error::PromptCancelled { db })
        );
    }

    /// The gate is read once the unlock has its token: a screen lock that
    /// came after the token is shown in that read.
    #[test]
    fn a_screen_lock_between_the_token_and_the_gate_refuses() {
        let fx = locked();
        let unlocking = match fx.databases.begin_unlock("personal") {
            Ok(Begin::Started(unlocking)) => unlocking,
            _ => panic!("expected an unlock to start"),
        };
        fx.display.set(DisplaySession::Locked {
            id: SESSION.into(),
            active: true,
        });
        fx.databases.lock_all();
        assert!(unlocking.unlock_token().is_cancelled());
        drop(unlocking);

        assert_eq!(unlock(&fx, "personal"), Err(Error::NoDisplay));
        assert!(fx.prompts.shown().is_empty());
    }

    /// A lock while the prompt is up ends it.
    #[test]
    fn a_lock_while_the_prompt_is_up_ends_it() {
        let fx = locked();
        let databases = std::sync::Arc::clone(&fx.databases);
        fx.prompts
            .push(answer(PASSWORD).while_up(move || databases.lock_all()));

        assert_eq!(
            unlock(&fx, "personal"),
            in_personal(|db| Error::PromptCancelled { db })
        );

        assert!(!fx.databases.any_unlocked());
        assert!(!claimed(&fx));
    }

    #[test]
    fn a_prompt_nobody_answers_is_cancelled() {
        let fx = locked();
        fx.prompts.push(Step::new(PromptOutcome::TimedOut));

        assert_eq!(
            unlock(&fx, "personal"),
            in_personal(|db| Error::PromptCancelled { db })
        );
    }

    #[test]
    fn a_wrong_password_is_wrong_credentials_and_the_right_one_unlocks() {
        let fx = locked();
        fx.databases
            .write_for_test("personal", vec![site("GitHub", "example.com")]);
        fx.prompts.push(answer("not it"));
        fx.prompts.push(answer(PASSWORD));

        assert_eq!(
            unlock(&fx, "personal"),
            in_personal(|db| Error::WrongCredentials { db })
        );
        assert!(!fx.databases.any_unlocked());
        assert_eq!(unlock(&fx, "personal"), Ok(()));

        // The database's matches are listed now.
        let listed = fx.api.logins(&origin("https://example.com"));
        assert_eq!(listed.locked, Vec::<String>::new());
        assert_eq!(listed.logins.len(), 1);
        assert_eq!(listed.logins[0].title.as_deref(), Some("GitHub"));
    }

    /// A file that isn't a database says nothing of why: the parser's text can
    /// carry bytes out of the decrypted database.
    #[test]
    fn a_file_that_cannot_be_opened_is_unlock_failed_without_its_contents() {
        let fx = locked();
        fx.prompts.push(answer("anything"));

        assert_eq!(
            unlock(&fx, "personal"),
            Err(Error::UnlockFailed {
                db: "personal".to_string(),
                detail: None
            })
        );
    }

    #[test]
    fn each_way_a_vault_can_fail_is_told_in_kpas_own_words() {
        let failed = |detail: Option<&str>| Error::UnlockFailed {
            db: "personal".to_string(),
            detail: detail.map(str::to_string),
        };
        for (err, expected) in [
            (
                VaultError::WrongCredentials,
                Error::WrongCredentials {
                    db: "personal".to_string(),
                },
            ),
            (
                VaultError::Changed,
                Error::Stale {
                    db: "personal".to_string(),
                },
            ),
            (
                VaultError::Corrupt("secret stuff".to_string()),
                failed(None),
            ),
            (
                VaultError::UnsupportedFormat,
                failed(Some("not a KDBX3 or KDBX4 file; kpa reads only those")),
            ),
            (
                VaultError::Io(std::io::Error::other("/some/path/x")),
                failed(Some("the database file could not be read")),
            ),
        ] {
            assert_eq!(unlock_failed("personal", err), expected);
        }
    }

    #[test]
    fn a_database_that_is_unlocked_is_not_asked_for_again() {
        let fx = locked();
        fx.databases
            .install_for_test("personal", vec![TestEntry::new("x")]);

        assert_eq!(unlock(&fx, "personal"), Ok(()));
        assert!(fx.prompts.shown().is_empty());
    }
}
