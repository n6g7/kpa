//! The four steps of an unlock, for the front ends that unlock
//! (`docs/android.md` § 5.1, `docs/design.md` § Unlocking): take the
//! database's claim and its token, read the gate, ask, finish.
//!
//! The gate is the phone's own: the screen that asks opens only from the
//! user's pick on an unlocked phone, so the caller has passed it before it
//! comes here. What asks is the caller's [`Ask`].

use kpa_core::cancel::CancelToken;
use kpa_core::databases::{Begin, BeginError, Databases, FileError, FileKind, UnlockFailure};
use kpa_core::log;
use kpa_core::password_cache::{PasswordCache, Recalled};
use zeroize::Zeroizing;

/// What the user is asked, and for what.
pub struct Question<'a> {
    /// The database's name.
    pub database: &'a str,
}

/// What the user answered.
pub enum Answer {
    /// The master password. Empty for a database that has only a keyfile.
    Password(Zeroizing<String>),
    /// The user backed out, or the question was never put.
    Declined,
}

/// Puts a [`Question`] to the user on a screen and waits for the answer.
pub trait Ask {
    /// Returns once the user has answered or backed out, or `ends` is
    /// cancelled: a lock of the database ends the question, and the answer
    /// that comes is not used.
    fn ask(&self, question: &Question<'_>, ends: &CancelToken) -> Answer;
}

/// How an unlock ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The database is unlocked, as it already was or as this unlock made it.
    Unlocked,
    /// The user backed out. No failure.
    Declined,
    Failed(Failure),
}

/// Why an unlock failed. Labels only: a database's own text never gets here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    UnknownDatabase,
    /// Another unlock of the database is under way.
    InProgress,
    /// A lock came in while the question was up or the file was read.
    Locked,
    /// The database's file or its keyfile can't be read: the grant is gone,
    /// or the document. The user picks it again.
    MissingFile(FileKind),
    WrongCredentials,
    /// The file isn't a database kpa reads.
    Unreadable,
    /// The provider failed.
    Io,
    /// The file changed while it was read.
    Changed,
}

/// What the biometric dialog says, and what the password question is for.
fn reason_of(question: &Question<'_>) -> String {
    format!("Unlock {}", question.database)
}

/// How one attempt ended.
enum Attempt {
    Done(Outcome),
    /// The database rejected the password the biometric dialog brought, which
    /// is discarded: the attempt runs again, with no dialog.
    TypeAgain,
}

/// Unlocks `name`: begin, the biometric dialog if the database has a quick
/// unlock, then ask, finish. What the password's use means for the quick
/// unlock is `cache`'s: a typed password that unlocked is sealed, a recalled
/// one that the database rejects is discarded and asked for again.
pub fn unlock(
    databases: &Databases,
    cache: &PasswordCache,
    name: &str,
    asker: &dyn Ask,
) -> Outcome {
    match attempt(databases, cache, name, asker, true) {
        Attempt::Done(outcome) => outcome,
        // Each attempt takes its own claim, since `finish` takes the old one.
        // A password that was typed is never recalled, so this is the last.
        Attempt::TypeAgain => match attempt(databases, cache, name, asker, false) {
            Attempt::Done(outcome) => outcome,
            Attempt::TypeAgain => Outcome::Declined,
        },
    }
}

fn attempt(
    databases: &Databases,
    cache: &PasswordCache,
    name: &str,
    asker: &dyn Ask,
    offer_dialog: bool,
) -> Attempt {
    let unlocking = match databases.begin_unlock(name) {
        Err(BeginError::UnknownDb) => {
            return Attempt::Done(Outcome::Failed(Failure::UnknownDatabase));
        }
        Err(BeginError::InProgress) => return Attempt::Done(Outcome::Failed(Failure::InProgress)),
        Ok(Begin::AlreadyUnlocked) => return Attempt::Done(Outcome::Unlocked),
        Ok(Begin::Started(unlocking)) => unlocking,
    };
    let token = unlocking.unlock_token().clone();
    let question = Question { database: name };
    let recalled = if offer_dialog {
        cache.recall(name, &reason_of(&question), &token)
    } else {
        Recalled::AskPassword
    };
    let (password, was_recalled) = match recalled {
        Recalled::Password(password) => (password, true),
        // A lock ended the dialog.
        Recalled::Interrupted => return Attempt::Done(Outcome::Failed(Failure::Locked)),
        Recalled::TimedOut => return Attempt::Done(Outcome::Declined),
        Recalled::AskPassword => {
            log::debug(format_args!("asking for {name:?}"));
            let answer = asker.ask(&question, &token);
            // A lock that came in while the question was up wins, whatever
            // was typed.
            if token.is_cancelled() {
                return Attempt::Done(Outcome::Failed(Failure::Locked));
            }
            match answer {
                Answer::Password(password) => (password, false),
                Answer::Declined => return Attempt::Done(Outcome::Declined),
            }
        }
    };
    match unlocking.finish(Some(&password).filter(|password| !password.is_empty())) {
        Ok(()) => {
            if !was_recalled {
                cache.remember(name, &password, &token);
            }
            Attempt::Done(Outcome::Unlocked)
        }
        Err(UnlockFailure::File(FileError::WrongCredentials)) if was_recalled => {
            cache.forget(name);
            Attempt::TypeAgain
        }
        Err(failure) => Attempt::Done(Outcome::Failed(failure_of(failure))),
    }
}

fn failure_of(failure: UnlockFailure) -> Failure {
    match failure {
        UnlockFailure::File(FileError::NotFound(kind)) => Failure::MissingFile(kind),
        UnlockFailure::File(FileError::WrongCredentials) => Failure::WrongCredentials,
        UnlockFailure::File(
            FileError::Corrupt(_)
            | FileError::UnsupportedFormat
            | FileError::NotRegular(_)
            | FileError::TooLarge(_)
            | FileError::KdfAboveCeiling(_),
        ) => Failure::Unreadable,
        UnlockFailure::File(FileError::Io(_)) => Failure::Io,
        UnlockFailure::File(FileError::Changed) => Failure::Changed,
        UnlockFailure::LockedMeanwhile => Failure::Locked,
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::cell::RefCell;

    use super::*;

    /// Answers with what a test queued, and runs what it asks for while the
    /// question is up.
    #[derive(Default)]
    pub(crate) struct Script {
        answers: RefCell<Vec<Box<dyn FnOnce() -> Answer>>>,
        pub(crate) asked: RefCell<Vec<String>>,
    }

    impl Script {
        pub(crate) fn typed(self, password: &str) -> Script {
            let password = password.to_string();
            self.then(move || Answer::Password(Zeroizing::new(password)))
        }

        pub(crate) fn then(self, answer: impl FnOnce() -> Answer + 'static) -> Script {
            self.answers.borrow_mut().push(Box::new(answer));
            self
        }
    }

    impl Ask for Script {
        fn ask(&self, question: &Question<'_>, _ends: &CancelToken) -> Answer {
            self.asked.borrow_mut().push(question.database.to_string());
            match self.answers.borrow_mut().pop() {
                Some(answer) => answer(),
                None => Answer::Declined,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kpa_core::lock_cause::LockCause;

    use super::testing::Script;
    use super::*;
    use crate::fixtures::{Fixture, PASSWORD};

    #[test]
    fn an_unknown_database_and_an_unlocked_one_are_answered_before_any_question() {
        let fx = Fixture::with(&["personal"]);
        let script = Script::default();
        assert_eq!(
            unlock(&fx.databases, &PasswordCache::off(), "nope", &script),
            Outcome::Failed(Failure::UnknownDatabase)
        );
        fx.unlock_with_password("personal");
        assert_eq!(
            unlock(&fx.databases, &PasswordCache::off(), "personal", &script),
            Outcome::Unlocked
        );
        assert!(script.asked.borrow().is_empty());
    }

    #[test]
    fn the_right_password_unlocks_and_clears_the_claim() {
        let fx = Fixture::with(&["personal"]);
        let script = Script::default().typed(PASSWORD);
        assert_eq!(
            unlock(&fx.databases, &PasswordCache::off(), "personal", &script),
            Outcome::Unlocked
        );
        assert_eq!(*script.asked.borrow(), ["personal"]);
        assert!(!fx.databases.unlock_in_progress("personal"));
        assert!(fx.databases.snapshot()[0].entries.is_some());
    }

    #[test]
    fn a_wrong_password_fails_and_the_database_stays_locked() {
        let fx = Fixture::with(&["personal"]);
        let script = Script::default().typed("nope");
        assert_eq!(
            unlock(&fx.databases, &PasswordCache::off(), "personal", &script),
            Outcome::Failed(Failure::WrongCredentials)
        );
        assert!(fx.databases.snapshot()[0].is_locked());
        assert!(!fx.databases.unlock_in_progress("personal"));
    }

    #[test]
    fn a_question_the_user_backs_out_of_is_no_failure() {
        let fx = Fixture::with(&["personal"]);
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "personal",
                &Script::default()
            ),
            Outcome::Declined
        );
        assert!(!fx.databases.unlock_in_progress("personal"));
    }

    #[test]
    fn an_unlock_under_way_is_refused_a_second_one() {
        let fx = Fixture::with(&["personal"]);
        let Ok(Begin::Started(first)) = fx.databases.begin_unlock("personal") else {
            panic!("expected an unlock to start");
        };
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "personal",
                &Script::default()
            ),
            Outcome::Failed(Failure::InProgress)
        );
        drop(first);
    }

    #[test]
    fn a_lock_while_the_question_is_up_wins_over_the_answer() {
        let fx = Fixture::with(&["personal"]);
        let databases = Arc::clone(&fx.databases);
        let script = Script::default().then(move || {
            databases.lock("personal", LockCause::UserRequest).unwrap();
            Answer::Password(Zeroizing::new(PASSWORD.to_string()))
        });
        assert_eq!(
            unlock(&fx.databases, &PasswordCache::off(), "personal", &script),
            Outcome::Failed(Failure::Locked)
        );
        assert!(fx.databases.snapshot()[0].is_locked());
        assert!(!fx.databases.unlock_in_progress("personal"));
    }

    #[test]
    fn a_lost_grant_or_a_missing_document_names_the_file() {
        let fx = Fixture::with(&["personal"]);
        fx.documents.revoke(&fx.document("personal"));
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "personal",
                &Script::default().typed(PASSWORD)
            ),
            Outcome::Failed(Failure::MissingFile(FileKind::Database))
        );

        let fx = Fixture::with_keyfile("vault");
        fx.documents.delete(&fx.keyfile("vault"));
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "vault",
                &Script::default().typed(PASSWORD)
            ),
            Outcome::Failed(Failure::MissingFile(FileKind::Keyfile))
        );
        assert!(!fx.databases.unlock_in_progress("vault"));
    }

    #[test]
    fn a_database_with_a_keyfile_unlocks_through_its_grant() {
        let fx = Fixture::with_keyfile("vault");
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "vault",
                &Script::default().typed(PASSWORD)
            ),
            Outcome::Unlocked
        );
    }

    #[test]
    fn a_file_that_is_no_database_is_unreadable() {
        let fx = Fixture::with(&["personal"]);
        fx.documents
            .replace(&fx.document("personal"), b"not a database at all");
        assert_eq!(
            unlock(
                &fx.databases,
                &PasswordCache::off(),
                "personal",
                &Script::default().typed(PASSWORD)
            ),
            Outcome::Failed(Failure::Unreadable)
        );
    }

    #[test]
    fn every_failure_has_a_label() {
        use kpa_core::databases::KdfCeiling;
        let cases: [(UnlockFailure, Failure); 8] = [
            (
                UnlockFailure::File(FileError::NotFound(FileKind::Keyfile)),
                Failure::MissingFile(FileKind::Keyfile),
            ),
            (
                UnlockFailure::File(FileError::WrongCredentials),
                Failure::WrongCredentials,
            ),
            (
                UnlockFailure::File(FileError::Corrupt("secret".into())),
                Failure::Unreadable,
            ),
            (
                UnlockFailure::File(FileError::UnsupportedFormat),
                Failure::Unreadable,
            ),
            (
                UnlockFailure::File(FileError::KdfAboveCeiling(KdfCeiling::AesRounds)),
                Failure::Unreadable,
            ),
            (
                UnlockFailure::File(FileError::Io(std::io::Error::other("x"))),
                Failure::Io,
            ),
            (UnlockFailure::File(FileError::Changed), Failure::Changed),
            (UnlockFailure::LockedMeanwhile, Failure::Locked),
        ];
        for (failure, label) in cases {
            assert_eq!(failure_of(failure), label);
        }
    }
}
