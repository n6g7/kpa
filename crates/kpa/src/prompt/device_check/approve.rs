//! Answering a confirmation with the device check where one can be made, and
//! with the prompt program otherwise.

use std::io;
use std::time::Instant;

use super::route::{Route, route};
use super::{Checker, Verdict};
use crate::prompt::{Confirmation, Decision, Program, PromptOutcome};
use kpa_core::cancel::CancelToken;

/// Answers `confirmation`: the device check where `checker` is there and can make
/// one, else `program`, if there is one; with neither there is no way to ask
/// ([`PromptOutcome::Unavailable`]). A check that turns out unavailable once
/// started is left to the program as well, and a lock that comes in as the
/// user passes the check wins.
pub(in crate::prompt) fn approve(
    checker: Option<&dyn Checker>,
    program: Option<&dyn Program<Confirmation>>,
    confirmation: &Confirmation,
    until: Option<Instant>,
    cancel: &CancelToken,
) -> io::Result<PromptOutcome<Decision>> {
    let by_program = || match program {
        Some(program) => program.ask(confirmation, until, cancel),
        None => Ok(PromptOutcome::Unavailable),
    };
    let can_check = checker.is_some_and(|checker| checker.can_check());
    let (Route::Check, Some(checker)) = (route(can_check, program.is_some()), checker) else {
        // The program, or no way to ask where there is none.
        return by_program();
    };
    let verdict = checker.check(confirmation, until, cancel)?;
    if cancel.is_cancelled() {
        return Ok(PromptOutcome::Interrupted);
    }
    let decision = match verdict {
        Verdict::Allowed => Decision::Allow,
        Verdict::Another => Decision::Another,
        Verdict::Declined => Decision::Deny,
        Verdict::TimedOut => return Ok(PromptOutcome::TimedOut),
        Verdict::Interrupted => return Ok(PromptOutcome::Interrupted),
        // The reader went away after `can_check` said it was there.
        Verdict::Unavailable => return by_program(),
    };
    Ok(PromptOutcome::Answer(decision))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::prompt::{Question, Scripted, Step};
    use kpa_core::cancel::CancelSource;

    /// A device check that answers as it is told and records what it was
    /// asked.
    struct Fake {
        can_check: bool,
        verdict: Verdict,
        checks: AtomicUsize,
        asked: Mutex<Vec<(String, Option<String>)>>,
        /// Cancels what the check is for while it is up.
        lock: Mutex<Option<CancelSource>>,
    }

    impl Fake {
        fn new(can_check: bool, verdict: Verdict) -> Fake {
            Fake {
                can_check,
                verdict,
                checks: AtomicUsize::new(0),
                asked: Mutex::new(Vec::new()),
                lock: Mutex::new(None),
            }
        }
    }

    impl Checker for Fake {
        fn can_check(&self) -> bool {
            self.can_check
        }

        fn check(
            &self,
            confirmation: &Confirmation,
            _until: Option<Instant>,
            _cancel: &CancelToken,
        ) -> io::Result<Verdict> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.asked
                .lock()
                .expect("asked")
                .push((confirmation.reason.clone(), confirmation.another.clone()));
            self.lock.lock().expect("lock").take();
            Ok(self.verdict)
        }
    }

    fn ssh() -> Confirmation {
        Confirmation::new(
            Question::new("Approve use of key \"github\"?"),
            "use key \"github\"",
        )
    }

    fn passkey() -> Confirmation {
        Confirmation::new(
            Question::new("Approve sign-in?"),
            "sign in to github.com as \"alice\"",
        )
        .with_another("Use another authenticator")
    }

    fn ask(
        fake: &Fake,
        program: Option<&Scripted<Decision>>,
        confirmation: &Confirmation,
    ) -> io::Result<PromptOutcome<Decision>> {
        approve(
            Some(fake),
            program.map(|program| program as &dyn Program<Confirmation>),
            confirmation,
            None,
            &CancelSource::new().token(),
        )
    }

    /// Each verdict is a decision, with no program run, and the sheet is asked
    /// the confirmation's reason and its second way out.
    #[test]
    fn each_verdict_of_the_check_is_a_decision() {
        let program = Scripted::<Decision>::new();
        for (verdict, expected) in [
            (Verdict::Allowed, Decision::Allow),
            (Verdict::Declined, Decision::Deny),
            (Verdict::Another, Decision::Another),
        ] {
            let fake = Fake::new(true, verdict);

            let outcome = ask(&fake, Some(&program), &passkey());

            assert!(
                matches!(outcome, Ok(PromptOutcome::Answer(decision)) if decision == expected),
                "{verdict:?}"
            );
            assert_eq!(
                *fake.asked.lock().expect("asked"),
                [(
                    "sign in to github.com as \"alice\"".to_string(),
                    Some("Use another authenticator".to_string())
                )]
            );
        }
        let fake = Fake::new(true, Verdict::Allowed);
        ask(&fake, Some(&program), &ssh()).expect("asked");
        assert_eq!(
            *fake.asked.lock().expect("asked"),
            [("use key \"github\"".to_string(), None)]
        );
        assert!(program.shown().is_empty());
    }

    /// A timeout and a lock end the check as they end a program.
    #[test]
    fn a_timeout_or_a_lock_ends_the_check() {
        let fake = Fake::new(true, Verdict::TimedOut);
        assert!(matches!(
            ask(&fake, None, &ssh()),
            Ok(PromptOutcome::TimedOut)
        ));
        let fake = Fake::new(true, Verdict::Interrupted);
        assert!(matches!(
            ask(&fake, None, &ssh()),
            Ok(PromptOutcome::Interrupted)
        ));
    }

    /// A lock that comes in as the user passes the check wins, so nothing is
    /// approved behind it.
    #[test]
    fn a_lock_wins_over_a_check_that_passed_at_the_same_moment() {
        let fake = Fake::new(true, Verdict::Allowed);
        let source = CancelSource::new();
        let token = source.token();
        *fake.lock.lock().expect("lock") = Some(source);

        let outcome = approve(Some(&fake), None, &ssh(), None, &token);

        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
    }

    /// Where no check can be made the program answers, and with none there is
    /// no way to ask.
    #[test]
    fn where_no_check_can_be_made_the_program_answers_or_there_is_no_way_to_ask() {
        let fake = Fake::new(false, Verdict::Allowed);
        let program = Scripted::<Decision>::new();
        program.push(Step::allow());

        let outcome = ask(&fake, Some(&program), &ssh());

        assert!(matches!(
            outcome,
            Ok(PromptOutcome::Answer(Decision::Allow))
        ));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 0);
        assert_eq!(program.shown(), ["Approve use of key \"github\"?"]);

        let outcome = ask(&fake, None, &ssh());
        assert!(matches!(outcome, Ok(PromptOutcome::Unavailable)));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 0);
    }

    /// A reader that goes away after `can_check` leaves the confirmation to the
    /// program as well.
    #[test]
    fn a_check_that_turns_out_unavailable_goes_to_the_program() {
        let fake = Fake::new(true, Verdict::Unavailable);
        let program = Scripted::<Decision>::new();
        program.push(Step::new(PromptOutcome::Answer(Decision::Deny)));

        let outcome = ask(&fake, Some(&program), &ssh());

        assert!(matches!(outcome, Ok(PromptOutcome::Answer(Decision::Deny))));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 1);
    }

    /// With no device check, as on Linux or with `device_check` unset or
    /// `false`, the program answers everything, a confirmation too.
    #[test]
    fn with_no_check_the_program_answers_everything() {
        let program = Arc::new(Scripted::<Decision>::new());
        program.push(Step::allow());

        let outcome = approve(
            None,
            Some(program.as_ref() as &dyn Program<Confirmation>),
            &ssh(),
            None,
            &CancelSource::new().token(),
        );

        assert!(matches!(
            outcome,
            Ok(PromptOutcome::Answer(Decision::Allow))
        ));
        assert_eq!(program.shown().len(), 1);
    }
}
