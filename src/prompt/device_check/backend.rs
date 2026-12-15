//! [`Checked`]: the backend of an approval the device check answers where it
//! can and a prompt program answers otherwise.

use std::io;
use std::time::Instant;

use super::route::{Route, approval_of, route};
use super::{Checker, Verdict, system};
use crate::cancel::CancelToken;
use crate::prompt::{Backend, ConfirmAnswer, PromptOutcome, Question};

/// What the sheet's buttons stand for: the first line of an approval, the
/// one between, and the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Allow,
    Another,
    Deny,
}

/// An answer a device check can give: a confirm prompt's, or, for a prompt
/// that offers lines, the index of the line chosen.
pub trait Answer: Sized {
    /// Whether the question's lines are written by the asker and not by the
    /// program that answers.
    const WITH_LINES: bool;

    /// The answer a button gives to `question`, whose lines are what
    /// [`approval_of`] accepted.
    fn of(choice: Choice, question: &Question) -> Self;
}

impl Answer for ConfirmAnswer {
    const WITH_LINES: bool = false;

    fn of(choice: Choice, _question: &Question) -> ConfirmAnswer {
        match choice {
            Choice::Allow => ConfirmAnswer::Allow,
            Choice::Another | Choice::Deny => ConfirmAnswer::Deny,
        }
    }
}

impl Answer for usize {
    const WITH_LINES: bool = true;

    /// `Allow` is the first line, `Deny` the last, and the one between, which
    /// only a question with three has, is the second button's.
    fn of(choice: Choice, question: &Question) -> usize {
        match choice {
            Choice::Allow => 0,
            Choice::Another => 1,
            Choice::Deny => question.choices.len().saturating_sub(1),
        }
    }
}

/// An approval's backend: the device check where one can be made, else the
/// prompt program, if there is one. Every question that is not an approval
/// goes to the program.
pub struct Checked<T> {
    checker: Option<Box<dyn Checker>>,
    program: Option<Box<dyn Backend<T>>>,
    /// The setting that gives the program, as the error says it when there is
    /// none.
    setting: &'static str,
}

impl<T> Checked<T> {
    /// The approvals' backend with `program` behind it, which `setting` names
    /// in the error of an approval nothing can answer. The device check is in
    /// it where the OS has one and `device_check` is `true`.
    pub fn new(
        device_check: bool,
        program: Option<impl Backend<T> + 'static>,
        setting: &'static str,
    ) -> Checked<T> {
        Checked::with(
            device_check.then(system).flatten(),
            program.map(|program| Box::new(program) as Box<dyn Backend<T>>),
            setting,
        )
    }

    fn with(
        checker: Option<Box<dyn Checker>>,
        program: Option<Box<dyn Backend<T>>>,
        setting: &'static str,
    ) -> Checked<T> {
        Checked {
            checker,
            program,
            setting,
        }
    }

    fn ask_program(
        &self,
        question: &Question,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<T>> {
        match &self.program {
            Some(program) => program.show(question, deadline, cancel),
            None => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "no device check can be made, and {} is not set",
                    self.setting
                ),
            )),
        }
    }
}

impl<T: Answer + Send + Sync> Backend<T> for Checked<T> {
    /// It takes the screen, as the program does, so it waits its turn.
    fn is_queued(&self) -> bool {
        true
    }

    fn show(
        &self,
        question: &Question,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<T>> {
        let approval = approval_of(question, T::WITH_LINES);
        let can_check = approval.is_some()
            && self
                .checker
                .as_ref()
                .is_some_and(|checker| checker.can_check());
        let (Route::Check, Some(checker), Some(approval)) = (
            route(approval.is_some(), can_check, self.program.is_some()),
            &self.checker,
            approval,
        ) else {
            // The program, or the refusal that has no program to ask.
            return self.ask_program(question, deadline, cancel);
        };
        let verdict = checker.check(&approval, deadline, cancel)?;
        // A lock beats an answer that came in at the same moment.
        if cancel.is_cancelled() {
            return Ok(PromptOutcome::Interrupted);
        }
        let choice = match verdict {
            Verdict::Allowed => Choice::Allow,
            Verdict::Another => Choice::Another,
            Verdict::Declined => Choice::Deny,
            Verdict::TimedOut => return Ok(PromptOutcome::TimedOut),
            Verdict::Interrupted => return Ok(PromptOutcome::Interrupted),
            Verdict::Unavailable => return self.ask_program(question, deadline, cancel),
        };
        Ok(PromptOutcome::Answer(T::of(choice, question)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::cancel::CancelSource;
    use crate::prompt::{Scripted, Step};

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

    impl Checker for std::sync::Arc<Fake> {
        fn can_check(&self) -> bool {
            self.can_check
        }

        fn check(
            &self,
            approval: &super::super::Approval,
            _deadline: Option<Instant>,
            _cancel: &CancelToken,
        ) -> io::Result<Verdict> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.asked
                .lock()
                .expect("asked")
                .push((approval.reason.clone(), approval.another.clone()));
            self.lock.lock().expect("lock").take();
            Ok(self.verdict)
        }
    }

    fn ssh_question() -> Question {
        Question::new("Approve use of key \"github\"?").with_action("use key \"github\"")
    }

    fn passkey_question(lines: &[&str]) -> Question {
        Question::new("Approve sign-in?")
            .with_action("sign in to github.com as \"alice\"")
            .with_choices(lines.iter().copied())
    }

    const THREE: [&str; 3] = ["Allow", "Use another authenticator", "Deny"];

    fn confirm(
        fake: &std::sync::Arc<Fake>,
        program: Option<&Scripted<ConfirmAnswer>>,
    ) -> Checked<ConfirmAnswer> {
        Checked::with(
            Some(Box::new(fake.clone())),
            program.map(|program| Box::new(program.clone()) as Box<dyn Backend<ConfirmAnswer>>),
            "ssh_agent.confirm_prompt",
        )
    }

    fn ask<T: Answer + Send + Sync>(
        backend: &Checked<T>,
        question: &Question,
    ) -> io::Result<PromptOutcome<T>> {
        backend.show(question, None, &CancelSource::new().token())
    }

    /// Each verdict of an SSH approval is a confirm answer, with no program
    /// run.
    #[test]
    fn an_ssh_approval_is_allowed_or_denied_by_the_check() {
        let program = Scripted::new();
        for (verdict, expected) in [
            (Verdict::Allowed, ConfirmAnswer::Allow),
            (Verdict::Declined, ConfirmAnswer::Deny),
            (Verdict::Another, ConfirmAnswer::Deny),
        ] {
            let fake = std::sync::Arc::new(Fake::new(true, verdict));
            let backend = confirm(&fake, Some(&program));

            let outcome = ask(&backend, &ssh_question());

            assert!(
                matches!(outcome, Ok(PromptOutcome::Answer(answer)) if answer == expected),
                "{verdict:?}"
            );
            assert_eq!(
                *fake.asked.lock().expect("asked"),
                [("use key \"github\"".to_string(), None)]
            );
        }
        assert!(program.shown().is_empty());
    }

    /// A passkey approval's three buttons are its three lines, and the sheet's
    /// second button is titled by the middle one.
    #[test]
    fn a_passkey_approval_answers_with_the_index_of_its_line() {
        let program = Scripted::new();
        for (lines, verdict, expected) in [
            (&THREE[..], Verdict::Allowed, 0),
            (&THREE[..], Verdict::Another, 1),
            (&THREE[..], Verdict::Declined, 2),
            (&["Allow", "Deny"][..], Verdict::Allowed, 0),
            (&["Allow", "Deny"][..], Verdict::Declined, 1),
        ] {
            let fake = std::sync::Arc::new(Fake::new(true, verdict));
            let backend: Checked<usize> = Checked::with(
                Some(Box::new(fake.clone())),
                Some(Box::new(program.clone())),
                "passkeys.confirm_prompt",
            );

            let outcome = ask(&backend, &passkey_question(lines));

            assert!(
                matches!(outcome, Ok(PromptOutcome::Answer(line)) if line == expected),
                "{lines:?} {verdict:?}"
            );
            assert_eq!(
                fake.asked.lock().expect("asked")[0].1.as_deref(),
                (lines.len() == 3).then_some("Use another authenticator")
            );
        }
        assert!(program.shown().is_empty());
    }

    /// A timeout and a lock end the check as they end a program.
    #[test]
    fn a_timeout_or_a_lock_ends_the_check() {
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::TimedOut));
        assert!(matches!(
            ask(&confirm(&fake, None), &ssh_question()),
            Ok(PromptOutcome::TimedOut)
        ));
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::Interrupted));
        assert!(matches!(
            ask(&confirm(&fake, None), &ssh_question()),
            Ok(PromptOutcome::Interrupted)
        ));
    }

    /// A lock that comes in as the user passes the check wins, so nothing is
    /// approved behind it.
    #[test]
    fn a_lock_wins_over_a_check_that_passed_at_the_same_moment() {
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::Allowed));
        let source = CancelSource::new();
        let token = source.token();
        *fake.lock.lock().expect("lock") = Some(source);

        let outcome = confirm(&fake, None).show(&ssh_question(), None, &token);

        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
    }

    /// Where no check can be made the program answers, and with none the
    /// approval is refused with an error that names the setting.
    #[test]
    fn where_no_check_can_be_made_the_program_answers_or_the_approval_is_refused() {
        let fake = std::sync::Arc::new(Fake::new(false, Verdict::Allowed));
        let program = Scripted::new();
        program.push(Step::allow());

        let outcome = ask(&confirm(&fake, Some(&program)), &ssh_question());

        assert!(matches!(
            outcome,
            Ok(PromptOutcome::Answer(ConfirmAnswer::Allow))
        ));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 0);
        assert_eq!(program.shown(), ["Approve use of key \"github\"?"]);

        let refused = ask(&confirm(&fake, None), &ssh_question()).expect_err("no answerer");
        assert!(refused.to_string().contains("ssh_agent.confirm_prompt"));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 0);
    }

    /// A reader that goes away after `can_check` leaves the question to the
    /// program as well.
    #[test]
    fn a_check_that_turns_out_unavailable_goes_to_the_program() {
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::Unavailable));
        let program = Scripted::new();
        program.push(Step::new(PromptOutcome::Answer(ConfirmAnswer::Deny)));

        let outcome = ask(&confirm(&fake, Some(&program)), &ssh_question());

        assert!(matches!(
            outcome,
            Ok(PromptOutcome::Answer(ConfirmAnswer::Deny))
        ));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 1);
    }

    /// With no device check, as on Linux or with `device_check = false`, the
    /// program answers everything, an approval too.
    #[test]
    fn with_no_check_the_program_answers_everything() {
        let program = Scripted::new();
        program.push(Step::allow());
        let backend: Checked<ConfirmAnswer> = Checked::with(
            None,
            Some(Box::new(program.clone())),
            "ssh_agent.confirm_prompt",
        );

        assert!(matches!(
            ask(&backend, &ssh_question()),
            Ok(PromptOutcome::Answer(ConfirmAnswer::Allow))
        ));
        assert_eq!(program.shown().len(), 1);
    }

    /// The choice between accounts and locked databases has no action: the
    /// program asks it, whatever the check could do.
    #[test]
    fn a_choice_is_for_the_program() {
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::Allowed));
        let program = Scripted::new();
        program.push(Step::new(PromptOutcome::Answer(2)));
        let backend: Checked<usize> = Checked::with(
            Some(Box::new(fake.clone())),
            Some(Box::new(program.clone())),
            "passkeys.confirm_prompt",
        );
        let choice = Question::new("Sign in to github.com with which account?").with_choices([
            "alice [personal]",
            "bob [work]",
            "Use another authenticator",
            "Deny",
        ]);

        assert!(matches!(
            ask(&backend, &choice),
            Ok(PromptOutcome::Answer(2))
        ));
        assert_eq!(fake.checks.load(Ordering::SeqCst), 0);
    }

    /// It waits in the queue like the program does.
    #[test]
    fn the_check_takes_the_screen() {
        let fake = std::sync::Arc::new(Fake::new(true, Verdict::Allowed));
        assert!(Backend::<ConfirmAnswer>::is_queued(&confirm(&fake, None)));
    }
}
