//! [`Scripted`], a [`Screen`] for tests: each prompt it is shown takes the
//! next [`Step`] a test queued, records what it was asked and answers as the
//! step says, without running a program. A `Scripted<Zeroizing<String>>`
//! answers secrets, a `Scripted<Decision>` approvals, and a `Scripted<usize>`
//! choices, and approvals too, by the line it picks. A step's hooks run on the
//! prompting thread, so a test can lock while a prompt is up, or once its
//! answer is in, without threads or timing.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use zeroize::Zeroizing;

use super::{Approval, Choice, Decision, PromptOutcome, Question, Screen};
use crate::cancel::CancelToken;

type Hook = Box<dyn FnOnce() + Send>;

/// One prompt, as a test scripts it.
pub(crate) struct Step<T> {
    reply: io::Result<PromptOutcome<T>>,
    while_up: Option<Hook>,
    then: Option<Hook>,
}

impl<T> Step<T> {
    /// A prompt that ends as `outcome`, unless its token is cancelled
    /// while it is up.
    pub(crate) fn new(outcome: PromptOutcome<T>) -> Step<T> {
        Step {
            reply: Ok(outcome),
            while_up: None,
            then: None,
        }
    }

    /// A prompt that fails to show, with an I/O error, as one whose program
    /// doesn't run.
    pub(crate) fn fails() -> Step<T> {
        Step {
            reply: Err(io::Error::other("the scripted prompt failed")),
            while_up: None,
            then: None,
        }
    }

    /// Runs `f` while the prompt is on screen, before it answers: a lock
    /// here ends it as `Interrupted`, as it ends a real one.
    pub(crate) fn while_up(mut self, f: impl FnOnce() + Send + 'static) -> Step<T> {
        self.while_up = Some(Box::new(f));
        self
    }

    /// Runs `f` once the prompt has answered, before its caller sees the
    /// answer.
    pub(crate) fn then(mut self, f: impl FnOnce() + Send + 'static) -> Step<T> {
        self.then = Some(Box::new(f));
        self
    }
}

impl Step<Decision> {
    /// An approval answered `Allow`.
    pub(crate) fn allow() -> Step<Decision> {
        Step::new(PromptOutcome::Answer(Decision::Allow))
    }
}

/// What a [`Scripted`] was asked.
#[derive(Clone)]
struct Shown {
    question: Question,
    approval: Option<Approval>,
    choice: Option<Choice>,
}

impl Shown {
    fn question(question: &Question) -> Shown {
        Shown {
            question: question.clone(),
            approval: None,
            choice: None,
        }
    }

    fn approval(approval: &Approval) -> Shown {
        Shown {
            approval: Some(approval.clone()),
            ..Shown::question(&approval.question)
        }
    }

    fn choice(choice: &Choice) -> Shown {
        Shown {
            choice: Some(choice.clone()),
            ..Shown::question(&choice.question)
        }
    }
}

/// Clones share one script: hand one to an [`Asker`](super::Asker) and keep
/// one to drive it.
pub(crate) struct Scripted<T>(Arc<Script<T>>);

struct Script<T> {
    steps: Mutex<VecDeque<Step<T>>>,
    shown: Mutex<Vec<Shown>>,
}

impl<T> Clone for Scripted<T> {
    fn clone(&self) -> Scripted<T> {
        Scripted(Arc::clone(&self.0))
    }
}

impl<T> Scripted<T> {
    pub(crate) fn new() -> Scripted<T> {
        Scripted(Arc::new(Script {
            steps: Mutex::new(VecDeque::new()),
            shown: Mutex::new(Vec::new()),
        }))
    }

    /// Queues the step the next prompt takes. A prompt with no step queued
    /// panics.
    pub(crate) fn push(&self, step: Step<T>) {
        self.0.steps.lock().expect("steps").push_back(step);
    }

    /// Every message shown so far, in order.
    pub(crate) fn shown(&self) -> Vec<String> {
        self.shown_questions()
            .into_iter()
            .map(|question| question.message)
            .collect()
    }

    /// Every question shown so far, in order.
    pub(crate) fn shown_questions(&self) -> Vec<Question> {
        self.0
            .shown
            .lock()
            .expect("shown")
            .iter()
            .map(|shown| shown.question.clone())
            .collect()
    }

    /// Every approval shown so far, in order.
    pub(crate) fn shown_approvals(&self) -> Vec<Approval> {
        self.0
            .shown
            .lock()
            .expect("shown")
            .iter()
            .filter_map(|shown| shown.approval.clone())
            .collect()
    }

    /// The lines of every approval and choice shown so far, in order.
    pub(crate) fn shown_lines(&self) -> Vec<Vec<String>> {
        self.0
            .shown
            .lock()
            .expect("shown")
            .iter()
            .filter_map(|shown| match (&shown.approval, &shown.choice) {
                (Some(approval), _) => Some(approval.lines()),
                (_, Some(choice)) => Some(choice.lines.clone()),
                _ => None,
            })
            .collect()
    }

    /// Every choice shown so far, in order.
    pub(crate) fn shown_choices(&self) -> Vec<Choice> {
        self.0
            .shown
            .lock()
            .expect("shown")
            .iter()
            .filter_map(|shown| shown.choice.clone())
            .collect()
    }

    /// Takes the next step for a prompt about `shown`, as a real screen
    /// answers.
    fn next(&self, shown: Shown, cancel: &CancelToken) -> io::Result<PromptOutcome<T>> {
        let step = self
            .0
            .steps
            .lock()
            .expect("steps")
            .pop_front()
            .unwrap_or_else(|| panic!("a prompt nobody scripted: {:?}", shown.question.message));
        self.0.shown.lock().expect("shown").push(shown);
        if let Some(while_up) = step.while_up {
            while_up();
        }
        // A cancel ends a prompt that is up, whatever it would answer.
        if cancel.is_cancelled() {
            return Ok(PromptOutcome::Interrupted);
        }
        if let Some(then) = step.then {
            then();
        }
        step.reply
    }
}

impl Screen for Scripted<Zeroizing<String>> {
    fn secret(
        &self,
        question: &Question,
        _deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        self.next(Shown::question(question), cancel)
    }
}

impl Screen for Scripted<Decision> {
    fn approve(
        &self,
        approval: &Approval,
        _deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        self.next(Shown::approval(approval), cancel)
    }
}

impl Screen for Scripted<usize> {
    fn choose(
        &self,
        choice: &Choice,
        _deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<usize>> {
        self.next(Shown::choice(choice), cancel)
    }

    /// Answers an approval by the line it picks among `Allow`, the second way
    /// out if there is one, and `Deny`, as a prompt program does.
    fn approve(
        &self,
        approval: &Approval,
        _deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        let last = approval.lines().len() - 1;
        let outcome = self.next(Shown::approval(approval), cancel)?;
        // A line past the last is none of those offered: the user picked
        // nothing kpa can act on, as a prompt program that prints another.
        Ok(outcome.and_then(|line| match line {
            0 => Some(Decision::Allow),
            line if line == last => Some(Decision::Deny),
            line if line < last => Some(Decision::Another),
            _ => None,
        }))
    }
}
