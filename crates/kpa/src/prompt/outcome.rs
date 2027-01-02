//! What a prompt comes back with: [`PromptOutcome`], generic over the
//! answer; [`Decision`], the answer a confirmation gives; and [`Declined`], how an
//! confirmation ended when it didn't allow.

use std::io;

use zeroize::Zeroizing;

/// How a prompt ended. `T` is what an answered prompt yields: by default
/// what the user typed, as [`Prompt::ask`](super::Prompt::ask) returns it.
pub enum PromptOutcome<T = Zeroizing<String>> {
    /// The user dismissed the prompt rather than answering it — for a
    /// prompt program, an unsuccessful exit; for a terminal, its hang-up or
    /// the requester that passed it leaving.
    Cancelled,
    /// Nothing was entered within the prompt's timeout; the prompt was
    /// killed.
    TimedOut,
    /// Its [`CancelToken`](kpa_core::cancel::CancelToken) was cancelled — a lock
    /// ended the prompt. It was killed, or, if it was still queued, never
    /// shown at all.
    Interrupted,
    /// There is no way to ask: no prompt program is set, and the machine
    /// can't make a check of the user either.
    Unavailable,
    Answer(T),
}

impl PromptOutcome {
    /// The answer a prompt's raw output makes: its trailing line ending
    /// stripped, and what is left read as UTF-8. It is copied into a buffer
    /// of exactly its size, so nothing reallocates and the wipe on drop
    /// covers all of it.
    pub(super) fn from_output(output: &[u8]) -> io::Result<PromptOutcome> {
        let mut end = output.len();
        while end > 0 && matches!(output[end - 1], b'\n' | b'\r') {
            end -= 1;
        }
        let text = std::str::from_utf8(&output[..end]).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "prompt output is not valid UTF-8",
            )
        })?;
        let mut answer = Zeroizing::new(String::with_capacity(text.len()));
        answer.push_str(text);
        Ok(PromptOutcome::Answer(answer))
    }
}

impl<T> PromptOutcome<T> {
    /// The answer, or how the prompt ended without one.
    pub fn answered(self) -> Result<T, Declined> {
        match self {
            PromptOutcome::Answer(answer) => Ok(answer),
            PromptOutcome::Cancelled => Err(Declined::Cancelled),
            PromptOutcome::TimedOut => Err(Declined::TimedOut),
            PromptOutcome::Interrupted => Err(Declined::Interrupted),
            PromptOutcome::Unavailable => Err(Declined::Unavailable),
        }
    }

    /// Interprets an answer, leaving the other outcomes as they are.
    pub(super) fn map<U>(self, f: impl FnOnce(T) -> U) -> PromptOutcome<U> {
        self.and_then(|answer| Some(f(answer)))
    }

    /// Interprets an answer that may mean nothing, leaving the other outcomes
    /// as they are. An answer `f` finds no meaning in is
    /// [`Cancelled`](PromptOutcome::Cancelled): the user picked nothing.
    pub(super) fn and_then<U>(self, f: impl FnOnce(T) -> Option<U>) -> PromptOutcome<U> {
        match self {
            PromptOutcome::Cancelled => PromptOutcome::Cancelled,
            PromptOutcome::TimedOut => PromptOutcome::TimedOut,
            PromptOutcome::Interrupted => PromptOutcome::Interrupted,
            PromptOutcome::Unavailable => PromptOutcome::Unavailable,
            PromptOutcome::Answer(answer) => {
                f(answer).map_or(PromptOutcome::Cancelled, PromptOutcome::Answer)
            }
        }
    }
}

/// Redacts the answer, which can be a password: this is cheap insurance
/// against it ending up in a test failure message or a future `{:?}` log
/// line.
impl<T> std::fmt::Debug for PromptOutcome<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PromptOutcome::Cancelled => write!(f, "Cancelled"),
            PromptOutcome::TimedOut => write!(f, "TimedOut"),
            PromptOutcome::Interrupted => write!(f, "Interrupted"),
            PromptOutcome::Unavailable => write!(f, "Unavailable"),
            PromptOutcome::Answer(_) => write!(f, "Answer(_)"),
        }
    }
}

/// The answer to a confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// The second way out a [`Confirmation`](super::Confirmation) offered, if it did.
    Another,
    Deny,
}

/// How a prompt ended without a yes or an answer, as a log line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Declined {
    #[error("denied")]
    Denied,
    #[error("cancelled")]
    Cancelled,
    #[error("timed out")]
    TimedOut,
    #[error("interrupted by a lock")]
    Interrupted,
    #[error("no way to ask")]
    Unavailable,
}

impl PromptOutcome<Decision> {
    /// `Ok` for an `Allow`, and how the prompt declined otherwise. A confirmation
    /// that offers a second way out is read by its caller, so here that way
    /// is a deny.
    pub fn allowed(self) -> Result<(), Declined> {
        match self.answered()? {
            Decision::Allow => Ok(()),
            Decision::Another | Decision::Deny => Err(Declined::Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_interprets_only_an_answer() {
        let answer = PromptOutcome::Answer("Allow").map(|a| a == "Allow");
        assert!(matches!(answer, PromptOutcome::Answer(true)));
        assert!(matches!(
            PromptOutcome::<&str>::TimedOut.map(|a| a == "Allow"),
            PromptOutcome::TimedOut
        ));
        assert!(matches!(
            PromptOutcome::<&str>::Interrupted.map(|a| a == "Allow"),
            PromptOutcome::Interrupted
        ));
        assert!(matches!(
            PromptOutcome::<&str>::Cancelled.map(|a| a == "Allow"),
            PromptOutcome::Cancelled
        ));
    }

    /// An answer with no meaning is the user picking nothing; the other
    /// outcomes pass as they are.
    #[test]
    fn and_then_turns_an_answer_without_a_meaning_into_a_cancellation() {
        let index = |text: &&str| ["Allow", "Deny"].iter().position(|line| line == text);
        assert!(matches!(
            PromptOutcome::Answer("Deny").and_then(|text| index(&text)),
            PromptOutcome::Answer(1)
        ));
        assert!(matches!(
            PromptOutcome::Answer("deny").and_then(|text| index(&text)),
            PromptOutcome::Cancelled
        ));
        assert!(matches!(
            PromptOutcome::<&str>::TimedOut.and_then(|text| index(&text)),
            PromptOutcome::TimedOut
        ));
        assert!(matches!(
            PromptOutcome::<&str>::Interrupted.and_then(|text| index(&text)),
            PromptOutcome::Interrupted
        ));
    }

    #[test]
    fn an_answer_is_answered_and_every_other_end_says_how_it_declined() {
        assert_eq!(PromptOutcome::Answer(7).answered(), Ok(7));
        for (outcome, declined) in [
            (PromptOutcome::<u8>::Cancelled, Declined::Cancelled),
            (PromptOutcome::TimedOut, Declined::TimedOut),
            (PromptOutcome::Interrupted, Declined::Interrupted),
            (PromptOutcome::Unavailable, Declined::Unavailable),
        ] {
            assert_eq!(outcome.answered(), Err(declined));
        }
    }

    #[test]
    fn only_an_allow_is_allowed() {
        assert_eq!(PromptOutcome::Answer(Decision::Allow).allowed(), Ok(()));
        for (outcome, declined) in [
            (PromptOutcome::Answer(Decision::Deny), Declined::Denied),
            (PromptOutcome::Answer(Decision::Another), Declined::Denied),
            (PromptOutcome::Cancelled, Declined::Cancelled),
            (PromptOutcome::TimedOut, Declined::TimedOut),
            (PromptOutcome::Interrupted, Declined::Interrupted),
            (PromptOutcome::Unavailable, Declined::Unavailable),
        ] {
            assert_eq!(outcome.allowed(), Err(declined));
        }
    }

    #[test]
    fn debug_never_shows_the_answer() {
        let outcome: PromptOutcome = PromptOutcome::Answer(Zeroizing::new("hunter2".into()));
        assert_eq!(format!("{outcome:?}"), "Answer(_)");
    }
}
