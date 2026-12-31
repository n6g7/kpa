//! What a prompt program is asked, and the trait it answers through.

use std::io;
use std::time::Instant;

use zeroize::Zeroizing;

use super::{Confirmation, Choice, Decision, PromptOutcome, Question};
use crate::cancel::CancelToken;

/// A kind of question and what answers it.
pub trait Request {
    type Answer;
}

/// A secret, such as a master password: what the user typed.
impl Request for Question {
    type Answer = Zeroizing<String>;
}

/// A confirmation: allowed, denied, or taken the other way it offers.
impl Request for Confirmation {
    type Answer = Decision;
}

/// A choice: the index of the line picked.
impl Request for Choice {
    type Answer = usize;
}

/// How one kind of question is put to the user and answered: a dmenu-style
/// program, a terminal, or a test's script. An implementor asks one thing and
/// has no say in who else is asked: the [askers](super) wait for the prompt's
/// turn and give it its deadline.
///
/// It ends as [`PromptOutcome::Interrupted`] as soon as `cancel` is
/// cancelled, and as [`PromptOutcome::TimedOut`] at `until` (`None`: never).
/// `request` is safe to display.
pub trait Program<R: Request>: Send + Sync {
    fn ask(
        &self,
        request: &R,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<R::Answer>>;
}
