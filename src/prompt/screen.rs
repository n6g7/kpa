//! [`Screen`]: how questions are put in front of the user.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use zeroize::Zeroizing;

use super::{Approval, Choice, Decision, PromptOutcome, Question};
use crate::cancel::CancelToken;

/// How the questions of one [`Asker`](super::Asker) are shown. An
/// [`Asker`](super::Asker) calls it once the prompt's turn has come, with a
/// question that is safe to display. Each method ends as
/// [`PromptOutcome::Interrupted`] as soon as `cancel` is cancelled, and as
/// [`PromptOutcome::TimedOut`] at `until` (`None`: never).
///
/// A screen shows the kinds of question it has a way to show, and says
/// [`PromptOutcome::Unavailable`] to the others: a prompt program for a
/// secret has nothing to say to an approval.
pub trait Screen: Send + Sync {
    /// Whether the prompt waits its turn in the [`PromptQueue`](super::PromptQueue):
    /// it does when it takes the screen, and doesn't when it asks somewhere of
    /// its own.
    fn is_queued(&self) -> bool {
        true
    }

    fn secret(
        &self,
        _question: &Question,
        _until: Option<Instant>,
        _cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        Ok(PromptOutcome::Unavailable)
    }

    fn approve(
        &self,
        _approval: &Approval,
        _until: Option<Instant>,
        _cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        Ok(PromptOutcome::Unavailable)
    }

    fn choose(
        &self,
        _choice: &Choice,
        _until: Option<Instant>,
        _cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<usize>> {
        Ok(PromptOutcome::Unavailable)
    }
}

/// A screen that several askers share is shown through the `Arc`.
impl<S: Screen + ?Sized> Screen for Arc<S> {
    fn is_queued(&self) -> bool {
        (**self).is_queued()
    }

    fn secret(
        &self,
        question: &Question,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        (**self).secret(question, until, cancel)
    }

    fn approve(
        &self,
        approval: &Approval,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        (**self).approve(approval, until, cancel)
    }

    fn choose(
        &self,
        choice: &Choice,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<usize>> {
        (**self).choose(choice, until, cancel)
    }
}
