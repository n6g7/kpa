//! [`Asker`]: one way of asking the user, with its own [`Screen`] and
//! timeout, asked through the shared [`PromptQueue`].

use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::queue::PromptTurn;
use super::{Approval, Choice, Decision, PromptOutcome, PromptQueue, Question, Screen};
use crate::cancel::CancelToken;

/// What an [`Asker`] asks for: a secret, such as a master password.
pub enum Secrets {}
/// What an [`Asker`] asks for: the user's allow or deny.
pub enum Verdicts {}
/// What an [`Asker`] asks for: an approval, or a pick among several lines.
pub enum Menus {}

/// The user, asked one way: `unlock`'s password, the SSH agent's approvals,
/// the passkeys' approvals and choices. Each has its own [`Screen`] and
/// timeout, and every one that takes the screen waits its turn in the same
/// [`PromptQueue`], so only one prompt is on screen at a time. A screen that
/// asks elsewhere ([`Screen::is_queued`]) doesn't wait.
///
/// What an asker may ask is its type's: [`Secrets`] a secret, [`Verdicts`]
/// an approval, [`Menus`] an approval or a choice. What it is asked is
/// sanitized for display before anything shows it.
pub struct Asker<K> {
    queue: Arc<PromptQueue>,
    screen: Arc<dyn Screen>,
    timeout: Duration,
    asks: PhantomData<fn() -> K>,
}

impl<K> Asker<K> {
    fn on(queue: Arc<PromptQueue>, screen: Arc<dyn Screen>, timeout: Duration) -> Asker<K> {
        Asker {
            queue,
            screen,
            timeout,
            asks: PhantomData,
        }
    }

    /// Waits for the prompt's turn, if the screen is queued, and runs `show`
    /// with the deadline that starts then.
    fn asked<T>(
        &self,
        cancel: &CancelToken,
        show: impl FnOnce(Option<Instant>) -> io::Result<PromptOutcome<T>>,
    ) -> io::Result<PromptOutcome<T>> {
        let _turn: Option<PromptTurn<'_>> = if self.screen.is_queued() {
            let Some(turn) = self.queue.enter(cancel)? else {
                return Ok(PromptOutcome::Interrupted);
            };
            Some(turn)
        } else {
            None
        };
        // `None` for a timeout too large to add: a deadline that never
        // arrives.
        show(Instant::now().checked_add(self.timeout))
    }
}

impl Asker<Secrets> {
    /// An asker of secrets that shows them on `screen`, each given `timeout`
    /// from the moment its turn comes.
    pub fn secrets(queue: Arc<PromptQueue>, screen: Arc<dyn Screen>, timeout: Duration) -> Self {
        Asker::on(queue, screen, timeout)
    }

    /// Asks for a secret, such as a master password, and brings back what the
    /// user gave. It ends as [`PromptOutcome::Interrupted`] once `cancel` is
    /// cancelled: killed if it is on screen, never shown if it is still
    /// queued.
    pub fn secret(
        &self,
        question: &Question,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        let question = question.sanitized();
        self.asked(cancel, |until| self.screen.secret(&question, until, cancel))
    }
}

impl Asker<Verdicts> {
    /// An asker of approvals that shows them on `screen`, as
    /// [`secrets`](Asker::secrets).
    pub fn approvals(queue: Arc<PromptQueue>, screen: Arc<dyn Screen>, timeout: Duration) -> Self {
        Asker::on(queue, screen, timeout)
    }

    /// Asks the user to allow or deny `approval`, ended as
    /// [`secret`](Asker::secret) is.
    pub fn approve(
        &self,
        approval: &Approval,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        let approval = approval.sanitized();
        self.asked(cancel, |until| {
            self.screen.approve(&approval, until, cancel)
        })
    }
}

impl Asker<Menus> {
    /// An asker of approvals and choices that shows them on `screen`, as
    /// [`secrets`](Asker::secrets).
    pub fn menus(queue: Arc<PromptQueue>, screen: Arc<dyn Screen>, timeout: Duration) -> Self {
        Asker::on(queue, screen, timeout)
    }

    /// Asks the user to allow or deny `approval`, ended as
    /// [`secret`](Asker::secret) is.
    pub fn approve(
        &self,
        approval: &Approval,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        let approval = approval.sanitized();
        self.asked(cancel, |until| {
            self.screen.approve(&approval, until, cancel)
        })
    }

    /// Asks the user to pick one of `choice`'s lines, and brings back its
    /// index, ended as [`secret`](Asker::secret) is.
    pub fn choose(
        &self,
        choice: &Choice,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<usize>> {
        let choice = choice.sanitized();
        self.asked(cancel, |until| self.screen.choose(&choice, until, cancel))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Scripted, Step};
    use super::*;
    use crate::cancel::CancelSource;
    use crate::prompt::testing::question;

    fn asker() -> (Asker<Secrets>, Scripted<Zeroizing<String>>) {
        let script = Scripted::new();
        let asker = Asker::secrets(
            Arc::new(PromptQueue::new()),
            Arc::new(script.clone()),
            Duration::from_secs(60),
        );
        (asker, script)
    }

    /// The screen sees the message sanitized, and its answer is the
    /// caller's.
    #[test]
    fn a_prompt_shows_its_message_and_data_sanitized() {
        let (asker, script) = asker();
        script.push(Step::new(PromptOutcome::Answer(Zeroizing::new(
            "hunter2".to_string(),
        ))));
        let source = CancelSource::new();

        let hostile = question("Unlock personal\u{202e}evil")
            .with("name", "per\u{202e}sonal")
            .with("nested", serde_json::json!({"deep": ["a\nb"]}));
        let outcome = asker.secret(&hostile, &source.token());

        assert!(matches!(outcome, Ok(PromptOutcome::Answer(a)) if a.as_str() == "hunter2"));
        assert_eq!(script.shown(), ["Unlock personal\\u202eevil"]);
        assert_eq!(
            serde_json::Value::Object(script.shown_questions()[0].data.clone()),
            serde_json::json!({"name": "per\\u202esonal", "nested": {"deep": ["a\\u000ab"]}})
        );
    }

    /// An approval and a choice are sanitized too: the action, the second
    /// way out and every line.
    #[test]
    fn an_approval_and_a_choice_are_sanitized_before_they_are_shown() {
        let source = CancelSource::new();
        let approvals = Scripted::new();
        approvals.push(Step::allow());
        let asker = Asker::approvals(
            Arc::new(PromptQueue::new()),
            Arc::new(approvals.clone()),
            Duration::from_secs(60),
        );
        let approval =
            Approval::new(question("Approve?"), "use\u{202e} key").with_another("Use\nanother");

        asker.approve(&approval, &source.token()).expect("shown");

        assert_eq!(approvals.shown_approvals()[0].action, "use\\u202e key");
        assert_eq!(
            approvals.shown_approvals()[0].another.as_deref(),
            Some("Use\\u000aanother")
        );

        let choices = Scripted::new();
        choices.push(Step::new(PromptOutcome::Answer(1usize)));
        let asker = Asker::menus(
            Arc::new(PromptQueue::new()),
            Arc::new(choices.clone()),
            Duration::from_secs(60),
        );

        asker
            .choose(&Choice::new(question("Pick"), ["a", "a"]), &source.token())
            .expect("shown");

        assert_eq!(choices.shown_choices()[0].lines, ["a", "a (2)"]);
    }

    /// A token cancelled before the prompt's turn comes never reaches the
    /// screen.
    #[test]
    fn a_prompt_cancelled_before_its_turn_is_never_shown() {
        let (asker, script) = asker();
        let token = CancelSource::new().token();

        assert!(matches!(
            asker.secret(&question("Unlock personal"), &token),
            Ok(PromptOutcome::Interrupted)
        ));
        assert!(script.shown().is_empty());
    }

    /// Two askers with their own screens share one queue: the second waits
    /// for the first to finish, then shows through its own screen.
    #[test]
    fn two_askers_take_turns_in_one_queue() {
        let queue = Arc::new(PromptQueue::new());
        let (first, second) = (Scripted::<Zeroizing<String>>::new(), Scripted::new());
        let unlock = Asker::secrets(
            Arc::clone(&queue),
            Arc::new(first.clone()),
            Duration::from_secs(60),
        );
        let other = Asker::approvals(
            Arc::clone(&queue),
            Arc::new(second.clone()),
            Duration::from_secs(60),
        );
        let source = CancelSource::new();
        let token = source.token();
        let turn = queue.enter(&token).expect("enter").expect("a turn");

        first.push(Step::new(PromptOutcome::Cancelled));
        second.push(Step::allow());
        std::thread::scope(|scope| {
            let unlocking = scope.spawn(|| unlock.secret(&question("Unlock personal"), &token));
            let asking = scope.spawn(|| {
                other.approve(&Approval::new(question("Something else"), "do it"), &token)
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(first.shown().is_empty() && second.shown().is_empty());
            drop(turn);
            assert!(matches!(
                unlocking.join().expect("unlock thread"),
                Ok(PromptOutcome::Cancelled)
            ));
            assert!(matches!(
                asking.join().expect("other thread"),
                Ok(PromptOutcome::Answer(Decision::Allow))
            ));
        });
        assert_eq!(first.shown(), ["Unlock personal"]);
        assert_eq!(second.shown(), ["Something else"]);
    }
}
