//! The askers: [`PasswordAsker`], [`ConfirmAsker`] and [`MenuAsker`], each a way
//! of asking the user that a front end is handed, with its own program and
//! timeout, asked through the shared [`PromptQueue`]. A front end can ask only
//! what its asker offers.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::device_check::{self, Checker};
use super::surface::{Surface, pick};
use super::{
    Choice, Confirmation, Decision, PasswordTerminal, Program, PromptOutcome, PromptQueue,
    Question, Surfaces,
};
use kpa_core::cancel::CancelToken;

/// What every asker shares: the one queue that keeps a single prompt on
/// screen, and how long a prompt may stay up.
struct Turns {
    queue: Arc<PromptQueue>,
    timeout: Duration,
}

impl Turns {
    /// Runs `show` in the prompt's turn: waits for it, if `queued` (the prompt
    /// takes the screen), and gives `show` the deadline that starts then. It
    /// ends as [`PromptOutcome::Interrupted`] once `cancel` is cancelled, and
    /// `show` is never called if that happens before the turn comes.
    fn in_turn<T>(
        &self,
        cancel: &CancelToken,
        queued: bool,
        show: impl FnOnce(Option<Instant>) -> io::Result<PromptOutcome<T>>,
    ) -> io::Result<PromptOutcome<T>> {
        let _turn = if queued {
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

/// What ends an unlock's password prompt: its database's lock, and the
/// requester it is for leaving. The requester leaving ends it only while it is
/// waiting for its turn, and never once it is up, because what the user types
/// into it is the master password: a requester that could take it away would
/// choose where the rest of the typing goes. It ends the Touch ID sheet that
/// may come first, which takes no typing, the same way.
///
/// Only [`PasswordAsker::password_kept_up`] reads the two tokens apart.
pub struct PromptEnds {
    before: CancelToken,
    lock: CancelToken,
}

impl PromptEnds {
    /// Ends of a prompt that `lock` ends, for a requester whose departure is
    /// `requester_left`, if it is watched.
    pub fn new(lock: &CancelToken, requester_left: Option<&CancelToken>) -> PromptEnds {
        let before = match requester_left {
            Some(left) => CancelToken::any(&[lock.clone(), left.clone()]),
            None => lock.clone(),
        };
        PromptEnds {
            before,
            lock: lock.clone(),
        }
    }

    /// What ends the Touch ID sheet, or keeps a password prompt from being
    /// shown: the lock and the requester's departure.
    pub fn sheet(&self) -> &CancelToken {
        &self.before
    }

    /// The lock alone, for a prompt of a front end that watches no requester.
    pub fn lock(&self) -> &CancelToken {
        &self.lock
    }
}

/// Asks for a master password: `unlock`'s prompt.
///
/// What is asked is sanitized for display before anything shows it.
pub struct PasswordAsker {
    turns: Turns,
    program: Arc<dyn Program<Question>>,
    /// Called each time the user answers a prompt shown on screen.
    on_screen_answer: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl PasswordAsker {
    /// An asker whose prompts `program` shows on screen, each given `timeout`
    /// from the moment its turn comes.
    pub fn new(
        queue: Arc<PromptQueue>,
        program: Arc<dyn Program<Question>>,
        timeout: Duration,
    ) -> PasswordAsker {
        PasswordAsker {
            turns: Turns { queue, timeout },
            program,
            on_screen_answer: None,
        }
    }

    /// Calls `answered` each time a prompt this asker shows on screen is
    /// answered: someone is at the screen. A prompt on a terminal, one that
    /// is cancelled, times out or is ended by a lock doesn't call it.
    pub fn on_screen_answer(
        mut self,
        answered: impl Fn() + Send + Sync + 'static,
    ) -> PasswordAsker {
        self.on_screen_answer = Some(Arc::new(answered));
        self
    }

    /// `outcome` of a prompt shown on screen, after telling whoever listens
    /// if it was answered.
    fn answered_on_screen(
        &self,
        outcome: io::Result<PromptOutcome<Zeroizing<String>>>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        // An answer that a lock overtook says nothing of who is at the screen.
        if let (Ok(PromptOutcome::Answer(_)), Some(answered), false) =
            (&outcome, &self.on_screen_answer, cancel.is_cancelled())
        {
            answered();
        }
        outcome
    }

    /// As [`PasswordAsker::password`] on screen, for an unlock's password prompt:
    /// `ends` keeps it from being shown once the requester left, and once it
    /// is up only the lock ends it.
    pub fn password_kept_up(
        &self,
        question: &Question,
        ends: &PromptEnds,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        let question = question.sanitized();
        self.answered_on_screen(
            self.turns.in_turn(&ends.before, true, |until| {
                self.program.ask(&question, until, &ends.lock)
            }),
            &ends.lock,
        )
    }

    /// Asks for a password on one of `on`'s surfaces, and brings back what the
    /// user gave: the one the request names if it does, else the screen where
    /// it may appear, else the terminal the requester passed. The prompt on
    /// screen waits its turn in the queue and the one on a terminal doesn't;
    /// both get the timeout. [`PromptOutcome::Unavailable`] where there is
    /// nowhere to ask.
    ///
    /// It ends as [`PromptOutcome::Interrupted`] once `cancel` is cancelled:
    /// killed if it is on screen, never shown if it is still queued.
    pub fn password(
        &self,
        question: &Question,
        on: Surfaces<'_>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Zeroizing<String>>> {
        let question = question.sanitized();
        match (
            pick(on.screen, on.terminal.is_some(), on.preferred),
            on.terminal,
        ) {
            (Some(Surface::Screen), _) => self.answered_on_screen(
                self.turns.in_turn(cancel, true, |until| {
                    self.program.ask(&question, until, cancel)
                }),
                cancel,
            ),
            (Some(Surface::Terminal), Some(terminal)) => {
                self.turns.in_turn(cancel, false, |until| {
                    PasswordTerminal::new(terminal.clone()).ask(&question, until, cancel)
                })
            }
            _ => Ok(PromptOutcome::Unavailable),
        }
    }
}

/// Asks the user to allow or deny: the SSH agent's confirmations. Where
/// `device_check = true`, and the asker is given the check, a confirmation is
/// answered by the check where one can be made, and by the program otherwise.
///
/// What is asked is sanitized for display before anything shows it.
pub struct ConfirmAsker {
    turns: Turns,
    device: Option<Box<dyn Checker>>,
    program: Option<Arc<dyn Program<Confirmation>>>,
}

impl ConfirmAsker {
    /// An asker whose confirmations `program` shows, as [`PasswordAsker::new`]. With
    /// no program, a confirmation no check can be made for has no way to be asked
    /// ([`PromptOutcome::Unavailable`]).
    pub fn new(
        queue: Arc<PromptQueue>,
        program: Option<Arc<dyn Program<Confirmation>>>,
        timeout: Duration,
    ) -> ConfirmAsker {
        ConfirmAsker {
            turns: Turns { queue, timeout },
            device: None,
            program,
        }
    }

    /// This asker, answering with the machine's device check where it has one
    /// and one can be made.
    pub fn with_device_check(mut self) -> ConfirmAsker {
        self.device = device_check::system();
        self
    }

    /// Asks the user to allow or deny `confirmation`, ended as
    /// [`PasswordAsker::password`] is.
    pub fn approve(
        &self,
        confirmation: &Confirmation,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        let confirmation = confirmation.sanitized();
        self.turns.in_turn(cancel, true, |until| {
            device_check::approve(
                self.device.as_deref(),
                self.program.as_deref(),
                &confirmation,
                until,
                cancel,
            )
        })
    }
}

/// Asks the user to allow or deny, or to pick one of several lines: the
/// passkeys' confirmations and menus. A confirmation is answered as an
/// [`ConfirmAsker`]'s is; a choice is always the program's.
///
/// What is asked is sanitized for display before anything shows it.
pub struct MenuAsker {
    turns: Turns,
    device: Option<Box<dyn Checker>>,
    confirmations: Option<Arc<dyn Program<Confirmation>>>,
    choices: Option<Arc<dyn Program<Choice>>>,
}

impl MenuAsker {
    /// An asker whose confirmations `confirmations` shows and whose choices `choices`
    /// shows, as [`ConfirmAsker::new`].
    pub fn new(
        queue: Arc<PromptQueue>,
        confirmations: Option<Arc<dyn Program<Confirmation>>>,
        choices: Option<Arc<dyn Program<Choice>>>,
        timeout: Duration,
    ) -> MenuAsker {
        MenuAsker {
            turns: Turns { queue, timeout },
            device: None,
            confirmations,
            choices,
        }
    }

    /// This asker, answering confirmations with the machine's device check where
    /// it has one and one can be made.
    pub fn with_device_check(mut self) -> MenuAsker {
        self.device = device_check::system();
        self
    }

    /// Asks the user to allow or deny `confirmation`, ended as
    /// [`PasswordAsker::password`] is.
    pub fn approve(
        &self,
        confirmation: &Confirmation,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<Decision>> {
        let confirmation = confirmation.sanitized();
        self.turns.in_turn(cancel, true, |until| {
            device_check::approve(
                self.device.as_deref(),
                self.confirmations.as_deref(),
                &confirmation,
                until,
                cancel,
            )
        })
    }

    /// Asks the user to pick one of `choice`'s lines, and brings back its
    /// index, ended as [`PasswordAsker::password`] is.
    pub fn choose(
        &self,
        choice: &Choice,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome<usize>> {
        let choice = choice.sanitized();
        self.turns
            .in_turn(cancel, true, |until| match &self.choices {
                Some(program) => program.ask(&choice, until, cancel),
                None => Ok(PromptOutcome::Unavailable),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Scripted, Step};
    use super::*;
    use crate::prompt::testing::question;
    use kpa_core::cancel::CancelSource;

    fn asker() -> (PasswordAsker, Scripted<Zeroizing<String>>) {
        let script = Scripted::new();
        let asker = PasswordAsker::new(
            Arc::new(PromptQueue::new()),
            Arc::new(script.clone()),
            Duration::from_secs(60),
        );
        (asker, script)
    }

    /// The program sees the message sanitized, and its answer is the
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
        let outcome = asker.password(&hostile, Surfaces::screen(), &source.token());

        assert!(matches!(outcome, Ok(PromptOutcome::Answer(a)) if a.as_str() == "hunter2"));
        assert_eq!(script.shown(), ["Unlock personal\\u202eevil"]);
        assert_eq!(
            serde_json::Value::Object(script.shown_questions()[0].data.clone()),
            serde_json::json!({"name": "per\\u202esonal", "nested": {"deep": ["a\\u000ab"]}})
        );
    }

    /// A confirmation and a choice are sanitized too: the reason, the second
    /// way out and every line.
    #[test]
    fn a_confirmation_and_a_choice_are_sanitized_before_they_are_shown() {
        let source = CancelSource::new();
        let confirmations = Scripted::new();
        confirmations.push(Step::allow());
        let choices = Scripted::new();
        choices.push(Step::new(PromptOutcome::Answer(1usize)));
        let asker = MenuAsker::new(
            Arc::new(PromptQueue::new()),
            Some(Arc::new(confirmations.clone())),
            Some(Arc::new(choices.clone())),
            Duration::from_secs(60),
        );
        let confirmation =
            Confirmation::new(question("Approve?"), "use\u{202e} key").with_another("Use\nanother");

        asker
            .approve(&confirmation, &source.token())
            .expect("shown");

        assert_eq!(
            confirmations.shown_confirmations()[0].reason,
            "use\\u202e key"
        );
        assert_eq!(
            confirmations.shown_confirmations()[0].another.as_deref(),
            Some("Use\\u000aanother")
        );

        asker
            .choose(&Choice::new(question("Pick"), ["a", "a"]), &source.token())
            .expect("shown");

        assert_eq!(choices.shown_choices()[0].lines, ["a", "a (2)"]);
    }

    /// A token cancelled before the prompt's turn comes never reaches the
    /// program.
    #[test]
    fn a_prompt_cancelled_before_its_turn_is_never_shown() {
        let (asker, script) = asker();
        let token = CancelSource::new().token();

        assert!(matches!(
            asker.password(&question("Unlock personal"), Surfaces::screen(), &token),
            Ok(PromptOutcome::Interrupted)
        ));
        assert!(script.shown().is_empty());
    }

    /// With nowhere to ask there is no prompt.
    #[test]
    fn a_password_with_no_surface_to_ask_on_is_unavailable() {
        let (asker, script) = asker();
        let none = Surfaces {
            screen: false,
            terminal: None,
            preferred: None,
        };

        assert!(matches!(
            asker.password(
                &question("Unlock personal"),
                none,
                &CancelSource::new().token()
            ),
            Ok(PromptOutcome::Unavailable)
        ));
        assert!(script.shown().is_empty());
    }

    /// Whoever listens hears of an answer to a prompt on screen, and of
    /// nothing else: not a cancel, a timeout, a lock or a prompt on a
    /// terminal.
    #[test]
    fn an_answer_on_screen_is_told_and_nothing_else_is() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let heard = Arc::new(AtomicUsize::new(0));
        let (asker, script) = asker();
        let counter = Arc::clone(&heard);
        let asker = asker.on_screen_answer(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let source = CancelSource::new();
        let token = source.token();
        let ask = |surfaces| asker.password(&question("Unlock personal"), surfaces, &token);

        for outcome in [
            PromptOutcome::Cancelled,
            PromptOutcome::TimedOut,
            PromptOutcome::Interrupted,
        ] {
            script.push(Step::new(outcome));
            let _ = ask(Surfaces::screen());
        }
        let _ = ask(Surfaces {
            screen: false,
            terminal: None,
            preferred: None,
        });
        assert_eq!(heard.load(Ordering::SeqCst), 0);

        script.push(Step::new(PromptOutcome::Answer(Zeroizing::new(
            "pw".to_string(),
        ))));
        let _ = ask(Surfaces::screen());
        assert_eq!(heard.load(Ordering::SeqCst), 1);

        script.push(Step::new(PromptOutcome::Answer(Zeroizing::new(
            "pw".to_string(),
        ))));
        let ends = PromptEnds::new(&token, None);
        let _ = asker.password_kept_up(&question("Unlock personal"), &ends);
        assert_eq!(heard.load(Ordering::SeqCst), 2);
    }

    /// Two askers with their own programs share one queue: the second waits
    /// for the first to finish, then shows through its own program.
    #[test]
    fn two_askers_take_turns_in_one_queue() {
        let queue = Arc::new(PromptQueue::new());
        let (first, second) = (Scripted::<Zeroizing<String>>::new(), Scripted::new());
        let unlock = PasswordAsker::new(
            Arc::clone(&queue),
            Arc::new(first.clone()),
            Duration::from_secs(60),
        );
        let other = ConfirmAsker::new(
            Arc::clone(&queue),
            Some(Arc::new(second.clone())),
            Duration::from_secs(60),
        );
        let source = CancelSource::new();
        let token = source.token();
        let turn = queue.enter(&token).expect("enter").expect("a turn");

        first.push(Step::new(PromptOutcome::Cancelled));
        second.push(Step::allow());
        std::thread::scope(|scope| {
            let unlocking = scope.spawn(|| {
                unlock.password(&question("Unlock personal"), Surfaces::screen(), &token)
            });
            let asking = scope.spawn(|| {
                other.approve(
                    &Confirmation::new(question("Something else"), "do it"),
                    &token,
                )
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
