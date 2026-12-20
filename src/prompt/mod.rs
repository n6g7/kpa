//! Prompts that ask the user something: `unlock`'s password
//! (`docs/design.md` decision #9, `Config::password_prompt`), the SSH agent's
//! approvals (`ssh_agent.confirm_prompt`, `docs/ssh-agent.md` § 6.7) and the
//! passkeys' approvals and menus (`passkeys.confirm_prompt`).
//!
//! - [`Question`], [`Approval`] and [`Choice`]: what is asked. A secret is a
//!   question, an approval is allowed or denied ([`Decision`]), and a choice
//!   picks one line of several.
//! - [`Asker`]: one way of asking, with its own [`Screen`] and timeout. Its
//!   type says what it may ask: [`Asker<Secrets>`] a secret,
//!   [`Asker<Verdicts>`] an approval, [`Asker<Menus>`] an approval or a
//!   choice. The daemon builds one for each front end that asks.
//! - [`PromptQueue`]: one prompt on screen at a time, across every asker, in
//!   the order they were asked for. The daemon builds one and every
//!   [`Asker`] shares it.
//! - [`Screen`]: how a question is shown. [`SecretProgram`],
//!   [`ConfirmProgram`] and [`ChoiceProgram`], dmenu-style external programs,
//!   put it on screen; [`SecretTerminal`] asks on a terminal a requester
//!   passed (`docs/headless.md` § 4). [`Setup`] says which program asks each
//!   kind of question, from the config, and builds the [`Screens`].
//! - [`PromptOutcome`]: how a prompt ended, generic over its answer, and
//!   [`Declined`], how one that ended without an answer, or without an allow,
//!   ended.
//! - [`CancelSource`](crate::cancel::CancelSource) and [`CancelToken`]: how a
//!   lock ends the prompts it no longer wants answered.
//! - `message`: display sanitization for the untrusted text in what is
//!   asked, applied by [`Asker`], so callers pass plain text.

mod asker;
mod data;
mod default_secret;
#[cfg(test)]
mod fake;
mod message;
mod outcome;
mod program;
mod queue;
mod screen;
mod setup;
mod terminal;
mod terminal_id;
#[cfg(test)]
pub(crate) mod testing;

use std::time::Duration;

use rustix::event::Timespec;
use serde::{Deserialize, Serialize};

pub use asker::{Asker, Menus, Secrets, Verdicts};
pub use data::{Approval, Choice, Question};
pub use default_secret::default_password_prompt;
#[cfg(test)]
pub(crate) use fake::{Scripted, Step};
pub use message::MAX_PROMPT_MESSAGE_LEN;
pub use outcome::{Decision, Declined, PromptOutcome};
pub use program::{ChoiceProgram, ConfirmProgram, SecretProgram};
pub use queue::PromptQueue;
pub use screen::Screen;
pub use setup::{Screens, Setup};
pub use terminal::{SecretTerminal, Terminal};

/// The longest answer read, in bytes; one more byte is an error. An answer
/// can be a secret, so this is the secrets' length cap.
pub(crate) const MAX_ANSWER_LEN: usize = 4096;

/// Where a prompt asks, and what a request names when it prefers one
/// (`Request::preferred_prompt`), as `"screen"` or `"terminal"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptOn {
    /// On screen, through a prompt program.
    Screen,
    /// On a terminal a requester passed.
    Terminal,
}

/// What a `poll` that waits `left` should be given as its timeout.
fn poll_timeout(left: Duration) -> Timespec {
    Timespec {
        tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: left.subsec_nanos().into(),
    }
}
