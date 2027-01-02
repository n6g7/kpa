//! Prompts that ask the user something: `unlock`'s password
//! (`docs/design.md` decision #9, `Config::password_prompt`), the SSH agent's
//! confirmations (`ssh_agent.confirm_prompt`, `docs/ssh-agent.md` § 6.7) and the
//! passkeys' confirmations and menus (`passkeys.confirm_prompt`).
//!
//! - [`Question`], [`Confirmation`] and [`Choice`]: what is asked. A password is a
//!   question, a confirmation is allowed or denied ([`Decision`]), and a choice
//!   picks one line of several.
//! - [`PasswordAsker`], [`ConfirmAsker`] and [`MenuAsker`]: the ways of asking
//!   a front end is handed, each with its own program and timeout. A front end
//!   can ask only what its asker offers. The password asker picks the screen or
//!   a terminal a requester passed ([`Surfaces`]).
//! - [`PromptQueue`]: one prompt on screen at a time, across every asker, in
//!   the order they were asked for. The daemon builds one and every asker
//!   shares it.
//! - [`Program`]: how a question is put to the user and answered.
//!   [`PasswordProgram`], [`ConfirmProgram`] and [`ChoiceProgram`], dmenu-style
//!   external programs, put it on screen; [`PasswordTerminal`] asks on a
//!   terminal a requester passed (`docs/headless.md` § 4). The daemon builds
//!   each asker with the program the config names for it.
//! - [`PromptOutcome`]: how a prompt ended, generic over its answer, and
//!   [`Declined`], how one that ended without an answer, or without an allow,
//!   ended.
//! - [`CancelSource`](kpa_core::cancel::CancelSource) and [`CancelToken`]: how a
//!   lock ends the prompts it no longer wants answered.
//! - `message`: display sanitization for the untrusted text in what is
//!   asked, applied by the askers, so callers pass plain text.

mod asker;
mod data;
mod default_password;
mod device_check;
#[cfg(test)]
mod fake;
mod message;
mod outcome;
mod program;
mod queue;
mod request;
mod surface;
mod terminal;
mod terminal_id;
#[cfg(test)]
pub(crate) mod testing;

use std::time::Duration;

use rustix::event::Timespec;
use serde::{Deserialize, Serialize};

pub use asker::{ConfirmAsker, MenuAsker, PasswordAsker, PromptEnds};
pub use data::{Choice, Confirmation, Question};
pub use default_password::default_password_prompt;
pub use device_check::SUPPORTED as DEVICE_CHECK_SUPPORTED;
#[cfg(test)]
pub(crate) use fake::{Scripted, Step};
pub use message::{MAX_PROMPT_MESSAGE_LEN, sanitize_message};
pub use outcome::{Decision, Declined, PromptOutcome};
pub use program::{ChoiceProgram, ConfirmProgram, PasswordProgram};
pub use queue::PromptQueue;
pub use request::Program;
pub use surface::Surfaces;
pub use terminal::{PasswordTerminal, Terminal};

/// The longest answer read, in bytes; one more byte is an error. An answer
/// can be a password, so this is the passwords' length cap.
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
