//! The device check: a prompt for an approval answered by the machine's own
//! check of the user, a fingerprint, where macOS draws the sheet and kpa runs
//! no program (`docs/portability.md`, "Prompts").
//!
//! - [`Checker`]: the OS's side, one check at a time. macOS has one
//!   (`macos.rs`, LocalAuthentication); Linux has none (`linux.rs`).
//! - [`Checked`]: a [`Backend`](super::Backend) that puts an approval to the
//!   [`Checker`] where it can, and hands every other question, and an approval
//!   no check can be made for, to a prompt program.
//! - `route`: which of the two answers a question, a pure decision.
//!
//! A question is an approval when it carries an action (what the sheet says
//! it asks to allow) and its lines, if it has any, are `Allow` and `Deny`
//! with a line between them for the sheet's second button.

mod backend;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
mod route;

use std::io;
use std::time::Instant;

use crate::cancel::CancelToken;

pub use backend::Checked;
use route::Approval;

/// Whether this OS has a device check. `device_check` is a setting only
/// where it does, and is on there unless the config turns it off.
pub const SUPPORTED: bool = imp::SUPPORTED;

/// How a check ended. Only an OS's own check makes one, so where there is
/// none, as on Linux, tests alone build them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum Verdict {
    /// The user passed it.
    Allowed,
    /// The user took the sheet's second button.
    Another,
    /// The user dismissed it, or failed it.
    Declined,
    /// The deadline came before an answer; the sheet is gone.
    TimedOut,
    /// The token was cancelled; the sheet is gone.
    Interrupted,
    /// No check could be made after all: the reader went away between
    /// [`can_check`](Checker::can_check) and the check.
    Unavailable,
}

/// The OS's device check.
trait Checker: Send + Sync {
    /// Whether a check can be made now: a reader that is there and ready,
    /// and a user in front of it.
    fn can_check(&self) -> bool;

    /// Shows the check for `approval` and waits for it, ending it as
    /// [`Verdict::TimedOut`] at `deadline` (`None`: never) and as
    /// [`Verdict::Interrupted`] once `cancel` is cancelled.
    fn check(
        &self,
        approval: &Approval,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Verdict>;
}

/// This OS's device check, if it has one.
fn system() -> Option<Box<dyn Checker>> {
    imp::system()
}
