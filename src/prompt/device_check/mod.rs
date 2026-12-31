//! The device check: a confirmation answered by the machine's own check of the
//! user, a fingerprint, where macOS draws the sheet and kpa runs no program
//! (`docs/portability.md`, "Prompts").
//!
//! - [`Checker`]: the OS's side, one check at a time. macOS has one
//!   (`macos.rs`, LocalAuthentication); Linux has none (`linux.rs`).
//! - `approve`: what the confirmation askers call. It puts a confirmation to the
//!   [`Checker`] where it can, and to the prompt program otherwise.
//! - `route`: which of the two answers, a pure decision.

mod approve;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
mod route;

use std::io;
use std::time::Instant;

use super::Confirmation;
use crate::cancel::CancelToken;

pub(super) use approve::approve;

/// Whether this OS has a device check. `device_check` is a setting only
/// where it does, and is off there unless the config sets it to true.
pub const SUPPORTED: bool = imp::SUPPORTED;

/// How a check ended.
///
/// Only an OS's own check makes one, so where there is none, as on Linux,
/// tests alone build them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) enum Verdict {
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
pub(super) trait Checker: Send + Sync {
    /// Whether a check can be made now: a reader that is there and ready,
    /// and a user in front of it.
    fn can_check(&self) -> bool;

    /// Shows the check for `confirmation`, whose reason is the sheet's reason and
    /// whose second way out, if it has one, is the sheet's second button, and
    /// waits for it. It ends as [`Verdict::TimedOut`] at `until` (`None`:
    /// never) and as [`Verdict::Interrupted`] once `cancel` is cancelled.
    fn check(
        &self,
        confirmation: &Confirmation,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Verdict>;
}

/// This OS's device check, if it has one.
pub(super) fn system() -> Option<Box<dyn Checker>> {
    imp::system()
}
