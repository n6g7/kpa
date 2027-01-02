//! The biometric dialog's place among what else is on screen, and its text.

use std::io;
use std::time::Duration;

use kpa_core::cancel::CancelToken;
use kpa_core::password_cache::{Opened, TouchIdSheetTurn};

/// The dialog's place among what else is on screen is Android's: one
/// biometric dialog at a time. What the dialog says is `reason` with nothing
/// in it that draws or moves.
pub(crate) struct DialogTurn;

impl TouchIdSheetTurn for DialogTurn {
    fn in_turn(
        &self,
        cancel: &CancelToken,
        show: &mut dyn FnMut() -> io::Result<Opened>,
    ) -> io::Result<Option<Opened>> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        show().map(Some)
    }

    fn sanitize(&self, reason: &str) -> String {
        reason
            .chars()
            .map(|c| {
                if c.is_control() || c == '\u{202e}' {
                    ' '
                } else {
                    c
                }
            })
            .take(120)
            .collect()
    }
}

/// How long the dialog may stay up.
pub(crate) const DIALOG_TIMEOUT: Duration = Duration::from_secs(120);
