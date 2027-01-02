//! The device number that groups the prompts that may be on one terminal
//! (`terminal.rs`). What the OS can say of a terminal's device is its own:
//! `linux.rs` and `macos.rs`.

use std::io;
use std::os::fd::BorrowedFd;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// A device number, as [`terminal_id`] reads it from a descriptor. Two
/// terminals can have the same one, so it groups the prompts that may be on
/// one terminal and does not say they are.
pub(super) type TerminalId = u64;

/// The device number of the terminal `tty` is open on.
pub(super) fn terminal_id(tty: BorrowedFd<'_>) -> io::Result<TerminalId> {
    imp::terminal_id(tty)
}
