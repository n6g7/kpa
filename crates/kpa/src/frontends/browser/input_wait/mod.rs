//! The host's wait for kpa's answer while it watches its stdin for the
//! browser's hang-up (`host.rs`). How an OS reports a hang-up on a pipe
//! without reading it is its own: `linux.rs` and `macos.rs`.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// What ended a wait: the browser hung up the input.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct InputHungUp;

/// Waits until `stream` is readable (data, or its end), or `input` has been
/// hung up. What is waiting on `input` stays there to be read: only a
/// hang-up ends the wait, so frames the browser has sent ahead are not
/// consumed. Where the OS can't watch `input`, it says so in the log and waits
/// for `stream` alone.
pub(super) fn wait(stream: &UnixStream, input: &impl AsFd) -> Result<(), InputHungUp> {
    imp::wait(stream, input.as_fd())
}
