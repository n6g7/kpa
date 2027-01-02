//! macOS: the `st_rdev` of the descriptor, which is the terminal's own
//! number when the descriptor is of its node. The CLI passes its node
//! (`frontends/control/client/tty/macos.rs`), since a descriptor opened on
//! `/dev/tty` fails in every session but its own. A `/dev/tty` descriptor
//! has the number of `/dev/tty` whichever terminal it is: prompts on such
//! descriptors share a group, with the price the registry names for two
//! terminals of one number, that echo comes back on all of them, and a
//! description stays non-blocking, only once the last prompt in the group
//! ends.

use std::io;
use std::os::fd::BorrowedFd;

use rustix::fs::fstat;

use super::TerminalId;

/// The device number of the descriptor `tty`.
pub(super) fn terminal_id(tty: BorrowedFd<'_>) -> io::Result<TerminalId> {
    // `st_rdev` is a signed 32-bit number on macOS; its bits are the id.
    Ok(u64::from(fstat(tty)?.st_rdev as u32))
}
