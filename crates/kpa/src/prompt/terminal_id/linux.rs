//! Linux: the terminal's own device, from `TIOCGDEV`, which is the same
//! through every node it is opened by.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use super::TerminalId;

/// The device number of the terminal `tty` is open on.
///
/// Not the `st_rdev` of the descriptor: every descriptor opened on
/// `/dev/tty`, as `kpa unlock` opens its own, has the same one whichever
/// terminal it is the controlling terminal of. `TIOCGDEV` asks the terminal
/// for its real device, so terminals opened through different nodes
/// (`/dev/tty`, the pts node, a duplicate) have the same one.
pub(super) fn terminal_id(tty: BorrowedFd<'_>) -> io::Result<TerminalId> {
    let mut device: libc::c_uint = 0;
    // SAFETY: `TIOCGDEV` writes one `unsigned int` through the pointer, which
    // is `device`, a live one. The descriptor is borrowed, so it is open.
    let rc = unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCGDEV, &mut device) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TerminalId::from(device))
}
