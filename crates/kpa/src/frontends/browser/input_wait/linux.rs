//! Linux: `poll` on both, with no events asked of the input, which reports a
//! hang-up all the same.

use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

use super::InputHungUp;
use kpa_core::log;

pub(super) fn wait(stream: &UnixStream, input: BorrowedFd<'_>) -> Result<(), InputHungUp> {
    loop {
        let mut fds = [
            PollFd::new(stream, PollFlags::IN),
            PollFd::new(&input, PollFlags::empty()),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            // A poll that fails leaves nothing to watch with: the answer is
            // waited for by reading, as it would be on any socket, and a
            // browser that closes stdin in the meantime is not noticed until
            // then.
            Err(err) => {
                log::warn(format_args!(
                    "could not watch stdin while waiting for kpa: {err}"
                ));
                return Ok(());
            }
        }
        if fds[1]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(InputHungUp);
        }
        if !fds[0].revents().is_empty() {
            return Ok(());
        }
    }
}
