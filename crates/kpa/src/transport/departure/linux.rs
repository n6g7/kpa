//! Linux: `poll` asking for `POLLRDHUP` alone. It reports the requester's
//! close and its `shutdown(SHUT_WR)` alike, with bytes unread or not, and
//! never for the bytes themselves, so a watch that leaves them where they are
//! sleeps until one of the two happens.

use std::io;
use std::os::fd::BorrowedFd;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

use super::Wake;

pub(super) struct HangUp<'a> {
    connection: BorrowedFd<'a>,
    stopped: BorrowedFd<'a>,
}

impl<'a> HangUp<'a> {
    pub(super) fn new(connection: BorrowedFd<'a>, stopped: BorrowedFd<'a>) -> io::Result<Self> {
        Ok(HangUp {
            connection,
            stopped,
        })
    }

    pub(super) fn wait(&self) -> io::Result<Wake> {
        loop {
            let mut fds = [
                PollFd::new(&self.connection, PollFlags::RDHUP),
                PollFd::new(&self.stopped, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
            if !fds[1].revents().is_empty() {
                return Ok(Wake::Stopped);
            }
            if !fds[0].revents().is_empty() {
                return Ok(Wake::HungUp);
            }
        }
    }
}
